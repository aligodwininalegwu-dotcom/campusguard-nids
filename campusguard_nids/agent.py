"""Sensor agent: follows Suricata's eve.json and ships alert/stats events to
the central server.

Delivery is at-least-once: the file offset is saved only after the server
has acknowledged a batch, so a network or server outage never loses alerts -
the agent simply resends from the last acknowledged position."""

import json
import logging
import os
import ssl
import time
import urllib.error
import urllib.request

from . import __version__

log = logging.getLogger("campusguard_nids.agent")


class EveTailer:
    """Reads complete JSON lines from eve.json, surviving log rotation."""

    def __init__(self, path, state_file):
        self.path = path
        self.state_file = state_file
        self.inode, self.offset = self._load_state()

    def _load_state(self):
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                state = json.load(fh)
            return state.get("inode"), int(state.get("offset", 0))
        except (OSError, ValueError):
            return None, 0

    def commit(self, inode, offset):
        self.inode, self.offset = inode, offset
        os.makedirs(os.path.dirname(os.path.abspath(self.state_file)), exist_ok=True)
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"inode": inode, "offset": offset, "path": self.path}, fh)
        os.replace(tmp, self.state_file)

    def read_batch(self, max_lines, event_types=None):
        """Return (events, inode, new_offset). Nothing is committed here."""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return [], self.inode, self.offset
        inode, offset = st.st_ino, self.offset
        if inode != self.inode or st.st_size < offset:
            # eve.json was rotated (logrotate) or truncated: start at the top.
            log.info("eve.json rotated or truncated, reading from start")
            offset = 0
        events = []
        with open(self.path, "rb") as fh:
            fh.seek(offset)
            while len(events) < max_lines:
                line = fh.readline()
                if not line or not line.endswith(b"\n"):
                    break          # partial line still being written by Suricata
                offset += len(line)
                try:
                    event = json.loads(line)
                except ValueError:
                    log.warning("skipping malformed eve line at offset %d", offset)
                    continue
                if event_types is None or event.get("event_type") in event_types:
                    events.append(event)
        return events, inode, offset


class ServerClient:
    def __init__(self, server_url, token, sensor_name, verify_tls=True, timeout=15, ca_file=None):
        self.base = server_url.rstrip("/")
        self.token = token
        self.sensor = sensor_name
        self.timeout = timeout
        self.ctx = None
        if self.base.startswith("https"):
            if not verify_tls:
                self.ctx = ssl._create_unverified_context()
            elif ca_file:
                # e.g. the server's self-signed or university CA certificate
                self.ctx = ssl.create_default_context(cafile=ca_file)

    @classmethod
    def from_config(cls, acfg):
        ca_file = acfg.get("ca_file")
        return cls(acfg["server_url"], acfg["api_token"], acfg["sensor_name"], acfg.get("verify_tls", True),
                   ca_file=ca_file if ca_file and os.path.exists(ca_file) else None)

    def _request(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "X-Sensor": self.sensor,
            "Content-Type": "application/json",
        })
        with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
            return json.loads(resp.read() or b"{}")

    def send_events(self, events):
        return self._request("POST", "/api/ingest", {
            "sensor": self.sensor, "agent_version": __version__, "events": events})

    def get_policy(self):
        return self._request("GET", "/api/policy")

    def report_rules(self, version, status, message):
        return self._request("POST", "/api/rules-status", {
            "sensor": self.sensor, "policy_version": version, "status": status, "message": message})


def run(cfg, once=False):
    acfg = cfg["agent"]
    tailer = EveTailer(acfg["eve_file"], acfg["state_file"])
    client = ServerClient.from_config(acfg)
    types = set(acfg.get("forward_event_types") or ["alert", "stats"])
    backoff, last_contact = 1, 0.0
    log.info("agent %s following %s -> %s", acfg["sensor_name"], acfg["eve_file"], acfg["server_url"])
    while True:
        events, inode, offset = tailer.read_batch(int(acfg["batch_size"]), types)
        moved = offset != tailer.offset or inode != tailer.inode
        heartbeat_due = time.time() - last_contact > 60
        if events or heartbeat_due:
            try:
                result = client.send_events(events)
                tailer.commit(inode, offset)
                last_contact = time.time()
                backoff = 1
                if events:
                    log.info("sent %d events (%s alerts stored)", len(events), result.get("alerts", 0))
            except (urllib.error.URLError, OSError, ValueError) as exc:
                log.warning("server unreachable (%s); retrying in %ss", exc, backoff)
                if once:
                    return False
                time.sleep(backoff)
                backoff = min(backoff * 2, 60)
                continue
        elif moved:
            tailer.commit(inode, offset)   # only filtered-out events were read
        if once and not events:
            return True
        if not events:
            time.sleep(float(acfg.get("poll_seconds", 1.0)))
