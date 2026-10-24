"""The detection policy kept on the central server: campus rules plus the
suricata-update and threshold files. Sensors download it as one bundle."""

import hashlib
import os
import re
import shutil
from datetime import datetime, timezone

POLICY_FILES = ("campus-local.rules", "disable.conf", "enable.conf", "modify.conf", "threshold.config")
_IP_RE = re.compile(r"^[0-9a-fA-F:.\/\[\],!]+$")


def read_bundle(policy_dir):
    files = {}
    for name in POLICY_FILES:
        path = os.path.join(policy_dir, name)
        try:
            with open(path, encoding="utf-8") as fh:
                files[name] = fh.read()
        except FileNotFoundError:
            files[name] = ""
    digest = hashlib.sha256()
    for name in POLICY_FILES:
        digest.update(name.encode() + b"\0" + files[name].encode() + b"\0")
    return {"version": digest.hexdigest()[:16], "files": files}


def write_file(policy_dir, name, content):
    """Atomic write with a timestamped backup of the previous version."""
    if name not in POLICY_FILES:
        raise ValueError(f"not a policy file: {name}")
    os.makedirs(policy_dir, exist_ok=True)
    path = os.path.join(policy_dir, name)
    if os.path.exists(path):
        backups = os.path.join(policy_dir, ".history")
        os.makedirs(backups, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
        shutil.copy2(path, os.path.join(backups, f"{name}.{stamp}"))
    if not content.endswith("\n"):
        content += "\n"
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.replace(tmp, path)


def _append(policy_dir, name, lines):
    current = read_bundle(policy_dir)["files"][name]
    if current and not current.endswith("\n"):
        current += "\n"
    write_file(policy_dir, name, current + "\n".join(lines) + "\n")


def _clean(text):
    return " ".join(str(text).split())[:200]


def add_suppression(policy_dir, sid, track, ip, username, reason):
    """Stop alerts for one SID from (track=by_src) or to (by_dst) an IP/CIDR."""
    sid = int(sid)
    if track not in ("by_src", "by_dst", "by_either"):
        raise ValueError("track must be by_src, by_dst or by_either")
    if ip and not _IP_RE.match(ip):
        raise ValueError("invalid IP or CIDR")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rule = f"suppress gen_id 1, sig_id {sid}"
    if ip:
        rule += f", track {track}, ip {ip}"
    _append(policy_dir, "threshold.config",
            [f"# by {_clean(username)} on {stamp}: {_clean(reason)}", rule])
    return rule


def add_disabled_sid(policy_dir, sid, username, reason):
    sid = int(sid)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    _append(policy_dir, "disable.conf",
            [f"# by {_clean(username)} on {stamp}: {_clean(reason)}", str(sid)])


def disabled_sids(policy_dir):
    text = read_bundle(policy_dir)["files"]["disable.conf"]
    return [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]


def suppressions(policy_dir):
    text = read_bundle(policy_dir)["files"]["threshold.config"]
    return [l.strip() for l in text.splitlines() if l.strip().startswith(("suppress", "threshold", "event_filter", "rate_filter"))]
