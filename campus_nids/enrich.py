"""Adds campus context to a Suricata alert: network zone, asset name and the
campus priority (Suricata severity adjusted by how critical the target is)."""

import ipaddress
from datetime import datetime, timezone

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%f+0000"
CRITICALITY_RANK = {"high": 3, "medium": 2, "low": 1}
PRIORITY_LABELS = {1: "High", 2: "Medium", 3: "Low", 4: "Info"}
# RFC 1918 / ULA. (ipaddress.is_private also covers documentation and other
# special ranges, which on a campus link are external traffic.)
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


class ZoneMap:
    def __init__(self, zones, assets=None):
        self._zones = []
        for zone in zones or []:
            nets = [ipaddress.ip_network(c, strict=False) for c in zone.get("cidrs", [])]
            self._zones.append((zone["name"], zone.get("criticality", "low"), nets))
        self._assets = {str(ip): info for ip, info in (assets or {}).items()}

    def zone_of(self, ip):
        """Return (zone name, criticality). Unknown public IPs are 'External'."""
        try:
            addr = ipaddress.ip_address(ip)
        except (TypeError, ValueError):
            return "Unknown", "low"
        for name, crit, nets in self._zones:
            if any(addr in net for net in nets):
                return name, crit
        if any(addr in net for net in INTERNAL_NETS if net.version == addr.version) \
                or addr.is_loopback or addr.is_link_local:
            return "Internal (unmapped)", "medium"
        return "External", "low"

    def asset_of(self, ip):
        return self._assets.get(str(ip))


def campus_priority(suricata_severity, dest_criticality):
    """Suricata severity is 1 (high) .. 4 (info). An attack on a high
    criticality zone (data centre, admin) is raised one level."""
    try:
        prio = int(suricata_severity)
    except (TypeError, ValueError):
        prio = 3
    prio = min(max(prio, 1), 4)
    if dest_criticality == "high" and prio > 1:
        prio -= 1
    return prio


def enrich_alert(event, zones):
    """Flatten an EVE 'alert' event into the row stored in the database."""
    alert = event.get("alert", {})
    src, dst = event.get("src_ip"), event.get("dest_ip")
    src_zone, _ = zones.zone_of(src)
    dst_zone, dst_crit = zones.zone_of(dst)
    src_asset, dst_asset = zones.asset_of(src), zones.asset_of(dst)
    return {
        "ts": normalize_ts(event.get("timestamp")),
        "flow_id": event.get("flow_id"),
        "community_id": event.get("community_id"),
        "src_ip": src,
        "src_port": event.get("src_port"),
        "dest_ip": dst,
        "dest_port": event.get("dest_port"),
        "proto": event.get("proto"),
        "app_proto": event.get("app_proto"),
        "sid": alert.get("signature_id"),
        "rev": alert.get("rev"),
        "signature": alert.get("signature", ""),
        "category": alert.get("category", ""),
        "severity": alert.get("severity"),
        "priority": campus_priority(alert.get("severity"), dst_crit),
        "src_zone": src_zone,
        "dest_zone": dst_zone,
        "src_asset": src_asset["name"] if src_asset else None,
        "dest_asset": dst_asset["name"] if dst_asset else None,
        "http_host": (event.get("http") or {}).get("hostname"),
        "http_url": (event.get("http") or {}).get("url"),
        "dns_query": _dns_query(event),
        "tls_sni": (event.get("tls") or {}).get("sni"),
        "payload": event.get("payload_printable"),
    }


def normalize_ts(value):
    """Suricata writes local time with an offset (2026-10-24T09:15:02.1234+0100).
    Store everything in UTC so sensors in different setups sort together."""
    if not value:
        return datetime.now(timezone.utc).strftime(TS_FORMAT)
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime(TS_FORMAT)


def _dns_query(event):
    dns = event.get("dns") or {}
    if "rrname" in dns:
        return dns["rrname"]
    queries = dns.get("queries") or []
    return queries[0].get("rrname") if queries else None
