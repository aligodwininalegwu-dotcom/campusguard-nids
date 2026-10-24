"""Loads campusguard-nids.yaml and fills in defaults."""

import copy
import os

import yaml

DEFAULT_PATH = "/etc/campusguard-nids/campusguard-nids.yaml"

DEFAULTS = {
    "server": {
        "bind": "127.0.0.1",
        "port": 5000,
        "secret_key": None,
        "database": "/var/lib/campusguard-nids/nids.db",
        "policy_dir": "/etc/campusguard-nids/policy",
        "alert_retention_days": 365,
        "stats_retention_days": 90,
        "sensor_tokens": {},
    },
    "agent": {
        "sensor_name": "sensor",
        "server_url": "http://127.0.0.1:5000",
        "api_token": "",
        "verify_tls": True,
        "eve_file": "/var/log/suricata/eve.json",
        "state_file": "/var/lib/campusguard-nids/agent.state",
        "batch_size": 200,
        "poll_seconds": 1.0,
        "forward_event_types": ["alert", "stats"],
    },
    "rules": {
        "suricata_bin": "suricata",
        "suricata_update_bin": "suricata-update",
        "suricatasc_bin": "suricatasc",
        "suricata_conf": "/etc/suricata/suricata.yaml",
        "local_policy_dir": "/var/lib/campusguard-nids/policy",
        "live_rules_dir": "/var/lib/suricata/rules",
        "archive_dir": "/var/lib/campusguard-nids/rule-archive",
        "keep_archives": 14,
        "sources": ["et/open"],
        "full_update_hours": 24,
    },
    "zones": [],
    "assets": {},
    "notify": {"email": {"enabled": False}},
}


def _merge(base, override):
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load(path=None):
    """Load the config file. CAMPUSGUARD_NIDS_CONFIG overrides the default path."""
    path = path or os.environ.get("CAMPUSGUARD_NIDS_CONFIG", DEFAULT_PATH)
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    cfg = _merge(DEFAULTS, data)
    cfg["_path"] = os.path.abspath(path)
    # Relative paths in the file are resolved against the file's folder, so a
    # development checkout works without touching /etc or /var.
    base = os.path.dirname(cfg["_path"])
    for section, key in [
        ("server", "database"), ("server", "policy_dir"),
        ("agent", "eve_file"), ("agent", "state_file"),
        ("rules", "local_policy_dir"), ("rules", "live_rules_dir"),
        ("rules", "archive_dir"), ("rules", "suricata_conf"),
    ]:
        value = cfg[section].get(key)
        if value and not os.path.isabs(value):
            cfg[section][key] = os.path.normpath(os.path.join(base, value))
    return cfg
