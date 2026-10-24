from campusguard_nids.db import Database
from campusguard_nids.enrich import ZoneMap, campus_priority, enrich_alert, normalize_ts

from conftest import alert_event


def test_zone_lookup(cfg):
    zones = ZoneMap(cfg["zones"], cfg["assets"])
    assert zones.zone_of("10.10.20.50") == ("Data Centre", "high")
    assert zones.zone_of("10.62.1.1")[0] == "Residence Halls"
    assert zones.zone_of("172.20.0.9")[0] == "Internal (unmapped)"
    assert zones.zone_of("203.0.113.9") == ("External", "low")   # doc range is external
    assert zones.zone_of("not-an-ip")[0] == "Unknown"
    assert zones.asset_of("10.10.20.50")["name"] == "moodle-01"


def test_priority_raised_for_critical_targets():
    assert campus_priority(2, "high") == 1
    assert campus_priority(2, "low") == 2
    assert campus_priority(1, "high") == 1
    assert campus_priority(None, "low") == 3
    assert campus_priority(9, "low") == 4


def test_timestamps_normalised_to_utc():
    assert normalize_ts("2026-10-24T10:00:00.123456+0100") == "2026-10-24T09:00:00.123456+0000"
    assert normalize_ts("2026-10-24T10:00:00.5-0500").startswith("2026-10-24T15:00:00")


def test_enrich_and_store(cfg):
    zones = ZoneMap(cfg["zones"], cfg["assets"])
    row = enrich_alert(alert_event(severity=2, dst="10.10.20.50",
                                   http={"hostname": "elearning", "url": "/login"}), zones)
    assert row["dest_zone"] == "Data Centre" and row["dest_asset"] == "moodle-01"
    assert row["priority"] == 1            # severity 2 on a high-criticality zone
    assert row["http_url"] == "/login"
    db = Database(cfg["server"]["database"])
    db.init()
    assert db.insert_alerts("S1-EDGE", [row]) == 1
    total, rows = db.query_alerts(search="moodle" if False else "10.10.20.50")
    assert total == 1 and rows[0]["sensor"] == "S1-EDGE" and rows[0]["status"] == "new"
    db.set_status([rows[0]["id"]], "investigating", "alice")
    alert, _ = db.get_alert(rows[0]["id"])
    assert alert["status"] == "investigating" and alert["assigned_to"] == "alice"
    summary = db.summary(24 * 365 * 10)
    assert summary["total"] == 1 and summary["open_high"] == 1


def test_sensor_stats_and_drop_rate(cfg):
    db = Database(cfg["server"]["database"])
    db.init()
    db.update_sensor_stats("S1-EDGE", {"stats": {"uptime": 10, "capture": {"kernel_packets": 990, "kernel_drops": 10},
                                                 "detect": {"engines": [{"rules_loaded": 500, "rules_failed": 2}]}}})
    s = db.sensors()[0]
    assert s["drop_pct"] == 1.0 and s["rules_loaded"] == 500 and s["rules_failed"] == 2


def test_notify_cooldown(cfg):
    db = Database(cfg["server"]["database"])
    db.init()
    assert db.notify_due("1000010|1.2.3.4", 30) is True
    assert db.notify_due("1000010|1.2.3.4", 30) is False
    assert db.notify_due("1000010|5.6.7.8", 30) is True
