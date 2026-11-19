import re

import pytest
from werkzeug.security import generate_password_hash

from campusguard_nids import demo, policy
from campusguard_nids.web.app import create_app

from conftest import alert_event

AUTH = {"Authorization": "Bearer tok-edge-0123456789abcdef", "X-Sensor": "S1-EDGE"}


@pytest.fixture
def app(cfg):
    app = create_app(cfg)
    db = app.extensions["campusguard_nids"]["db"]
    db.add_user("admin", generate_password_hash("correct-horse-1"), "admin")
    db.add_user("analyst", generate_password_hash("correct-horse-2"), "analyst")
    return app


def login(client, user="admin", password="correct-horse-1"):
    page = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    resp = client.post("/login", data={"username": user, "password": password, "csrf_token": token})
    assert resp.status_code == 302
    # the session (and its CSRF token) is replaced at login
    page = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def test_ingest_requires_valid_sensor_token(app):
    c = app.test_client()
    assert c.post("/api/ingest", json={"events": []}).status_code == 401
    bad = dict(AUTH, Authorization="Bearer wrong")
    assert c.post("/api/ingest", json={"events": []}, headers=bad).status_code == 401
    other = dict(AUTH, **{"X-Sensor": "S9-UNKNOWN"})
    assert c.post("/api/ingest", json={"events": []}, headers=other).status_code == 401


def test_ingest_stores_alerts_and_stats(app):
    c = app.test_client()
    events = [alert_event(), alert_event(sid=1000040, severity=3, src="10.60.4.4", dst="203.0.113.8"),
              {"event_type": "stats", "stats": {"capture": {"kernel_packets": 1000, "kernel_drops": 0}}}]
    resp = c.post("/api/ingest", json={"events": events, "agent_version": "1.0.0"}, headers=AUTH)
    assert resp.get_json() == {"ok": True, "alerts": 2}
    db = app.extensions["campusguard_nids"]["db"]
    total, rows = db.query_alerts()
    assert total == 2
    assert {r["src_zone"] for r in rows} == {"External", "Residence Halls"}
    assert db.sensors()[0]["kernel_packets"] == 1000


def test_policy_api_serves_bundle(app):
    c = app.test_client()
    body = c.get("/api/policy", headers=AUTH).get_json()
    assert "sid:1000010" in body["files"]["campus-local.rules"] and len(body["version"]) == 16
    c.post("/api/rules-status", json={"policy_version": body["version"], "status": "ok", "message": "applied"},
           headers=AUTH)
    assert app.extensions["campusguard_nids"]["db"].sensors()[0]["rules_status"] == "ok"


def test_pages_need_login(app):
    c = app.test_client()
    for path in ("/", "/alerts", "/sensors", "/rules", "/users"):
        resp = c.get(path)
        assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_login_lockout(app):
    c = app.test_client()
    c.get("/login")
    for _ in range(5):
        c.post("/login", data={"username": "admin", "password": "nope"})
    assert c.post("/login", data={"username": "admin", "password": "correct-horse-1"}).status_code == 429


def test_full_triage_flow(app, cfg):
    c = app.test_client()
    events = demo.generate(cfg["server"]["policy_dir"] + "/campus-local.rules", count=120, seed=7)
    assert c.post("/api/ingest", json={"events": events}, headers=AUTH).get_json()["alerts"] == 120
    token = login(c)
    for path in ("/", "/?hours=168", "/alerts", "/alerts?priority=1&status=new", "/alerts?search=1000001",
                 "/sensors", "/rules", "/users", "/audit", "/rules/edit/threshold.config"):
        resp = c.get(path)
        assert resp.status_code == 200, path
        assert "Content-Security-Policy" in resp.headers
    page = c.get("/alerts").get_data(as_text=True)
    alert_id = int(re.search(r'/alerts/(\d+)"', page).group(1))
    assert c.get(f"/alerts/{alert_id}").status_code == 200
    # POST without CSRF token is refused
    assert c.post(f"/alerts/{alert_id}", data={"status": "resolved"}).status_code == 400
    c.post(f"/alerts/{alert_id}", data={"status": "resolved", "note": "checked, benign", "csrf_token": token})
    db = app.extensions["campusguard_nids"]["db"]
    alert, notes = db.get_alert(alert_id)
    assert alert["status"] == "resolved" and notes[0]["text"] == "checked, benign"
    c.post("/tuning/suppress", data={"sid": alert["sid"], "track": "by_src", "ip": alert["src_ip"],
                                     "reason": "test", "csrf_token": token})
    assert any(str(alert["sid"]) in s for s in policy.suppressions(cfg["server"]["policy_dir"]))
    csv_text = c.get("/alerts.csv").get_data(as_text=True)
    assert csv_text.startswith("id,ts,sensor") and csv_text.count("\n") == 121


def test_rule_editor_rejects_bad_rules(app, cfg):
    c = app.test_client()
    token = login(c)
    resp = c.post("/rules/edit/campus-local.rules",
                  data={"content": 'alert tcp any any -> any 80 (msg:"x"; sid:5;)', "csrf_token": token})
    assert "Not saved" in resp.get_data(as_text=True)
    assert "sid:1000010" in policy.read_bundle(cfg["server"]["policy_dir"])["files"]["campus-local.rules"]


def test_analyst_cannot_tune_or_manage_users(app):
    c = app.test_client()
    token = login(c, "analyst", "correct-horse-2")
    assert c.get("/users").status_code == 403
    assert c.post("/tuning/disable", data={"sid": 1000040, "reason": "x", "csrf_token": token}).status_code == 403


def test_csv_formula_injection_is_neutralised(app):
    c = app.test_client()
    c.post("/api/ingest", json={"events": [alert_event(http={"hostname": "=HYPERLINK(\"x\")", "url": "/"})]},
           headers=AUTH)
    login(c)
    assert "'=HYPERLINK" in c.get("/alerts.csv").get_data(as_text=True)
