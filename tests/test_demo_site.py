import re
from datetime import datetime, timedelta, timezone

from campusguard_nids import demo_site
from campusguard_nids.enrich import ZoneMap


def test_public_demo_site(tmp_path, monkeypatch):
    monkeypatch.setattr(demo_site.tempfile, "gettempdir", lambda: str(tmp_path))
    app = demo_site.create_demo_app()
    c = app.test_client()
    page = c.get("/login").get_data(as_text=True)
    assert "synthetic sample data" in page and "campusguard-demo" in page
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    resp = c.post("/login", data={"username": "demo", "password": "campusguard-demo", "csrf_token": token})
    assert resp.status_code == 302
    dash = c.get("/").get_data(as_text=True)
    assert "4/4" in dash                       # four healthy demo sensors
    assert c.get("/sensors").status_code == 200
    assert c.get("/users").status_code == 403   # demo account cannot manage users
    # the hosted demo accepts no sensor data
    assert c.post("/api/ingest", json={"events": []}, headers={"X-Sensor": "S1-EDGE",
                  "Authorization": "Bearer dev-token-edge"}).status_code == 401
    db = app.extensions["campusguard_nids"]["db"]
    total, _ = db.query_alerts(limit=1)
    assert 900 <= total <= 940                 # seed data plus any "live" top-up
    assert db.query_alerts(status="resolved", limit=1)[0] > 300


def test_one_click_demo_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(demo_site.tempfile, "gettempdir", lambda: str(tmp_path))
    c = demo_site.create_demo_app().test_client()
    page = c.get("/login").get_data(as_text=True)
    assert "View the demo" in page
    token = re.findall(r'name="csrf_token" value="([^"]+)"', page)[-1]
    resp = c.post("/demo-login", data={"csrf_token": token})
    assert resp.status_code == 302 and c.get("/").status_code == 200


def test_demo_login_route_absent_outside_demo(cfg):
    from campusguard_nids.web.app import create_app
    c = create_app(cfg).test_client()
    page = c.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    assert "View the demo" not in page
    assert c.post("/demo-login", data={"csrf_token": token}).status_code == 404


def test_private_admin_needs_own_secret_key(tmp_path, monkeypatch):
    monkeypatch.setattr(demo_site.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("ADMIN_USERNAME", "owner")
    monkeypatch.setenv("ADMIN_PASSWORD", "a-long-password-1")
    monkeypatch.delenv("DEMO_SECRET_KEY", raising=False)
    db = demo_site.build(demo_site.demo_config())
    assert db.get_user("owner") is None            # refused with the built-in key
    monkeypatch.setenv("DEMO_SECRET_KEY", "x" * 40)
    db = demo_site.build(demo_site.demo_config())
    assert db.get_user("owner")["role"] == "admin"


def test_top_up_adds_alerts_for_the_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(demo_site.tempfile, "gettempdir", lambda: str(tmp_path))
    cfg = demo_site.demo_config()
    db = demo_site.build(cfg)
    zones = ZoneMap(cfg["zones"], cfg["assets"])
    rules = cfg["server"]["policy_dir"] + "/campus-local.rules"
    before = db.query_alerts(limit=1)[0]
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    added = demo_site.top_up(cfg, db, zones, rules, now=later)
    assert 10 <= added <= 40
    assert db.query_alerts(limit=1)[0] == before + added


def test_demo_status_reports_missing_admin_settings(tmp_path, monkeypatch):
    from campusguard_nids import demo_site
    monkeypatch.setattr(demo_site.tempfile, "gettempdir", lambda: str(tmp_path))
    for var in ("ADMIN_USERNAME", "ADMIN_PASSWORD", "DEMO_SECRET_KEY"):
        monkeypatch.delenv(var, raising=False)
    client = demo_site.create_demo_app().test_client()
    body = client.get("/api/demo-status").get_json()
    assert body["admin_account_active"] is False and len(body["problems"]) == 3
    monkeypatch.setenv("ADMIN_USERNAME", "godwin")
    monkeypatch.setenv("ADMIN_PASSWORD", "a-long-enough-password")
    monkeypatch.setenv("DEMO_SECRET_KEY", "k" * 40)
    client = demo_site.create_demo_app().test_client()
    body = client.get("/api/demo-status").get_json()
    assert body["admin_account_active"] is True and body["problems"] == []
    assert "a-long-enough-password" not in str(body)
