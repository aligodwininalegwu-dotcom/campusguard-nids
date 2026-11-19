"""Administrator features: users, audit log, rule editor, own password, test e-mail."""
import html
import re
import socketserver
import threading
import time

import pytest
from werkzeug.security import generate_password_hash

from campusguard_nids.web.app import create_app

from conftest import alert_event
from test_web import AUTH, login


@pytest.fixture
def app(cfg):
    app = create_app(cfg)
    db = app.extensions["campusguard_nids"]["db"]
    db.add_user("admin", generate_password_hash("correct-horse-1"), "admin")
    db.add_user("analyst", generate_password_hash("correct-horse-2"), "analyst")
    return app


def db_of(app):
    return app.extensions["campusguard_nids"]["db"]


def test_admin_adds_and_disables_user(app):
    c = app.test_client()
    csrf = login(c)
    c.post("/users", data={"csrf_token": csrf, "action": "add", "username": "newbie",
                           "password": "long-enough-pass", "role": "analyst"})
    assert any(u["username"] == "newbie" for u in db_of(app).users())
    login(app.test_client(), "newbie", "long-enough-pass")      # the new user can sign in
    c.post("/users", data={"csrf_token": csrf, "action": "disable", "username": "newbie"})
    assert db_of(app).get_user("newbie") is None                # disabled users cannot sign in
    c.post("/users", data={"csrf_token": csrf, "action": "disable", "username": "admin"})
    assert db_of(app).get_user("admin") is not None             # cannot disable yourself


def test_short_password_and_bad_role_rejected(app):
    c = app.test_client()
    csrf = login(c)
    c.post("/users", data={"csrf_token": csrf, "action": "add", "username": "x",
                           "password": "short", "role": "analyst"})
    c.post("/users", data={"csrf_token": csrf, "action": "add", "username": "y",
                           "password": "long-enough-pass", "role": "root"})
    assert not any(u["username"] in ("x", "y") for u in db_of(app).users())


def test_audit_log_records_admin_actions_and_is_admin_only(app):
    c = app.test_client()
    csrf = login(c)
    c.post("/users", data={"csrf_token": csrf, "action": "add", "username": "bob",
                           "password": "long-enough-pass", "role": "analyst"})
    page = c.get("/audit").get_data(as_text=True)
    assert "add-user" in page and "bob" in page
    a = app.test_client()
    login(a, "analyst", "correct-horse-2")
    assert a.get("/audit").status_code == 403
    assert a.get("/users").status_code == 403


def test_rule_editor_saves_valid_policy_and_audits(app):
    c = app.test_client()
    csrf = login(c)
    page = c.get("/rules/edit/campus-local.rules").get_data(as_text=True)
    text = html.unescape(re.search(r"<textarea[^>]*>(.*?)</textarea>", page, re.S).group(1))
    resp = c.post("/rules/edit/campus-local.rules",
                  data={"csrf_token": csrf, "content": text + "\n# edited by test\n"})
    assert resp.status_code == 302
    assert "edited by test" in c.get("/rules/edit/campus-local.rules").get_data(as_text=True)
    assert any(e["action"] == "edit-policy" for e in db_of(app).audit_log())


def test_unknown_policy_file_is_404(app):
    c = app.test_client()
    login(c)
    assert c.get("/rules/edit/evil.rules").status_code == 404
    assert c.get("/rules/edit/..%2F..%2Fetc%2Fpasswd").status_code == 404


def test_change_own_password(app):
    c = app.test_client()
    csrf = login(c, "analyst", "correct-horse-2")
    bad = c.post("/account", data={"csrf_token": csrf, "current": "wrong",
                                   "new": "brand-new-pass-1", "confirm": "brand-new-pass-1"})
    assert b"Current password is wrong" in bad.data
    mismatch = c.post("/account", data={"csrf_token": csrf, "current": "correct-horse-2",
                                        "new": "brand-new-pass-1", "confirm": "other"})
    assert b"do not match" in mismatch.data
    ok = c.post("/account", data={"csrf_token": csrf, "current": "correct-horse-2",
                                  "new": "brand-new-pass-1", "confirm": "brand-new-pass-1"})
    assert ok.status_code == 302
    login(app.test_client(), "analyst", "brand-new-pass-1")
    assert any(e["action"] == "change-password" and e["username"] == "analyst"
               for e in db_of(app).audit_log())


def test_each_sensor_token_only_works_for_its_own_sensor(cfg):
    cfg["server"]["sensor_tokens"]["S2-DATACENTRE"] = "tok-dc-0123456789abcdef"
    app = create_app(cfg)
    c = app.test_client()
    body = {"events": [alert_event()]}
    dc = {"Authorization": "Bearer tok-dc-0123456789abcdef", "X-Sensor": "S2-DATACENTRE"}
    spoof = {"Authorization": "Bearer tok-dc-0123456789abcdef", "X-Sensor": "S1-EDGE"}
    assert c.post("/api/ingest", json=body, headers=dc).status_code == 200
    assert c.post("/api/ingest", json=body, headers=spoof).status_code == 401
    assert c.post("/api/ingest", json=body, headers=AUTH).status_code == 200
    assert {a["sensor"] for a in db_of(app).query_alerts()[1]} == {"S1-EDGE", "S2-DATACENTRE"}


def test_placeholder_tokens_are_refused(cfg):
    cfg["server"]["sensor_tokens"] = {"S1-EDGE": "CHANGE-token-edge"}
    with pytest.raises(SystemExit):
        create_app(cfg)


# ------------------------------------------------- e-mail over a real SMTP conversation
class _Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        def w(s):
            self.wfile.write((s + "\r\n").encode())
        w("220 test ESMTP")
        data, in_data = [], False
        for raw in self.rfile:
            line = raw.decode().rstrip("\r\n")
            if in_data:
                if line == ".":
                    in_data = False
                    self.server.mails.append("\n".join(data))
                    data = []
                    w("250 queued")
                else:
                    data.append(line)
                continue
            cmd = line.upper()
            if cmd.startswith(("EHLO", "HELO")):
                w("250 test")
            elif cmd.startswith("DATA"):
                in_data = True
                w("354 go")
            elif cmd.startswith("QUIT"):
                w("221 bye")
                return
            else:
                w("250 ok")


@pytest.fixture
def smtp():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Smtp)
    srv.mails = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def enable_mail(cfg, srv):
    cfg["notify"]["email"].update(enabled=True, smtp_host="127.0.0.1", smtp_port=srv.server_address[1],
                                  starttls=False, username="", sender="nids@campus.test",
                                  recipients=["security@campus.test"])


def test_test_email_button_delivers_message(cfg, smtp):
    enable_mail(cfg, smtp)
    app = create_app(cfg)
    db_of(app).add_user("admin", generate_password_hash("correct-horse-1"), "admin")
    c = app.test_client()
    csrf = login(c)
    c.post("/users/test-email", data={"csrf_token": csrf})
    assert len(smtp.mails) == 1 and "Test message" in smtp.mails[0]


def test_high_priority_alert_sends_one_email_per_burst(cfg, smtp):
    enable_mail(cfg, smtp)
    app = create_app(cfg)
    c = app.test_client()
    for _ in range(5):                                          # the same attack five times
        c.post("/api/ingest", json={"events": [alert_event()]}, headers=AUTH)
    for _ in range(50):
        if smtp.mails:
            break
        time.sleep(0.1)
    time.sleep(0.5)
    assert len(smtp.mails) == 1                                 # rate limited
    assert "TEST sig 1000010" in smtp.mails[0]


def test_test_email_reports_failure_when_disabled(app):
    c = app.test_client()
    csrf = login(c)
    page = c.post("/users/test-email", data={"csrf_token": csrf}, follow_redirects=True)
    assert b"not enabled" in page.data
