"""Central server: the SOC dashboard for the ICT security team plus the
JSON API that sensors use to deliver events and fetch the rule policy."""

import csv
import hmac
import io
import json
import logging
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash

from .. import __version__, policy, rulelint
from ..db import STATUSES, Database
from ..enrich import PRIORITY_LABELS, ZoneMap, enrich_alert
from ..notifier import EmailNotifier

log = logging.getLogger("campusguard_nids.web")

STALE_SECONDS = 300
LOGIN_LIMIT = (5, 300)        # 5 failed logins per 5 minutes per client


def create_app(cfg):
    app = Flask(__name__)
    scfg = cfg["server"]
    if not scfg.get("secret_key") or scfg["secret_key"].startswith("CHANGE"):
        raise SystemExit("server.secret_key is not set in campusguard-nids.yaml (use: campusguard-nids gen-token)")
    app.config.update(
        SECRET_KEY=scfg["secret_key"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(scfg.get("secure_cookies", False)),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=20 * 1024 * 1024,
    )
    db = Database(scfg["database"])
    db.init()
    zones = ZoneMap(cfg.get("zones"), cfg.get("assets"))
    notifier = EmailNotifier(cfg, db, scfg.get("public_url"))
    policy_dir = scfg["policy_dir"]
    tokens = {name: str(tok) for name, tok in (scfg.get("sensor_tokens") or {}).items()}
    placeholders = [n for n, t in tokens.items() if t.startswith("CHANGE") or len(t) < 16]
    if placeholders and not scfg.get("demo"):
        raise SystemExit("sensor_tokens for " + ", ".join(placeholders) + " are placeholders or shorter than "
                         "16 characters; generate real ones with: campusguard-nids gen-token")
    failed_logins = defaultdict(list)

    app.extensions["campusguard_nids"] = {"db": db, "cfg": cfg}

    # ---------------------------------------------------------------- helpers
    @app.context_processor
    def inject():
        return {"user": g.get("user"), "version": __version__, "PRIORITY_LABELS": PRIORITY_LABELS,
                "csrf_token": session.get("csrf"), "STATUSES": STATUSES, "demo": scfg.get("demo")}

    @app.template_filter("shortts")
    def shortts(value):
        return (value or "").replace("T", " ")[:19]

    @app.template_filter("label")
    def label(value):
        return str(value or "").replace("_", " ")

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = \
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"
        return resp

    @app.before_request
    def load_user():
        g.user = None
        name = session.get("user")
        if name:
            g.user = db.get_user(name)
            if not g.user:
                session.clear()
        if request.method == "POST" and not request.path.startswith("/api/"):
            sent = request.form.get("csrf_token", "")
            if not session.get("csrf") or not hmac.compare_digest(sent, session["csrf"]):
                if request.endpoint != "login":
                    abort(400, "Form expired - reload the page and try again.")

    def login_required(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not g.user:
                return redirect(url_for("login", next=request.full_path))
            return fn(*a, **kw)
        return wrapper

    def admin_required(fn):
        @wraps(fn)
        @login_required
        def wrapper(*a, **kw):
            if g.user["role"] != "admin":
                abort(403)
            return fn(*a, **kw)
        return wrapper

    def sensor_auth():
        sensor = request.headers.get("X-Sensor", "")
        header = request.headers.get("Authorization", "")
        token = header[7:] if header.startswith("Bearer ") else ""
        expected = tokens.get(sensor)
        if not expected or not token or not hmac.compare_digest(token, expected):
            abort(401)
        return sensor

    def sensor_health(row):
        problems = []
        last = row.get("last_seen")
        age = None
        if last:
            seen = datetime.strptime(last[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - seen).total_seconds()
        if age is None or age > STALE_SECONDS:
            problems.append("not reporting")
        if (row.get("drop_pct") or 0) > 1.0:
            problems.append(f"dropping {row['drop_pct']:.2f}% of packets")
        if row.get("rules_failed"):
            problems.append(f"{row['rules_failed']} rules failed to load")
        if row.get("rules_status") == "failed":
            problems.append("last rule update failed")
        row["age"] = age
        row["problems"] = problems
        row["healthy"] = not problems
        return row

    # ---------------------------------------------------------------- sensor API
    @app.post("/api/ingest")
    def api_ingest():
        sensor = sensor_auth()
        body = request.get_json(silent=True) or {}
        events = body.get("events") or []
        rows, last_stats = [], None
        for event in events:
            kind = event.get("event_type")
            if kind == "alert":
                row = enrich_alert(event, zones)
                row["raw"] = event
                rows.append(row)
            elif kind == "stats":
                last_stats = event
        stored = db.insert_alerts(sensor, rows)
        if last_stats:
            db.update_sensor_stats(sensor, last_stats, body.get("agent_version"))
        else:
            db.touch_sensor(sensor, body.get("agent_version"))
        notifier.handle(sensor, rows)
        return jsonify(ok=True, alerts=stored)

    @app.get("/api/policy")
    def api_policy():
        sensor_auth()
        return jsonify(policy.read_bundle(policy_dir))

    @app.post("/api/rules-status")
    def api_rules_status():
        sensor = sensor_auth()
        body = request.get_json(silent=True) or {}
        db.update_sensor_rules(sensor, body.get("policy_version"), body.get("status"),
                               (body.get("message") or "")[:4000])
        db.audit(f"sensor:{sensor}", "rules-status", f"{body.get('status')} {body.get('policy_version')}")
        return jsonify(ok=True)

    @app.get("/api/health")
    def api_health():
        return jsonify(ok=True, version=__version__)

    # ---------------------------------------------------------------- auth
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            client = request.headers.get("X-Real-IP") or request.remote_addr or "?"
            now = time.time()
            failed_logins[client] = [t for t in failed_logins[client] if now - t < LOGIN_LIMIT[1]]
            if len(failed_logins[client]) >= LOGIN_LIMIT[0]:
                flash("Too many failed logins. Wait 5 minutes and try again.", "error")
                return render_template("login.html"), 429
            username = request.form.get("username", "").strip()
            user = db.get_user(username)
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                session.clear()
                session.permanent = True
                session["user"] = user["username"]
                session["csrf"] = secrets.token_urlsafe(32)
                db.audit(user["username"], "login", client)
                nxt = request.args.get("next", "")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
            failed_logins[client].append(now)
            db.audit(username or "?", "login-failed", client)
            flash("Wrong username or password.", "error")
        session.setdefault("csrf", secrets.token_urlsafe(32))
        return render_template("login.html")

    @app.post("/demo-login")
    def demo_login():
        """Public demo only: one click signs the visitor in as the demo account."""
        demo = scfg.get("demo")
        user = db.get_user(demo["username"]) if demo else None
        if not user:
            abort(404)
        session.clear()
        session["user"] = user["username"]
        session["csrf"] = secrets.token_urlsafe(32)
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    def logout():
        if g.user:
            db.audit(g.user["username"], "logout")
        session.clear()
        return redirect(url_for("login"))

    # ---------------------------------------------------------------- dashboard
    @app.get("/")
    @login_required
    def dashboard():
        hours = request.args.get("hours", 24, type=int)
        hours = hours if hours in (1, 6, 24, 72, 168) else 24
        summary = db.summary(hours)
        sensors = [sensor_health(s) for s in db.sensors()]
        peak = max([t["n"] for t in summary["timeline"]] or [1])
        return render_template("dashboard.html", s=summary, sensors=sensors, peak=peak, hours=hours)

    # ---------------------------------------------------------------- alerts
    def _filters():
        f = {k: request.args.get(k, "").strip() for k in
             ("priority", "status", "zone", "sensor", "search", "hours", "sid", "src_ip")}
        return {k: v for k, v in f.items() if v}

    @app.get("/alerts")
    @login_required
    def alerts():
        f = _filters()
        page = max(request.args.get("page", 1, type=int), 1)
        per_page = 50
        try:
            total, rows = db.query_alerts(limit=per_page, offset=(page - 1) * per_page, **f)
        except ValueError:
            abort(400, "Invalid filter value")
        pages = max((total + per_page - 1) // per_page, 1)
        return render_template("alerts.html", rows=rows, total=total, page=page, pages=pages,
                               f=f, zones=db.zones_seen(), sensors=[s["name"] for s in db.sensors()])

    @app.get("/alerts.csv")
    @login_required
    def alerts_csv():
        _, rows = db.query_alerts(limit=50000, **_filters())
        cols = ["id", "ts", "sensor", "priority", "status", "sid", "signature", "category",
                "src_ip", "src_port", "src_zone", "src_asset", "dest_ip", "dest_port", "dest_zone",
                "dest_asset", "proto", "app_proto", "http_host", "http_url", "dns_query", "tls_sni"]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _csv_safe(v) for k, v in row.items()})
        db.audit(g.user["username"], "export-csv", json.dumps(_filters()))
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=campusguard-nids-alerts.csv"})

    @app.post("/alerts/status")
    @login_required
    def alerts_bulk_status():
        ids = request.form.getlist("ids")
        status = request.form.get("status")
        if status not in STATUSES:
            abort(400)
        n = db.set_status(ids, status, g.user["username"])
        db.audit(g.user["username"], "set-status", f"{status} for {n} alerts: {','.join(ids[:50])}")
        flash(f"{n} alert(s) marked {status.replace('_', ' ')}.", "ok")
        return redirect(request.form.get("back") or url_for("alerts"))

    @app.get("/alerts/<int:alert_id>")
    @login_required
    def alert_detail(alert_id):
        alert, notes = db.get_alert(alert_id)
        if not alert:
            abort(404)
        raw = json.dumps(json.loads(alert["raw"]), indent=2) if alert.get("raw") else ""
        return render_template("alert.html", a=alert, notes=notes, raw=raw,
                               related=db.related_alerts(alert))

    @app.post("/alerts/<int:alert_id>")
    @login_required
    def alert_update(alert_id):
        alert, _ = db.get_alert(alert_id)
        if not alert:
            abort(404)
        status = request.form.get("status")
        note = request.form.get("note", "").strip()
        if status in STATUSES and status != alert["status"]:
            db.set_status([alert_id], status, g.user["username"])
            db.audit(g.user["username"], "set-status", f"{status} for alert {alert_id}")
        if note:
            db.add_note(alert_id, g.user["username"], note[:4000])
        flash("Alert updated.", "ok")
        return redirect(url_for("alert_detail", alert_id=alert_id))

    # ---------------------------------------------------------------- tuning
    @app.post("/tuning/suppress")
    @admin_required
    def tuning_suppress():
        try:
            line = policy.add_suppression(policy_dir, request.form["sid"], request.form.get("track", "by_src"),
                                          request.form.get("ip", "").strip(), g.user["username"],
                                          request.form.get("reason", "").strip() or "no reason given")
        except (KeyError, ValueError) as exc:
            abort(400, str(exc))
        db.audit(g.user["username"], "suppress", line)
        flash(f"Added: {line}. Sensors apply it on their next rule sync.", "ok")
        return redirect(request.form.get("back") or url_for("rules"))

    @app.post("/tuning/disable")
    @admin_required
    def tuning_disable():
        try:
            sid = int(request.form["sid"])
            policy.add_disabled_sid(policy_dir, sid, g.user["username"],
                                    request.form.get("reason", "").strip() or "no reason given")
        except (KeyError, ValueError) as exc:
            abort(400, str(exc))
        db.audit(g.user["username"], "disable-sid", str(sid))
        flash(f"SID {sid} disabled. Sensors apply it on their next rule sync.", "ok")
        return redirect(request.form.get("back") or url_for("rules"))

    # ---------------------------------------------------------------- sensors / rules
    @app.get("/sensors")
    @login_required
    def sensors():
        current = policy.read_bundle(policy_dir)["version"]
        return render_template("sensors.html", sensors=[sensor_health(s) for s in db.sensors()],
                               current=current, configured=sorted(tokens))

    @app.get("/rules")
    @login_required
    def rules():
        bundle = policy.read_bundle(policy_dir)
        parsed, issues = rulelint.lint(bundle["files"]["campus-local.rules"])
        return render_template("rules.html", rules=[r.as_dict() for r in parsed], issues=issues,
                               bundle=bundle, disabled=policy.disabled_sids(policy_dir),
                               suppressions=policy.suppressions(policy_dir),
                               sensors=db.sensors(), files=policy.POLICY_FILES)

    @app.route("/rules/edit/<name>", methods=["GET", "POST"])
    @admin_required
    def rules_edit(name):
        if name not in policy.POLICY_FILES:
            abort(404)
        bundle = policy.read_bundle(policy_dir)
        content, issues = bundle["files"][name], []
        if request.method == "POST":
            content = request.form.get("content", "").replace("\r\n", "\n")
            if name == "campus-local.rules":
                _, issues = rulelint.lint(content)
            if any(i.level == "error" for i in issues):
                flash("Not saved: fix the errors below first.", "error")
            else:
                policy.write_file(policy_dir, name, content)
                db.audit(g.user["username"], "edit-policy", name)
                flash(f"{name} saved. Sensors apply it on their next rule sync.", "ok")
                return redirect(url_for("rules"))
        return render_template("rules_edit.html", name=name, content=content, issues=issues)

    # ---------------------------------------------------------------- admin
    @app.route("/users", methods=["GET", "POST"])
    @admin_required
    def users():
        from werkzeug.security import generate_password_hash
        if request.method == "POST":
            action = request.form.get("action")
            username = request.form.get("username", "").strip()
            if action == "add":
                password = request.form.get("password", "")
                role = request.form.get("role", "analyst")
                if not username or len(password) < 10 or role not in ("admin", "analyst"):
                    flash("Username required, password at least 10 characters.", "error")
                else:
                    db.add_user(username, generate_password_hash(password), role)
                    db.audit(g.user["username"], "add-user", f"{username} ({role})")
                    flash(f"User {username} saved.", "ok")
            elif action in ("disable", "enable") and username and username != g.user["username"]:
                db.set_user_active(username, action == "enable")
                db.audit(g.user["username"], f"{action}-user", username)
                flash(f"User {username} {action}d.", "ok")
            return redirect(url_for("users"))
        return render_template("users.html", users=db.users())

    @app.post("/users/test-email")
    @admin_required
    def test_email():
        try:
            notifier.send_test(g.user["username"])
            db.audit(g.user["username"], "test-email", "ok")
            flash("Test e-mail sent. Check the security mailbox.", "ok")
        except Exception as exc:
            db.audit(g.user["username"], "test-email", f"failed: {exc}")
            flash(f"Test e-mail failed: {exc}", "error")
        return redirect(url_for("users"))

    @app.route("/account", methods=["GET", "POST"])
    @login_required
    def account():
        from werkzeug.security import check_password_hash, generate_password_hash
        if request.method == "POST":
            current = request.form.get("current", "")
            new = request.form.get("new", "")
            row = db.get_user(g.user["username"])
            if not row or not check_password_hash(row["password_hash"], current):
                flash("Current password is wrong.", "error")
            elif len(new) < 10 or new == current:
                flash("New password must be at least 10 characters and different from the current one.", "error")
            elif new != request.form.get("confirm", ""):
                flash("The two new passwords do not match.", "error")
            else:
                db.add_user(g.user["username"], generate_password_hash(new), row["role"])
                db.audit(g.user["username"], "change-password", "")
                flash("Password changed.", "ok")
                return redirect(url_for("account"))
        return render_template("account.html", email_enabled=notifier.enabled)

    @app.get("/audit")
    @admin_required
    def audit():
        return render_template("audit.html", entries=db.audit_log(500))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def error_page(err):
        return render_template("error.html", err=err), err.code

    return app


def _csv_safe(value):
    """Stop spreadsheet formula injection from attacker-controlled fields."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value
