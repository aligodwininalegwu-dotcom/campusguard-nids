"""Public demonstration site: the real dashboard filled with synthetic data.

Used for the hosted demo (Vercel, see api/index.py). The database lives in
the temp folder and is rebuilt whenever a new server instance starts, so the
demo is always fresh and nothing a visitor does persists. Only demo.py's
synthetic events are shown - never real campus traffic.

Environment variables:
    DEMO_SECRET_KEY   session signing key (set it in the host's settings)
    DEMO_PASSWORD     password of the public 'demo' account (default below)
    ADMIN_USERNAME    optional private admin account for the owner; only
    ADMIN_PASSWORD    created when DEMO_SECRET_KEY is also set, because a
                      known signing key would let anyone forge its session
"""

import os
import random
import shutil
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone

from werkzeug.security import generate_password_hash

from . import config, demo, policy
from .db import Database
from .enrich import ZoneMap, enrich_alert

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO_USER = "demo"
DEFAULT_PASSWORD = "campusguard-demo"
SENSORS = ("S1-EDGE", "S2-DATACENTRE", "S3-ACADEMIC", "S4-WIRELESS")
TOP_UP_EVERY = 60          # seconds between checks for "new" live alerts

_lock = threading.Lock()
_last_top_up = 0.0


def _sensor_for(row):
    """Which campus sensor would have seen this alert."""
    zones = (row["src_zone"], row["dest_zone"])
    if "Data Centre" in zones:
        return "S2-DATACENTRE"
    if "Wireless" in zones or "Residence Halls" in zones:
        return "S4-WIRELESS"
    if "Academic Buildings" in zones or "Administration" in zones or "Computer Labs" in zones:
        return "S3-ACADEMIC"
    return "S1-EDGE"


def _store(db, zones, events):
    by_sensor = {}
    for event in events:
        if event.get("event_type") != "alert":
            continue
        row = enrich_alert(event, zones)
        row["raw"] = event
        by_sensor.setdefault(_sensor_for(row), []).append(row)
    for sensor, rows in by_sensor.items():
        db.insert_alerts(sensor, rows)


def _sensor_heartbeat(db, rng, policy_dir):
    version = policy.read_bundle(policy_dir)["version"]
    for i, sensor in enumerate(SENSORS):
        packets = rng.randint(2_000_000_000, 9_000_000_000) // (i + 1)
        db.update_sensor_stats(sensor, demo.make_stats(datetime.now(timezone.utc), packets,
                                                       packets // rng.randint(3000, 9000), 42_513),
                               "1.0.0")
        db.update_sensor_rules(sensor, version, "ok", "applied")


def _triage_history(db):
    """Older alerts look worked on: resolved, false positive, or in progress."""
    rng = random.Random(42)
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=10)).strftime("%Y-%m-%dT%H:%M:%S")
    with db.connect() as conn:
        old = [r[0] for r in conn.execute("SELECT id FROM alerts WHERE ts < ?", (cutoff,))]
    buckets = {"resolved": [], "false_positive": [], "investigating": []}
    for alert_id in old:
        roll = rng.random()
        if roll < 0.70:
            buckets["resolved"].append(alert_id)
        elif roll < 0.82:
            buckets["false_positive"].append(alert_id)
        elif roll < 0.86:
            buckets["investigating"].append(alert_id)
    for status, ids in buckets.items():
        db.set_status(ids, status, "ict-security")
    for alert_id in buckets["resolved"][:40]:
        db.add_note(alert_id, "ict-security", "Source blocked at the border firewall; target checked, no compromise.")
    for alert_id in buckets["false_positive"][:15]:
        db.add_note(alert_id, "ict-security", "Authorised activity (ICT staff). Suppression requested.")


def build(cfg):
    """Create and fill the demo database. Returns the Database."""
    db = Database(cfg["server"]["database"])
    db.init()
    zones = ZoneMap(cfg["zones"], cfg["assets"])
    rules = os.path.join(cfg["server"]["policy_dir"], "campus-local.rules")
    db.add_user(DEMO_USER, generate_password_hash(os.environ.get("DEMO_PASSWORD", DEFAULT_PASSWORD)), "analyst")
    admin_user = os.environ.get("ADMIN_USERNAME", "").strip()
    admin_pass = os.environ.get("ADMIN_PASSWORD", "")
    if admin_user and len(admin_pass) >= 10 and os.environ.get("DEMO_SECRET_KEY") \
            and admin_user != DEMO_USER:
        db.add_user(admin_user, generate_password_hash(admin_pass), "admin")
    total, _ = db.query_alerts(limit=1)
    if total == 0:
        _store(db, zones, demo.generate(rules, count=900, hours=24 * 7, seed=2026))
        _triage_history(db)
        _sensor_heartbeat(db, random.Random(7), cfg["server"]["policy_dir"])
    return db


def top_up(cfg, db, zones, rules_path, now=None):
    """Add the alerts that 'arrived' since the newest one, so every visit
    looks live. Called at most once a minute per server instance."""
    now = now or datetime.now(timezone.utc)
    _, latest = db.query_alerts(limit=1)
    if not latest:
        return 0
    last = datetime.strptime(latest[0]["ts"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    gap = (now - last).total_seconds()
    if gap < 120:
        return 0
    rng = random.Random()
    sigs = demo.load_signatures(rules_path)
    sids = [s for s in demo.WEIGHTS if s in sigs]
    weights = [demo.WEIGHTS[s] for s in sids]
    count = min(int(gap / 600) + 1, 40)          # roughly one alert per 10 minutes
    events = []
    for i in range(count):
        when = last + timedelta(seconds=rng.uniform(1, gap))
        sid = rng.choices(sids, weights)[0]
        events.append(demo.make_alert(rng, when, sid, sigs[sid], 3 * 10**15 + int(when.timestamp() * 1000) + i))
    _store(db, zones, events)
    _sensor_heartbeat(db, rng, cfg["server"]["policy_dir"])
    return count


def demo_config():
    cfg = config.load(os.path.join(ROOT, "config", "dev.yaml"))
    work = os.path.join(tempfile.gettempdir(), "campusguard-demo")
    policy_dir = os.path.join(work, "policy")
    if not os.path.isdir(policy_dir):
        shutil.copytree(os.path.join(ROOT, "policy"), policy_dir)
    cfg["server"].update(
        database=os.path.join(work, "demo.db"),
        policy_dir=policy_dir,
        secret_key=os.environ.get("DEMO_SECRET_KEY") or "campusguard-public-demo-key",
        secure_cookies=bool(os.environ.get("VERCEL")),
        demo={"username": DEMO_USER, "password": os.environ.get("DEMO_PASSWORD", DEFAULT_PASSWORD)},
        sensor_tokens={},          # the hosted demo accepts no sensor data
    )
    return cfg


def create_demo_app():
    from .web.app import create_app

    cfg = demo_config()
    with _lock:
        db = build(cfg)
    app = create_app(cfg)
    zones = ZoneMap(cfg["zones"], cfg["assets"])
    rules_path = os.path.join(cfg["server"]["policy_dir"], "campus-local.rules")

    @app.before_request
    def _live():
        global _last_top_up
        if time.time() - _last_top_up < TOP_UP_EVERY:
            return
        with _lock:
            if time.time() - _last_top_up >= TOP_UP_EVERY:
                _last_top_up = time.time()
                top_up(cfg, db, zones, rules_path)

    @app.get("/api/demo-status")
    def demo_status():
        """Tells the site owner whether the optional admin settings reached this deployment.
        Shows only yes/no answers, never a value."""
        name = os.environ.get("ADMIN_USERNAME", "").strip()
        password = os.environ.get("ADMIN_PASSWORD", "")
        has_key = bool(os.environ.get("DEMO_SECRET_KEY"))
        problems = []
        if not name:
            problems.append("ADMIN_USERNAME is missing")
        if len(password) < 10:
            problems.append("ADMIN_PASSWORD is missing or shorter than 10 characters")
        if not has_key:
            problems.append("DEMO_SECRET_KEY is missing")
        if name == DEMO_USER:
            problems.append("ADMIN_USERNAME must not be 'demo'")
        return {"admin_account_active": not problems, "custom_secret_key": has_key,
                "problems": problems}

    return app
