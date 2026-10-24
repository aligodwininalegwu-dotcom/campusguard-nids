"""SQLite storage for alerts, sensors, users and the audit trail.

SQLite in WAL mode comfortably handles the alert volume of a tuned campus
sensor grid (thousands of alerts per hour). Bulk protocol logs stay in the
sensors' eve.json / an optional SIEM, not here."""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone

STATUSES = ("new", "investigating", "false_positive", "resolved")

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    sensor TEXT NOT NULL,
    ts TEXT,
    flow_id INTEGER,
    community_id TEXT,
    src_ip TEXT, src_port INTEGER,
    dest_ip TEXT, dest_port INTEGER,
    proto TEXT, app_proto TEXT,
    sid INTEGER, rev INTEGER,
    signature TEXT, category TEXT,
    severity INTEGER, priority INTEGER,
    src_zone TEXT, dest_zone TEXT,
    src_asset TEXT, dest_asset TEXT,
    http_host TEXT, http_url TEXT, dns_query TEXT, tls_sni TEXT,
    payload TEXT,
    raw TEXT,
    status TEXT NOT NULL DEFAULT 'new',
    assigned_to TEXT,
    updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_prio ON alerts(priority, status);
CREATE INDEX IF NOT EXISTS idx_alerts_sid ON alerts(sid);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip);

CREATE TABLE IF NOT EXISTS alert_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    ts TEXT NOT NULL, username TEXT NOT NULL, text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensors (
    name TEXT PRIMARY KEY,
    last_seen TEXT,
    agent_version TEXT,
    uptime INTEGER,
    kernel_packets INTEGER, kernel_drops INTEGER, drop_pct REAL,
    rules_loaded INTEGER, rules_failed INTEGER,
    policy_version TEXT, rules_status TEXT, rules_message TEXT, rules_updated_at TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, username TEXT, action TEXT NOT NULL, detail TEXT
);

CREATE TABLE IF NOT EXISTS notify_state (
    key TEXT PRIMARY KEY, last_sent TEXT NOT NULL
);
"""

ALERT_COLUMNS = (
    "ts", "flow_id", "community_id", "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "app_proto", "sid", "rev", "signature", "category", "severity", "priority",
    "src_zone", "dest_zone", "src_asset", "dest_asset", "http_host", "http_url",
    "dns_query", "tls_sni", "payload",
)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def since_iso(hours):
    then = datetime.now(timezone.utc) - timedelta(hours=hours)
    return then.strftime("%Y-%m-%dT%H:%M:%S")


class Database:
    def __init__(self, path):
        self.path = path
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, exist_ok=True)

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def init(self):
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    # ------------------------------------------------------------ alerts
    def insert_alerts(self, sensor, rows):
        if not rows:
            return 0
        cols = ("received_at", "sensor") + ALERT_COLUMNS + ("raw",)
        sql = f"INSERT INTO alerts ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
        received = now_iso()
        values = [
            (received, sensor) + tuple(row.get(c) for c in ALERT_COLUMNS)
            + (json.dumps(row.get("raw")) if row.get("raw") is not None else None,)
            for row in rows
        ]
        with self.connect() as conn:
            conn.executemany(sql, values)
        return len(values)

    def query_alerts(self, priority=None, status=None, zone=None, sensor=None,
                     search=None, hours=None, sid=None, src_ip=None, limit=100, offset=0):
        where, args = [], []
        if priority:
            where.append("priority = ?")
            args.append(int(priority))
        if status:
            where.append("status = ?")
            args.append(status)
        if zone:
            where.append("(src_zone = ? OR dest_zone = ?)")
            args += [zone, zone]
        if sensor:
            where.append("sensor = ?")
            args.append(sensor)
        if sid:
            where.append("sid = ?")
            args.append(int(sid))
        if src_ip:
            where.append("src_ip = ?")
            args.append(src_ip)
        if hours:
            where.append("ts >= ?")
            args.append(since_iso(float(hours)))
        if search:
            like = f"%{search}%"
            where.append("(signature LIKE ? OR src_ip LIKE ? OR dest_ip LIKE ? OR "
                         "http_host LIKE ? OR dns_query LIKE ? OR tls_sni LIKE ? OR CAST(sid AS TEXT) = ?)")
            args += [like] * 6 + [search]
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with self.connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM alerts {clause}", args).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM alerts {clause} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                args + [int(limit), int(offset)]).fetchall()
        return total, [dict(r) for r in rows]

    def get_alert(self, alert_id):
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None, []
            notes = conn.execute("SELECT * FROM alert_notes WHERE alert_id = ? ORDER BY id",
                                 (alert_id,)).fetchall()
        return dict(row), [dict(n) for n in notes]

    def related_alerts(self, alert, limit=20):
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, signature, src_ip, dest_ip, priority, status FROM alerts "
                "WHERE id != ? AND (src_ip = ? OR dest_ip = ? OR (community_id IS NOT NULL AND community_id = ?)) "
                "ORDER BY ts DESC LIMIT ?",
                (alert["id"], alert["src_ip"], alert["src_ip"], alert["community_id"], limit)).fetchall()
        return [dict(r) for r in rows]

    def set_status(self, alert_ids, status, username):
        if status not in STATUSES:
            raise ValueError(f"bad status {status}")
        ids = [int(i) for i in alert_ids]
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        with self.connect() as conn:
            cur = conn.execute(
                f"UPDATE alerts SET status = ?, assigned_to = COALESCE(assigned_to, ?), updated_at = ? "
                f"WHERE id IN ({marks})", [status, username, now_iso()] + ids)
        return cur.rowcount

    def add_note(self, alert_id, username, text):
        with self.connect() as conn:
            conn.execute("INSERT INTO alert_notes (alert_id, ts, username, text) VALUES (?,?,?,?)",
                         (alert_id, now_iso(), username, text))

    def summary(self, hours=24):
        since = since_iso(hours)
        with self.connect() as conn:
            q = lambda sql, *a: [dict(r) for r in conn.execute(sql, a).fetchall()]
            by_priority = {r["priority"]: r["n"] for r in q(
                "SELECT priority, COUNT(*) n FROM alerts WHERE ts >= ? GROUP BY priority", since)}
            open_high = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE priority = 1 AND status IN ('new','investigating')"
            ).fetchone()[0]
            return {
                "hours": hours,
                "total": sum(by_priority.values()),
                "by_priority": by_priority,
                "open_high": open_high,
                "new": conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'new'").fetchone()[0],
                "top_signatures": q(
                    "SELECT sid, signature, MIN(priority) prio, COUNT(*) n FROM alerts "
                    "WHERE ts >= ? GROUP BY sid, signature ORDER BY n DESC LIMIT 10", since),
                "top_sources": q(
                    "SELECT src_ip, src_zone, src_asset, COUNT(*) n FROM alerts WHERE ts >= ? "
                    "GROUP BY src_ip ORDER BY n DESC LIMIT 10", since),
                "top_targets": q(
                    "SELECT dest_ip, dest_zone, dest_asset, COUNT(*) n FROM alerts WHERE ts >= ? "
                    "GROUP BY dest_ip ORDER BY n DESC LIMIT 10", since),
                "by_zone": q(
                    "SELECT dest_zone zone, COUNT(*) n FROM alerts WHERE ts >= ? "
                    "GROUP BY dest_zone ORDER BY n DESC", since),
                "by_category": q(
                    "SELECT category, COUNT(*) n FROM alerts WHERE ts >= ? "
                    "GROUP BY category ORDER BY n DESC LIMIT 8", since),
                "timeline": q(
                    "SELECT substr(ts, 1, 13) hour, COUNT(*) n, SUM(priority = 1) high FROM alerts "
                    "WHERE ts >= ? GROUP BY hour ORDER BY hour", since),
            }

    def zones_seen(self):
        with self.connect() as conn:
            rows = conn.execute("SELECT DISTINCT dest_zone FROM alerts UNION "
                                "SELECT DISTINCT src_zone FROM alerts").fetchall()
        return sorted(r[0] for r in rows if r[0])

    def purge(self, alert_days):
        cutoff = since_iso(alert_days * 24)
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM alerts WHERE ts < ? AND status != 'investigating'",
                               (cutoff,))
        return cur.rowcount

    # ------------------------------------------------------------ sensors
    def update_sensor_stats(self, sensor, stats_event, agent_version=None):
        stats = stats_event.get("stats", {})
        capture = stats.get("capture", {})
        packets = capture.get("kernel_packets") or (stats.get("decoder") or {}).get("pkts") or 0
        drops = capture.get("kernel_drops") or 0
        drop_pct = round(100.0 * drops / (packets + drops), 3) if (packets + drops) else 0.0
        engines = (stats.get("detect") or {}).get("engines") or [{}]
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO sensors (name, last_seen, agent_version, uptime, kernel_packets, "
                "kernel_drops, drop_pct, rules_loaded, rules_failed) VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen, "
                "agent_version=COALESCE(excluded.agent_version, agent_version), uptime=excluded.uptime, "
                "kernel_packets=excluded.kernel_packets, kernel_drops=excluded.kernel_drops, "
                "drop_pct=excluded.drop_pct, rules_loaded=excluded.rules_loaded, "
                "rules_failed=excluded.rules_failed",
                (sensor, now_iso(), agent_version, stats.get("uptime"), packets, drops, drop_pct,
                 engines[-1].get("rules_loaded"), engines[-1].get("rules_failed")))

    def touch_sensor(self, sensor, agent_version=None):
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO sensors (name, last_seen, agent_version) VALUES (?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen, "
                "agent_version=COALESCE(excluded.agent_version, agent_version)",
                (sensor, now_iso(), agent_version))

    def update_sensor_rules(self, sensor, policy_version, status, message):
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO sensors (name, policy_version, rules_status, rules_message, rules_updated_at) "
                "VALUES (?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET policy_version=excluded.policy_version, "
                "rules_status=excluded.rules_status, rules_message=excluded.rules_message, "
                "rules_updated_at=excluded.rules_updated_at",
                (sensor, policy_version, status, message, now_iso()))

    def sensors(self):
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM sensors ORDER BY name").fetchall()]

    # ------------------------------------------------------------ users
    def add_user(self, username, password_hash, role="analyst"):
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?) "
                "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, "
                "role=excluded.role, active=1",
                (username, password_hash, role, now_iso()))

    def get_user(self, username):
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ? AND active = 1",
                               (username,)).fetchone()
        return dict(row) if row else None

    def users(self):
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, username, role, active, created_at FROM users ORDER BY username")]

    def set_user_active(self, username, active):
        with self.connect() as conn:
            conn.execute("UPDATE users SET active = ? WHERE username = ?", (1 if active else 0, username))

    # ------------------------------------------------------------ audit / notify
    def audit(self, username, action, detail=""):
        with self.connect() as conn:
            conn.execute("INSERT INTO audit (ts, username, action, detail) VALUES (?,?,?,?)",
                         (now_iso(), username, action, detail))

    def audit_log(self, limit=200):
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]

    def notify_due(self, key, cooldown_minutes):
        """True (and records the send) if no notification for key was sent recently."""
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=cooldown_minutes)).isoformat()
        stamp = datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            row = conn.execute("SELECT last_sent FROM notify_state WHERE key = ?", (key,)).fetchone()
            if row and row[0] > cutoff:
                return False
            conn.execute("INSERT INTO notify_state (key, last_sent) VALUES (?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET last_sent = excluded.last_sent", (key, stamp))
        return True
