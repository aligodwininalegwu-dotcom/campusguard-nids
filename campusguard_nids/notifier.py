"""E-mail notification for high-priority alerts, rate limited per
signature + source so an attack burst produces one message, not thousands."""

import logging
import os
import smtplib
import threading
from email.message import EmailMessage

from .enrich import PRIORITY_LABELS

log = logging.getLogger("campusguard_nids.notify")


class EmailNotifier:
    def __init__(self, cfg, db, public_url=None):
        self.c = (cfg.get("notify") or {}).get("email") or {}
        self.db = db
        self.public_url = public_url

    @property
    def enabled(self):
        return bool(self.c.get("enabled")) and bool(self.c.get("recipients"))

    def wanted(self, row):
        return row.get("priority") is not None and row["priority"] <= int(self.c.get("max_priority", 1))

    def handle(self, sensor, rows):
        """Pick alerts worth an e-mail and send them in the background."""
        if not self.enabled:
            return []
        due = [r for r in rows if self.wanted(r) and
               self.db.notify_due(f"{r.get('sid')}|{r.get('src_ip')}", int(self.c.get("cooldown_minutes", 30)))]
        if due:
            threading.Thread(target=self._send_safe, args=(sensor, due), daemon=True).start()
        return due

    def build_message(self, sensor, rows):
        msg = EmailMessage()
        first = rows[0]
        label = PRIORITY_LABELS.get(first["priority"], "?")
        msg["Subject"] = f"[CampusGuard NIDS][{label}] {first['signature']}" + \
            (f" (+{len(rows) - 1} more)" if len(rows) > 1 else "")
        msg["From"] = self.c.get("sender")
        msg["To"] = ", ".join(self.c.get("recipients"))
        lines = [f"Sensor: {sensor}", ""]
        for r in rows:
            lines += [
                f"[{PRIORITY_LABELS.get(r['priority'], '?')}] {r['signature']} (sid {r['sid']})",
                f"  time    : {r['ts']}",
                f"  source  : {r['src_ip']}:{r.get('src_port') or ''}  zone={r['src_zone']}"
                + (f"  host={r['src_asset']}" if r.get("src_asset") else ""),
                f"  target  : {r['dest_ip']}:{r.get('dest_port') or ''}  zone={r['dest_zone']}"
                + (f"  host={r['dest_asset']}" if r.get("dest_asset") else ""),
                f"  category: {r.get('category')}",
                "",
            ]
        if self.public_url:
            lines.append(f"Open the dashboard: {self.public_url.rstrip('/')}/alerts?priority=1&status=new")
        lines.append("Further alerts for the same signature and source are held back for "
                     f"{self.c.get('cooldown_minutes', 30)} minutes.")
        msg.set_content("\n".join(lines))
        return msg

    def send_test(self, requested_by):
        """Send a test message now (not in the background) so the caller sees any error."""
        if not self.enabled:
            raise RuntimeError("e-mail notification is not enabled in campusguard-nids.yaml "
                               "(notify.email.enabled and recipients)")
        msg = EmailMessage()
        msg["Subject"] = "[CampusGuard NIDS] Test message"
        msg["From"] = self.c.get("sender")
        msg["To"] = ", ".join(self.c.get("recipients"))
        msg.set_content(f"This is a test message from CampusGuard NIDS, requested by {requested_by}.\n"
                        "If you can read it, high-priority alert e-mails will reach this mailbox.")
        self.send(msg)

    def _send_safe(self, sensor, rows):
        try:
            self.send(self.build_message(sensor, rows))
        except Exception as exc:  # never let mail problems stop ingest
            log.error("e-mail notification failed: %s", exc)

    def send(self, msg):
        host, port = self.c.get("smtp_host"), int(self.c.get("smtp_port", 587))
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            if self.c.get("starttls", True):
                smtp.starttls()
            password = os.environ.get(self.c.get("password_env") or "", "")
            if self.c.get("username") and password:
                smtp.login(self.c["username"], password)
            smtp.send_message(msg)
        log.info("sent alert e-mail: %s", msg["Subject"])
