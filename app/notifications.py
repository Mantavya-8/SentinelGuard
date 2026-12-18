import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from urllib.parse import urlsplit

import requests

from .config import env_int


def dispatch(conn):
    webhook = os.getenv("SENTINELGUARD_WEBHOOK_URL", "")
    smtp = os.getenv("SENTINELGUARD_SMTP_HOST", "")
    minimum = os.getenv("SENTINELGUARD_NOTIFY_MINIMUM", "high")
    if minimum not in {"high", "critical"}:
        return
    channels = {"webhook": webhook, "email": smtp}
    for channel, destination in channels.items():
        if not destination:
            continue
        now = int(time.time())
        with conn:
            conn.execute(
                """INSERT OR IGNORE INTO deliveries(notification_id,channel)
                   SELECT n.id,? FROM notifications n JOIN alerts a ON a.id=n.alert_id
                   WHERE n.acknowledged=0 AND n.created>=? AND (a.severity=? OR a.severity='critical')
                   AND NOT EXISTS(SELECT 1 FROM deliveries d WHERE d.notification_id=n.id AND d.channel=?)
                   LIMIT 30""", (channel, now - 86400, minimum, channel))
        jobs = conn.execute(
            """SELECT d.notification_id,a.id AS alert_id,a.severity,d.attempts FROM deliveries d
               JOIN notifications n ON n.id=d.notification_id JOIN alerts a ON a.id=n.alert_id
               WHERE d.channel=? AND d.status IN ('pending','retry') AND n.acknowledged=0
               AND d.next_at<=? ORDER BY d.notification_id LIMIT 5""", (channel, now)).fetchall()
        for job in jobs:
            attempt = job["attempts"] + 1
            with conn:
                claimed = conn.execute(
                    """UPDATE deliveries SET attempts=?,status=?,next_at=? WHERE notification_id=?
                       AND channel=? AND attempts=? AND status IN ('pending','retry')""",
                    (attempt, "failed" if attempt >= 3 else "retry", now + 30 * attempt,
                     job["notification_id"], channel, job["attempts"])).rowcount
            if not claimed:
                continue
            try:
                deliver(channel, destination, job["alert_id"], job["severity"])
            except (ValueError, OSError, requests.RequestException, smtplib.SMTPException):
                continue
            with conn:
                conn.execute("UPDATE deliveries SET status='sent' WHERE notification_id=? AND channel=?",
                             (job["notification_id"], channel))


def deliver(channel, destination, alert_id, level):
    if channel == "webhook":
        url = urlsplit(destination)
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError("Webhook configuration requires HTTPS")
        with requests.post(destination, json={"alert_id": alert_id, "severity": level},
                           timeout=(2, 4), allow_redirects=False, stream=True) as response:
            if not 200 <= response.status_code < 300:
                raise ValueError("Webhook delivery failed")
        return
    sender = os.environ.get("SENTINELGUARD_SMTP_FROM")
    recipient = os.environ.get("SENTINELGUARD_SMTP_TO")
    if not sender or not recipient:
        raise ValueError("Configure SMTP sender and recipient")
    message = EmailMessage()
    message["From"], message["To"] = sender, recipient
    message["Subject"] = f"SentinelGuard {level} alert"
    message.set_content(f"Review SentinelGuard alert #{alert_id}.")
    with smtplib.SMTP_SSL(destination, env_int("SENTINELGUARD_SMTP_PORT", 465, 1, 65535), timeout=5,
                         context=ssl.create_default_context()) as smtp:
        username = os.getenv("SENTINELGUARD_SMTP_USER")
        if username:
            smtp.login(username, os.getenv("SENTINELGUARD_SMTP_PASSWORD", ""))
        smtp.send_message(message)
