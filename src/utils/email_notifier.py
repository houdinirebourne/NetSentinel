"""
NetSentinel — Email Alert Notifier
=====================================
Sends email notifications when anomaly alerts are triggered.
Uses Python's built-in smtplib — no extra dependencies required.

Security: Password is read from env var NETSENTINEL_SMTP_PASSWORD first,
          falls back to config.yaml only if env var is not set.
"""

import logging
import os
import smtplib
import threading
import time
from email.mime.text import MIMEText
from datetime import datetime

import yaml

logger = logging.getLogger("netsentinel.utils.email_notifier")


class EmailNotifier:
    """Sends alert emails via SMTP when anomalies are detected."""

    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path, "r") as f:
            cfg = yaml.safe_load(f).get("email", {})

        self.enabled = cfg.get("enabled", False)
        self.smtp_server = cfg.get("smtp_server", "smtp.gmail.com")
        self.smtp_port = cfg.get("smtp_port", 587)
        self.sender = cfg.get("sender", "")
        self.password = os.environ.get("NETSENTINEL_SMTP_PASSWORD", cfg.get("password", ""))
        self.recipient = cfg.get("recipient", "")

        # Rate limiting: max 1 email per IP per 5 minutes
        self._last_email_sent: dict[str, float] = {}
        self._email_cooldown = 300  # seconds

    def send_alert(self, source_ip: str, alert_data: dict):
        """Send an email alert in a background thread. Rate-limited per IP."""
        if not self.enabled:
            return

        # Rate limit check
        now = time.time()
        if now - self._last_email_sent.get(source_ip, 0) < self._email_cooldown:
            logger.debug(f"Email cooldown active for {source_ip}, skipping")
            return
        self._last_email_sent[source_ip] = now

        # Non-blocking: send in background thread so worker isn't delayed
        threading.Thread(
            target=self._do_send,
            args=(source_ip, alert_data),
            daemon=True,
        ).start()

    def _do_send(self, source_ip: str, alert_data: dict):
        """Actual SMTP send — runs in background thread."""
        subject = f"🚨 NetSentinel Alert — {source_ip} blocked"
        body = (
            f"Anomaly detected at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"Source IP : {source_ip}\n"
            f"Port      : {alert_data.get('dest_port', '?')}\n"
            f"Protocol  : {alert_data.get('proto', '?')}\n"
            f"Score     : {alert_data.get('anomaly_score', '?')}\n"
            f"Action    : BLOCKED (TTL 180s)\n"
        )

        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = self.sender
        msg["To"] = self.recipient

        try:
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as srv:
                srv.starttls()
                srv.login(self.sender, self.password)
                srv.send_message(msg)
            logger.info(f"Alert email sent to {self.recipient} for IP {source_ip}")
        except Exception as e:
            logger.warning(f"Email send failed (non-fatal): {e}")
