"""
notifier.py
===========

Sends an email alert when an IP gets blocked, using Python's built-in
`smtplib` instead of shelling out to the system `mail` command (the
original script piped an `echo` straight into `mail -s ...`, which
depends on a locally configured MTA and is another instance of
building shell strings from log-derived data).

Like `firewall.Firewall`, this is "dry-run by default": unless
`enabled=True` and `dry_run=False` in the config, calling `notify()`
just logs what would have been sent.
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

logger = logging.getLogger(__name__)


class NotifierError(Exception):
    """Raised when sending an email alert fails."""


class Notifier:
    def __init__(
        self,
        enabled: bool = False,
        dry_run: bool = True,
        sender: str = "log-analysis@localhost",
        recipient: str = "",
        smtp_host: str = "localhost",
        smtp_port: int = 25,
    ):
        self.enabled = enabled
        self.dry_run = dry_run
        self.sender = sender
        self.recipient = recipient
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port

    def notify(self, subject: str, body: str) -> bool:
        """Send (or simulate sending) an alert email. Returns True if sent."""
        if not self.enabled or not self.recipient:
            logger.info("[mail disabled] %s :: %s", subject, body)
            return False

        if self.dry_run:
            logger.info("[dry-run] would email %s -- subject=%r body=%r", self.recipient, subject, body)
            return True

        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = self.sender
        message["To"] = self.recipient
        message.set_content(body)

        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as smtp:
                smtp.send_message(message)
            logger.info("Sent alert email to %s: %s", self.recipient, subject)
        except (OSError, smtplib.SMTPException) as exc:
            raise NotifierError(f"Failed to send alert email: {exc}") from exc
        return True
