"""
analyzer.py
===========

`LogAnalyzer` ties together config, parsers, the blacklist, the
firewall wrapper, and the notifier into the same three checks the
original script ran (SSH auth, Apache, FTP), but as testable methods
on a class instead of a flat script with a single `main()`.

Each `analyze_*` method:
  1. Reads the relevant log file (skips quietly if it's missing/unreadable,
     logging a warning -- a single missing log, e.g. no FTP server
     installed, should never crash the whole run).
  2. Parses it into IP -> hit-count.
  3. Decides which IPs cross the threshold for that log type.
  4. For any IP not already blacklisted: blacklists it, asks the
     firewall to block it, and sends a notification.

It returns a `RunSummary` so callers (e.g. the CLI) can print/log a
clear report of what happened, instead of the original's silent
"catch all exceptions and pass" approach.
"""

from __future__ import annotations

import dataclasses
import logging
from pathlib import Path
from typing import List

from .blacklist import Blacklist
from .config import AppConfig
from .firewall import Firewall, FirewallError
from .notifier import Notifier, NotifierError
from .parsers import parse_apache_log, parse_auth_log, parse_ftp_log

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class SourceResult:
    source: str  # "auth" | "apache" | "ftp"
    log_path: str
    read_ok: bool
    new_blocks: List[str] = dataclasses.field(default_factory=list)
    error: str | None = None


@dataclasses.dataclass
class RunSummary:
    results: List[SourceResult] = dataclasses.field(default_factory=list)

    @property
    def total_new_blocks(self) -> int:
        return sum(len(r.new_blocks) for r in self.results)


def _read_log(path: str) -> str | None:
    p = Path(path)
    if not p.exists():
        logger.warning("Log file not found, skipping: %s", path)
        return None
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Could not read log file %s: %s", path, exc)
        return None


class LogAnalyzer:
    def __init__(self, config: AppConfig):
        self.config = config
        self.firewall = Firewall(enabled=config.firewall.enabled, dry_run=config.firewall.dry_run)
        self.notifier = Notifier(
            enabled=config.mail.enabled,
            dry_run=config.mail.dry_run,
            sender=config.mail.sender,
            recipient=config.mail.recipient,
            smtp_host=config.mail.smtp_host,
            smtp_port=config.mail.smtp_port,
        )
        bl_dir = Path(config.paths.blacklist_dir)
        self.auth_blacklist = Blacklist(bl_dir / "blacklist_auth.txt")
        self.apache_blacklist = Blacklist(bl_dir / "blacklist_apache.txt")
        self.ftp_blacklist = Blacklist(bl_dir / "blacklist_ftp.txt")

    def _handle_offender(self, blacklist: Blacklist, ip: str, subject: str, body: str) -> bool:
        """Blacklist + block + notify for one IP. Returns True if newly blocked."""
        if ip in blacklist:
            return False
        if not blacklist.add(ip):
            return False
        try:
            self.firewall.block_ip(ip)
        except FirewallError as exc:
            logger.error("Firewall error for %s: %s", ip, exc)
        try:
            self.notifier.notify(subject, body)
        except NotifierError as exc:
            logger.error("Notifier error for %s: %s", ip, exc)
        return True

    def analyze_auth(self) -> SourceResult:
        path = self.config.paths.auth_log_path
        result = SourceResult(source="auth", log_path=path, read_ok=False)
        content = _read_log(path)
        if content is None:
            return result
        result.read_ok = True

        counts = parse_auth_log(content)
        threshold = self.config.thresholds.auth_fail_threshold
        for ip, count in counts.items():
            if count < threshold:
                continue
            subject = "Virtual Server SSH Attempts"
            body = f"Someone is trying brute-force! [{ip}] tried {count} times and was blocked."
            if self._handle_offender(self.auth_blacklist, ip, subject, body):
                result.new_blocks.append(ip)
        return result

    def analyze_apache(self) -> SourceResult:
        path = self.config.paths.apache_log_path
        result = SourceResult(source="apache", log_path=path, read_ok=False)
        content = _read_log(path)
        if content is None:
            return result
        result.read_ok = True

        counts = parse_apache_log(content, web_server_ip=self.config.network.web_server_ip)
        for ip in counts:
            subject = "Virtual Server WEB Attacks"
            body = f"Someone is trying web attacks! [{ip}] was blocked."
            if self._handle_offender(self.apache_blacklist, ip, subject, body):
                result.new_blocks.append(ip)
        return result

    def analyze_ftp(self) -> SourceResult:
        path = self.config.paths.ftp_log_path
        result = SourceResult(source="ftp", log_path=path, read_ok=False)
        content = _read_log(path)
        if content is None:
            return result
        result.read_ok = True

        counts = parse_ftp_log(content, web_server_ip=self.config.network.web_server_ip)
        for ip in counts:
            subject = "Virtual Server FTP Attacks"
            body = f"Someone is trying FTP attacks! [{ip}] was blocked."
            if self._handle_offender(self.ftp_blacklist, ip, subject, body):
                result.new_blocks.append(ip)
        return result

    def run_all(self) -> RunSummary:
        summary = RunSummary()
        for fn in (self.analyze_auth, self.analyze_apache, self.analyze_ftp):
            summary.results.append(fn())
        self.firewall.save()
        return summary
