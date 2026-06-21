"""
firewall.py
===========

Wraps the actual `iptables` blocking action behind a small class so
the rest of the code never has to know (or care) whether a real
firewall rule gets added.

Safety notes
------------
* IP addresses are validated with `parsers.is_valid_ipv4` *before*
  being placed into a subprocess argument list, so log content can
  never inject extra shell tokens (the original script built a single
  shell string and passed it to `os.system`, which is unnecessary and
  riskier than using `subprocess.run` with an argument list and no
  shell).
* `subprocess.run(..., shell=False)` is used, so there's no shell
  parsing involved at all.
* Real blocking only happens when both `enabled=True` and
  `dry_run=False` -- the default config ships with blocking disabled
  entirely, and even when "enabled" the default is still dry-run.
"""

from __future__ import annotations

import logging
import subprocess

from .parsers import is_valid_ipv4

logger = logging.getLogger(__name__)


class FirewallError(Exception):
    """Raised when an iptables command fails."""


class Firewall:
    def __init__(self, enabled: bool = False, dry_run: bool = True):
        self.enabled = enabled
        self.dry_run = dry_run

    def block_ip(self, ip: str) -> bool:
        """
        Block `ip` via iptables (DROP all inbound traffic from it).

        Returns True if a rule was (or would have been, in dry-run)
        applied. Returns False if firewall actions are disabled
        entirely, or if `ip` fails validation.
        """
        if not is_valid_ipv4(ip):
            logger.warning("Refusing to block invalid IP address: %r", ip)
            return False

        if not self.enabled:
            logger.info("[firewall disabled] would block %s", ip)
            return False

        if self.dry_run:
            logger.info("[dry-run] would run: iptables -A INPUT -s %s -j DROP", ip)
            return True

        command = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
        try:
            subprocess.run(command, check=True, capture_output=True, text=True)
            logger.info("Blocked %s via iptables", ip)
        except FileNotFoundError as exc:
            raise FirewallError("iptables not found on this system") from exc
        except subprocess.CalledProcessError as exc:
            raise FirewallError(f"iptables failed for {ip}: {exc.stderr}") from exc
        return True

    def save(self) -> None:
        """Persist current rules (equivalent to `iptables-save`)."""
        if not self.enabled or self.dry_run:
            logger.info("[dry-run/disabled] would run: iptables-save")
            return
        try:
            subprocess.run(["iptables-save"], check=True, capture_output=True, text=True)
        except (FileNotFoundError, subprocess.CalledProcessError) as exc:
            raise FirewallError(f"iptables-save failed: {exc}") from exc
