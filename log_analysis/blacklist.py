"""
blacklist.py
============

Tracks which IP addresses have already been flagged for a given log
source (auth/apache/ftp), so the same IP is never re-blocked or
re-alerted on every run.

The original script re-opened and linearly re-scanned the whole
blacklist file for every single IP it considered, once per IP
(``check_same_ip``). That is O(n*m) and re-reads the file from disk
every time. Here the blacklist is loaded into an in-memory set once
per run, and membership checks are O(1).
"""

from __future__ import annotations

from pathlib import Path
from typing import Set


class Blacklist:
    """A simple persisted set of IP addresses, one per line."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._ips: Set[str] = set()
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            with self.path.open("r", encoding="utf-8") as f:
                for line in f:
                    ip = line.strip()
                    if ip:
                        self._ips.add(ip)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.touch()

    def __contains__(self, ip: str) -> bool:
        return ip in self._ips

    def __len__(self) -> int:
        return len(self._ips)

    def add(self, ip: str) -> bool:
        """Add `ip` if it's new. Returns True if it was actually added."""
        if ip in self._ips:
            return False
        self._ips.add(ip)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(ip + "\n")
        return True
