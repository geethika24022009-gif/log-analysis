"""
parsers.py
==========

Pure, side-effect-free functions that turn raw log text into a count
of suspicious IP addresses.

Design notes
------------
The original script built shell pipelines like::

    cat auth.log | grep 'sshd.*fail' | grep -ho 'rhost=\\w*.\\w*.\\w*.\\w*' | cut -c 7-

and ran them with ``os.system``. That has two problems:

1. It shells out to ``grep``/``cut`` for things Python's own ``re``
   module does natively and faster, with no extra processes.
2. Building a shell command string out of file contents (even
   indirectly, via the IPs it later passes to ``iptables``) is a
   classic shell-injection smell, and is fragile to quoting issues.

Here, log files are read directly and matched with compiled regular
expressions in Python. Every function below takes a string (the log
contents) and returns a ``collections.Counter`` mapping each matched
IP address to how many times it occurred. They have no side effects
and do not touch the filesystem or network, which makes them trivial
to unit test (see ``tests/test_parsers.py``).
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter

IPV4_PATTERN = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"

# Matches the common PAM-style "rhost=1.2.3.4" failure line, as well as
# the more common OpenSSH "Failed password ... from 1.2.3.4 port NNN"
# line, so the tool works against more real-world auth.log formats
# than the original (which only matched the rhost= style).
_AUTH_FAIL_RHOST_RE = re.compile(r"rhost=(" + IPV4_PATTERN + r")")
_AUTH_FAIL_FROM_RE = re.compile(r"\bfrom (" + IPV4_PATTERN + r")\b")
_SSHD_FAIL_LINE_RE = re.compile(r"sshd.*fail", re.IGNORECASE)

_FTP_FAIL_LINE_RE = re.compile(r"FAIL LOGIN")
_IPV4_RE = re.compile(IPV4_PATTERN)

# Same suspicious-keyword/payload set as the original tool's
# grepApache1, kept as one compiled pattern.
_APACHE_SUSPICIOUS_RE = re.compile(
    r"scan|script|prompt|bash|admin|root|command|manager|login|sql|db|database|myadmin|mysql"
    r"|administrator|pma|PMA|setup|=+UNION+ALL+select+NULL+--+|AND\+1%3D2\+--\+|OR\+1%3D1\+--\+"
    r"|response\.write%28100%2C000\*100%2C000%29"
    r"|%27%3Bprint%28chr%28122%29\.chr%2897%29|cat\+%2Fetc%2Fpasswd%26",
    re.IGNORECASE,
)


def is_valid_ipv4(candidate: str) -> bool:
    """Return True if `candidate` is a syntactically valid IPv4 address.

    Used as a defensive check before any IP string is ever handed to a
    shell command (e.g. iptables), so malformed log content can never
    smuggle extra shell tokens through.
    """
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ValueError:
        return False


def parse_auth_log(content: str) -> Counter:
    """Count failed-SSH-login source IPs from an auth.log's contents."""
    counts: Counter = Counter()
    for line in content.splitlines():
        if not _SSHD_FAIL_LINE_RE.search(line):
            continue
        match = _AUTH_FAIL_RHOST_RE.search(line) or _AUTH_FAIL_FROM_RE.search(line)
        if match:
            ip = match.group(1)
            if is_valid_ipv4(ip):
                counts[ip] += 1
    return counts


def parse_apache_log(content: str, web_server_ip: str = "") -> Counter:
    """Count source IPs of requests matching known attack/scan signatures.

    `web_server_ip` (the box's own address) is excluded so the tool
    never blacklists itself, e.g. from health checks or reverse-proxy
    headers that happen to contain its own IP.
    """
    counts: Counter = Counter()
    for line in content.splitlines():
        if not _APACHE_SUSPICIOUS_RE.search(line):
            continue
        for ip in _IPV4_RE.findall(line):
            if ip == web_server_ip:
                continue
            if is_valid_ipv4(ip):
                counts[ip] += 1
    return counts


def parse_ftp_log(content: str, web_server_ip: str = "") -> Counter:
    """Count source IPs of FAIL LOGIN lines from a vsftpd log."""
    counts: Counter = Counter()
    for line in content.splitlines():
        if not _FTP_FAIL_LINE_RE.search(line):
            continue
        for ip in _IPV4_RE.findall(line):
            if ip == web_server_ip:
                continue
            if is_valid_ipv4(ip):
                counts[ip] += 1
    return counts
