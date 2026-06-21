"""
log_analysis
============

A small, dependency-free toolkit for detecting brute-force attempts
(SSH, FTP, basic web attacks) by parsing standard Linux log files,
and optionally blocking offending IP addresses with iptables and
sending an email alert.

This package is a refactor of the original single-file "Log-Analysis"
script. The behaviour is the same in spirit, but the implementation is
safer (no shell pipelines built from log content), configurable
(via an .ini file instead of hard-coded constants), testable (pure
parsing functions with no side effects), and runs in a safe "dry-run"
mode by default so nothing is blocked or emailed unless you explicitly
turn that on in the config file.

See README.md for full usage instructions.
"""

__version__ = "2.0.0"
