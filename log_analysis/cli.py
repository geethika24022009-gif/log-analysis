"""
cli.py
======

Command-line entry point. Replaces the original's bare
``if __name__ == "__main__": main()`` (no flags at all) with a small
argparse interface, plus structured logging instead of bare
``print``/silent ``except: pass``.
"""

from __future__ import annotations

import argparse
import logging
import sys

from .analyzer import LogAnalyzer, RunSummary
from .config import load_config


def _setup_logging(level_name: str, log_file: str | None, verbose: bool) -> None:
    level = logging.DEBUG if verbose else getattr(logging, level_name.upper(), logging.INFO)
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        try:
            handlers.append(logging.FileHandler(log_file))
        except OSError:
            # Non-fatal: if the log file location isn't writable
            # (e.g. permissions), keep going with console-only logging.
            pass
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def _print_summary(summary: RunSummary) -> None:
    print("\n=== Log Analysis Summary ===")
    for result in summary.results:
        status = "ok" if result.read_ok else "skipped (log not found/readable)"
        print(f"  [{result.source}] {result.log_path} -- {status}")
        if result.new_blocks:
            print(f"      newly blocked: {', '.join(result.new_blocks)}")
    print(f"Total newly blocked IPs: {summary.total_new_blocks}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analysis",
        description=(
            "Parse auth/Apache/FTP logs for brute-force and web-attack patterns, "
            "and (optionally) blacklist + firewall-block + email-alert on offending IPs."
        ),
    )
    parser.add_argument(
        "-c", "--config",
        default="config.ini",
        help="Path to the INI config file (default: config.ini in the current directory).",
    )
    parser.add_argument(
        "--source",
        choices=["all", "auth", "apache", "ftp"],
        default="all",
        help="Which log source to analyze (default: all).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Force dry-run mode for this invocation, regardless of the config file "
             "(no real iptables changes or emails are sent).",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable debug-level logging.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    config = load_config(args.config)
    _setup_logging(config.general.log_level, config.general.log_file, args.verbose)

    if args.dry_run:
        config.firewall.dry_run = True
        config.mail.dry_run = True

    logger = logging.getLogger("log_analysis.cli")
    logger.info("Starting log analysis (source=%s, firewall_enabled=%s, firewall_dry_run=%s)",
                args.source, config.firewall.enabled, config.firewall.dry_run)

    analyzer = LogAnalyzer(config)

    if args.source == "all":
        summary = analyzer.run_all()
    else:
        method = {
            "auth": analyzer.analyze_auth,
            "apache": analyzer.analyze_apache,
            "ftp": analyzer.analyze_ftp,
        }[args.source]
        summary = RunSummary(results=[method()])

    _print_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
