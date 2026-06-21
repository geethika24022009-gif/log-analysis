#!/usr/bin/env python3
"""
Run with:  python3 main.py [--config config.ini] [--source all|auth|apache|ftp] [--dry-run] [-v]

This thin wrapper just calls into the log_analysis package's CLI, so
the project can be run directly from the repo root without installing
it, e.g.:

    python3 main.py --config config.ini -v
"""
from log_analysis.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
