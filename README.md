# Log-Analysis

Parses Linux **auth.log**, **Apache access.log**, and **vsftpd.log**
files for SSH/FTP brute-force attempts and basic web-attack
signatures, blacklists offending IP addresses, and (optionally) blocks
them with `iptables` and emails an alert.

This is a refactor of the original single-file `Log-Analysis.py`
script into a small, documented, testable Python package, while
keeping the same goal and overall behaviour. See
[What changed and why](#what-changed-and-why) for a side-by-side of
the differences.

## Features

- Detects SSH brute-force attempts (configurable failure threshold)
- Detects suspicious Apache requests (scanners, common attack/injection paths)
- Detects FTP brute-force attempts (vsftpd `FAIL LOGIN`)
- Persistent, deduplicated blacklist per log source — an IP is only
  ever acted on once
- Optional `iptables` blocking and email alerts, **both off and
  dry-run by default** — safe to run anywhere, including this sandbox
- All settings live in one `config.ini`, nothing is hard-coded
- Structured logging (console + log file) instead of silent failures
- Unit tests for the parsing logic
- Bundled sample logs so you can try it immediately, no real server needed

## Project layout

```
log-analysis/
├── main.py                 # entry point: python3 main.py
├── config.ini               # all configuration lives here
├── requirements.txt
├── log_analysis/             # the package
│   ├── config.py             # loads/validates config.ini
│   ├── parsers.py            # pure functions: log text -> {ip: count}
│   ├── blacklist.py           # persisted, deduplicated IP sets
│   ├── firewall.py            # iptables wrapper (validated, dry-run capable)
│   ├── notifier.py            # email alerts via smtplib (dry-run capable)
│   ├── analyzer.py            # wires the above together per log source
│   └── cli.py                 # argparse CLI
├── data/
│   ├── sample_logs/           # demo auth.log / access.log / vsftpd.log
│   └── blacklists/            # generated at runtime (gitignored)
└── tests/
    ├── test_parsers.py
    └── test_blacklist.py
```

## Quick start (safe demo, no setup needed)

```bash
cd log-analysis
python3 main.py --config config.ini -v
```

This runs against the bundled sample logs in `data/sample_logs/`,
with firewall and mail actions disabled, and prints a summary of what
it found, e.g.:

```
=== Log Analysis Summary ===
  [auth] data/sample_logs/auth.log -- ok
      newly blocked: 198.51.100.23
  [apache] data/sample_logs/access.log -- ok
      newly blocked: 198.51.100.40, 192.0.2.99
  [ftp] data/sample_logs/vsftpd.log -- ok
      newly blocked: 192.0.2.150
Total newly blocked IPs: 4
```

Run it again and you'll see `Total newly blocked IPs: 0` — already
blacklisted IPs aren't reported a second time.

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

## CLI usage

```
python3 main.py [-c CONFIG] [--source {all,auth,apache,ftp}] [--dry-run] [-v]

  -c, --config     Path to the INI config file (default: config.ini)
  --source         Which log source to analyze (default: all)
  --dry-run        Force dry-run for this run only, overriding config.ini
                    (no real iptables changes or emails, no matter what
                    the config file says)
  -v, --verbose     Debug-level logging
```

## Configuring for a real server

Edit `config.ini`:

```ini
[paths]
log_dir    = /var/log
auth_log   = auth.log
apache_log = apache2/access.log
ftp_log    = vsftpd.log

[network]
web_server_ip = <your server's public IP>   ; never blacklists itself

[thresholds]
auth_fail_threshold = 5                      ; SSH failures before blocking

[firewall]
enabled  = true
dry_run  = false        ; set to true first to see what WOULD be blocked

[mail]
enabled    = true
dry_run    = false
sender     = log-analysis@yourdomain.com
recipient  = you@yourdomain.com
smtp_host  = localhost
smtp_port  = 25
```

To actually block IPs with `iptables`, the process must run as root on
Linux with `iptables` installed (e.g. via `sudo python3 main.py` or a
root cron job). **Recommendation:** run with `firewall.enabled = true`
and `firewall.dry_run = true` first, check the log output looks
correct, then flip `dry_run = false`.

To schedule it periodically (every 10 minutes, as root):

```cron
*/10 * * * * cd /path/to/log-analysis && /usr/bin/python3 main.py -c config.ini >> /var/log/log_analysis_cron.log 2>&1
```

## What changed and why

| Area | Original | This version | Why |
|---|---|---|---|
| Log parsing | `os.system("cat file \| grep ... \| cut ...")` shell pipelines | Native Python `re` matching on file contents read directly | No extra processes, no shell string-building from log content, easier to unit test |
| Settings | Hard-coded constants at the top of the script (IP, paths, mail address) | `config.ini`, loaded with safe fallback defaults | Deploy/reconfigure without touching code |
| IP -> shell command | IP strings interpolated into an `os.system` shell string | Validated with `ipaddress.IPv4Address` and passed to `subprocess.run([...])` with **no shell** | Defends against malformed/malicious log lines reaching a shell command |
| Duplicate detection | Re-opens and linearly scans the whole blacklist file once per candidate IP | Blacklist loaded into an in-memory `set` once per run | O(1) membership checks instead of O(n) file scans |
| Error handling | `try: ... except: pass` around each log source in `main()` | Per-source try/except with logged warnings; a missing log (e.g. no FTP server installed) is reported, not silently swallowed | You can tell *what* failed and *why* |
| Output | Nothing — actions only visible via `iptables-save` output or arriving emails | Structured logging to console + file, plus a run summary printed at the end | Visibility into what the tool did on each run |
| Blocking/mailing | Always live — no way to test safely | Off by default; even when enabled, dry-run by default | Safe to try anywhere, including CI or a sandbox, before trusting it on a real server |
| Tests | None | `tests/test_parsers.py`, `tests/test_blacklist.py` | Parsing logic can be verified without a real server or real logs |

## Limitations / notes

- `iptables` blocking is IPv4-only and Linux-specific (same scope as the original).
- This tool blocks at the host firewall level; it does not replace a
  dedicated intrusion-prevention tool like `fail2ban` for production
  use, but is a good teaching example of how such a tool works end to end.
- The Apache attack-signature list is a fixed keyword/pattern set
  (kept from the original); it will not catch novel attack patterns
  it wasn't written to recognize.
- A standalone `SSH_Agent.py` honeypot script from the original
  project (a fake SSH listener on a decoy port that firewall-blocks
  anyone who connects to it) was kept out of this refactor's scope,
  per your request to focus on the main log-analysis tool — ask if
  you'd like it brought up to the same standard.
