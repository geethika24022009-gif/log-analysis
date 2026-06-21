"""
config.py
=========

Loads and validates settings from an INI config file, with sane
fallback defaults so the tool can run "out of the box" against the
bundled sample logs in dry-run mode.

Why a config file instead of hard-coded constants?
----------------------------------------------------
The original script hard-coded paths, the server's own IP address,
and the mail recipient directly in the source file. That means every
deployment requires editing the script itself. Here, all of that
lives in ``config.ini`` (or a path you pass with ``--config``), so the
code never has to change between environments.
"""

from __future__ import annotations

import configparser
import dataclasses
import os
from pathlib import Path


@dataclasses.dataclass
class PathsConfig:
    log_dir: str = "/var/log"
    auth_log: str = "auth.log"
    apache_log: str = "apache2/access.log"
    ftp_log: str = "vsftpd.log"
    data_dir: str = "./data"
    blacklist_dir: str = "./data/blacklists"

    @property
    def auth_log_path(self) -> str:
        return os.path.join(self.log_dir, self.auth_log)

    @property
    def apache_log_path(self) -> str:
        return os.path.join(self.log_dir, self.apache_log)

    @property
    def ftp_log_path(self) -> str:
        return os.path.join(self.log_dir, self.ftp_log)


@dataclasses.dataclass
class NetworkConfig:
    # The server's own public IP. Apache/FTP log lines that mention this
    # IP are skipped so the tool never blacklists its own host.
    web_server_ip: str = ""


@dataclasses.dataclass
class ThresholdConfig:
    # Minimum number of failed SSH attempts from one IP before it is
    # considered a brute-force attack. Apache/FTP matches are treated
    # as suspicious on the first hit, matching the original tool's
    # behaviour.
    auth_fail_threshold: int = 5


@dataclasses.dataclass
class FirewallConfig:
    enabled: bool = False
    dry_run: bool = True


@dataclasses.dataclass
class MailConfig:
    enabled: bool = False
    dry_run: bool = True
    sender: str = "log-analysis@localhost"
    recipient: str = ""
    smtp_host: str = "localhost"
    smtp_port: int = 25


@dataclasses.dataclass
class GeneralConfig:
    log_level: str = "INFO"
    log_file: str = "log_analysis.log"


@dataclasses.dataclass
class AppConfig:
    paths: PathsConfig = dataclasses.field(default_factory=PathsConfig)
    network: NetworkConfig = dataclasses.field(default_factory=NetworkConfig)
    thresholds: ThresholdConfig = dataclasses.field(default_factory=ThresholdConfig)
    firewall: FirewallConfig = dataclasses.field(default_factory=FirewallConfig)
    mail: MailConfig = dataclasses.field(default_factory=MailConfig)
    general: GeneralConfig = dataclasses.field(default_factory=GeneralConfig)


def _get_bool(parser: configparser.ConfigParser, section: str, key: str, fallback: bool) -> bool:
    if parser.has_option(section, key):
        return parser.getboolean(section, key)
    return fallback


def _get_int(parser: configparser.ConfigParser, section: str, key: str, fallback: int) -> int:
    if parser.has_option(section, key):
        return parser.getint(section, key)
    return fallback


def _get_str(parser: configparser.ConfigParser, section: str, key: str, fallback: str) -> str:
    if parser.has_option(section, key):
        return parser.get(section, key)
    return fallback


def load_config(config_path: str | os.PathLike) -> AppConfig:
    """
    Load an AppConfig from an INI file.

    Missing files, sections, or keys all fall back to safe defaults
    (dry-run, no real blocking/mailing) rather than raising, so a
    freshly cloned copy of this project still runs.
    """
    parser = configparser.ConfigParser()
    defaults = AppConfig()

    if config_path and Path(config_path).exists():
        parser.read(config_path)

    cfg = AppConfig(
        paths=PathsConfig(
            log_dir=_get_str(parser, "paths", "log_dir", defaults.paths.log_dir),
            auth_log=_get_str(parser, "paths", "auth_log", defaults.paths.auth_log),
            apache_log=_get_str(parser, "paths", "apache_log", defaults.paths.apache_log),
            ftp_log=_get_str(parser, "paths", "ftp_log", defaults.paths.ftp_log),
            data_dir=_get_str(parser, "paths", "data_dir", defaults.paths.data_dir),
            blacklist_dir=_get_str(parser, "paths", "blacklist_dir", defaults.paths.blacklist_dir),
        ),
        network=NetworkConfig(
            web_server_ip=_get_str(parser, "network", "web_server_ip", defaults.network.web_server_ip),
        ),
        thresholds=ThresholdConfig(
            auth_fail_threshold=_get_int(
                parser, "thresholds", "auth_fail_threshold", defaults.thresholds.auth_fail_threshold
            ),
        ),
        firewall=FirewallConfig(
            enabled=_get_bool(parser, "firewall", "enabled", defaults.firewall.enabled),
            dry_run=_get_bool(parser, "firewall", "dry_run", defaults.firewall.dry_run),
        ),
        mail=MailConfig(
            enabled=_get_bool(parser, "mail", "enabled", defaults.mail.enabled),
            dry_run=_get_bool(parser, "mail", "dry_run", defaults.mail.dry_run),
            sender=_get_str(parser, "mail", "sender", defaults.mail.sender),
            recipient=_get_str(parser, "mail", "recipient", defaults.mail.recipient),
            smtp_host=_get_str(parser, "mail", "smtp_host", defaults.mail.smtp_host),
            smtp_port=_get_int(parser, "mail", "smtp_port", defaults.mail.smtp_port),
        ),
        general=GeneralConfig(
            log_level=_get_str(parser, "general", "log_level", defaults.general.log_level),
            log_file=_get_str(parser, "general", "log_file", defaults.general.log_file),
        ),
    )

    Path(cfg.paths.blacklist_dir).mkdir(parents=True, exist_ok=True)
    return cfg
