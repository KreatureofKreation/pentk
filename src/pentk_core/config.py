"""Configuration loader for pentk.

Reads TOML config from PENTK_HOME (defaults to ~/.pentk/) and secrets from env.
Creates the config file with safe defaults on first run.
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

DEFAULT_CONFIG_TOML = '''# pentk configuration. Generated on first run.
# Restart pentk after editing.

[proxy]
# Default: Tor SOCKS5 on localhost. Install with `sudo apt install tor` and
# start with `sudo systemctl start tor`. Tor doesn't need a username/password.
#
# Swap to an authenticated SOCKS5 provider (PrivadoVPN, Mullvad, IVPN, etc.)
# by changing host/port here AND setting PENTK_PROXY_USER / PENTK_PROXY_PASS
# in .env. The egress dropdown in the GUI is labeled "Tor / SOCKS5" but works
# against whatever proxy you configure here.
host = "127.0.0.1"
port = 9050

[defaults]
egress = "privado"        # "privado" (use [proxy] above) or "direct"
beginner_mode = true
nmap_timing = "T2"        # T0..T5 (T2 = polite/quiet)
ffuf_threads = 50

[paths]
# All paths are relative to PENTK_HOME unless absolute.
db = "pentk.db"
loot = "loot"
screenshots = "screenshots"
payloads = "payloads"
wordlists = "wordlists"
logs = "logs"
backups = "backups"
'''


@dataclass(frozen=True)
class Config:
    home: Path
    proxy_host: str
    proxy_port: int
    proxy_user: str | None
    proxy_pass: str | None
    default_egress: Literal["privado", "direct"]
    beginner_mode: bool
    nmap_timing: str
    ffuf_threads: int
    db_path: Path


def _resolve_home() -> Path:
    home_env = os.environ.get("PENTK_HOME")
    if home_env:
        return Path(home_env).expanduser()
    return Path.home() / ".pentk"


def load_config() -> Config:
    home = _resolve_home()
    home.mkdir(parents=True, exist_ok=True)

    config_path = home / "config.toml"
    if not config_path.exists():
        config_path.write_text(DEFAULT_CONFIG_TOML)

    with config_path.open("rb") as f:
        data = tomllib.load(f)

    proxy = data.get("proxy", {})
    defaults = data.get("defaults", {})
    paths = data.get("paths", {})

    db_value = paths.get("db", "pentk.db")
    db_path = Path(db_value)
    if not db_path.is_absolute():
        db_path = home / db_path

    return Config(
        home=home,
        proxy_host=proxy.get("host", "127.0.0.1"),
        proxy_port=int(proxy.get("port", 9050)),
        proxy_user=os.environ.get("PENTK_PROXY_USER"),
        proxy_pass=os.environ.get("PENTK_PROXY_PASS"),
        default_egress=defaults.get("egress", "privado"),
        beginner_mode=bool(defaults.get("beginner_mode", True)),
        nmap_timing=defaults.get("nmap_timing", "T2"),
        ffuf_threads=int(defaults.get("ffuf_threads", 50)),
        db_path=db_path,
    )
