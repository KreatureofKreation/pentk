# pentk Foundation Implementation Plan (Plan 1 of 5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a walking skeleton of pentk that can (a) run an nmap scan against a lab target via the browser, (b) record loot (creds, hashes, files) and screenshots tied to the scan, and (c) display a knowledge sidebar + glossary skeleton ready for content fill in Plan 4. Egress routes through PrivadoVPN SOCKS5 (or direct), live output streams to phone over Tailscale.

**Architecture:** Three Python packages (`pentk_core` pure logic, `pentk_runner` subprocess + tool wrappers, `pentk_api` FastAPI HTTP/WS) plus a single static HTML page served by FastAPI. SQLite (WAL) for state. One tool wrapper (nmap) wired end-to-end to prove the design before adding the rest. Loot / screenshot / knowledge surfaces shipped as empty-but-functional shells so Plans 2–4 plug in instead of retrofitting.

**Tech Stack:** Python 3.11+, FastAPI, uvicorn[standard], SQLAlchemy 2.0 (sync session, async-ready), Pydantic 2, pytest, lxml, httpx (for egress check), HTML + HTMX + Tailwind CDN, nmap, proxychains4. Targets WSL2 Ubuntu 24.04 inside Windows 11.

**Spec:** [docs/superpowers/specs/2026-04-25-pentk-design.md](../specs/2026-04-25-pentk-design.md)

**Repo root assumed at:** `C:\Users\kreat\New App Idea\` (also reachable from WSL as `/mnt/c/Users/kreat/New App Idea/`). Engineer should `cd` into a WSL-native path (e.g. `~/projects/pentk`) for development to avoid Windows file-permission slowness; final code can live anywhere on the WSL filesystem.

---

## Prerequisites (one-time, before Task 1)

The engineer must verify these before starting. They are **not** plan tasks (no commit needed) but the plan assumes them present.

```bash
# Inside WSL2 Ubuntu 24.04
sudo apt update
sudo apt install -y python3.11 python3.11-venv python3-pip nmap proxychains4 git
python3.11 --version    # expect: Python 3.11.x or higher
nmap --version          # expect: Nmap 7.x
proxychains4 --version  # expect: ProxyChains-NG 4.x
git --version
```

If any are missing, install before proceeding.

---

## File Structure

```
<repo_root>/
├── pyproject.toml                          # project metadata + deps
├── .env.example                            # template for secrets
├── .gitignore                              # ignore .env, .venv, ~/.pentk artifacts
├── README.md                               # quickstart
├── docs/
│   └── superpowers/
│       ├── specs/2026-04-25-pentk-design.md
│       └── plans/2026-04-25-pentk-foundation.md   # this file
├── src/
│   ├── pentk_core/
│   │   ├── __init__.py
│   │   ├── config.py                       # TOML + env loader
│   │   ├── validators.py                   # input whitelist regexes / IP class checks
│   │   ├── db.py                           # SQLAlchemy engine + session factory
│   │   ├── models.py                       # ORM models (engagement, host, service, scan, scan_output, finding, loot, screenshot)
│   │   └── proxy.py                        # ProxyConfig dataclass + cred redaction
│   ├── pentk_runner/
│   │   ├── __init__.py
│   │   ├── egress.py                       # apply_egress() — single source of truth
│   │   ├── egress_check.py                 # direct vs Privado IP probe
│   │   ├── runner.py                       # subprocess spawn + stream
│   │   └── tools/
│   │       ├── __init__.py
│   │       ├── base.py                     # ToolWrapper protocol
│   │       └── nmap.py                     # nmap build_command + parse_output
│   ├── pentk_api/
│   │   ├── __init__.py
│   │   ├── main.py                         # FastAPI app + route includes
│   │   ├── deps.py                         # DB session dep, config dep
│   │   ├── schemas.py                      # Pydantic request/response models
│   │   └── routers/
│   │       ├── __init__.py
│   │       ├── health.py
│   │       ├── egress.py
│   │       ├── engagements.py
│   │       ├── hosts.py
│   │       ├── scans.py                    # REST + WebSocket
│   │       ├── loot.py                     # loot CRUD
│   │       ├── screenshots.py              # screenshot upload + list
│   │       └── knowledge.py                # markdown render + glossary
│   ├── pentk_web/
│   │   ├── __init__.py
│   │   ├── static/
│   │   │   ├── index.html                  # single-page UI for v1
│   │   │   └── app.js                      # vanilla JS for HTMX + WS client
│   │   └── knowledge/                      # markdown content (skeleton, content fills Plan 4)
│   │       ├── nmap.md                     # nmap explainer (placeholder content for Plan 1)
│   │       ├── glossary.md                 # A-Z term dictionary (skeleton, fills Plan 4)
│   │       └── services/                   # per-service explainers keyed by port
│   │           └── README.md               # placeholder; services/<port>.md added in Plan 4
│   └── pentk_cli/
│       ├── __init__.py
│       └── main.py                         # `pentk init` and `pentk serve`
└── tests/
    ├── __init__.py
    ├── conftest.py                         # shared fixtures (tmp DB, tmp ~/.pentk)
    ├── test_config.py
    ├── test_validators.py
    ├── test_proxy.py
    ├── test_models.py
    ├── test_egress.py
    ├── test_egress_check.py
    ├── test_nmap_wrapper.py
    ├── test_runner.py
    └── api/
        ├── test_health.py
        ├── test_egress_endpoint.py
        ├── test_engagements.py
        ├── test_hosts.py
        ├── test_scans.py
        ├── test_loot.py
        ├── test_screenshots.py
        └── test_knowledge.py
```

Each file has one responsibility; no file should exceed ~250 lines by end of Plan 1.

---

## Task 1: Repository Scaffolding

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: `.env.example`
- Create: `README.md`
- Create: `src/pentk_core/__init__.py`
- Create: `src/pentk_runner/__init__.py`
- Create: `src/pentk_runner/tools/__init__.py`
- Create: `src/pentk_api/__init__.py`
- Create: `src/pentk_api/routers/__init__.py`
- Create: `src/pentk_web/__init__.py`
- Create: `src/pentk_cli/__init__.py`
- Create: `tests/__init__.py`
- Create: `tests/api/__init__.py`

- [ ] **Step 1: Initialize git repo**

```bash
cd ~/projects/pentk    # or wherever the engineer chose
git init
git config user.email "dev@example.com"     # set if not already
git config user.name "kreat"
```

- [ ] **Step 2: Create `pyproject.toml`**

```toml
[build-system]
requires = ["setuptools>=68", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "pentk"
version = "0.1.0"
description = "Beginner-friendly pen-test learning toolkit"
requires-python = ">=3.11"
dependencies = [
    "fastapi>=0.115",
    "uvicorn[standard]>=0.30",
    "sqlalchemy>=2.0",
    "pydantic>=2.7",
    "pydantic-settings>=2.4",
    "python-multipart>=0.0.9",
    "httpx[socks]>=0.27",
    "lxml>=5.2",
    "psutil>=6.0",
    "websockets>=12.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.2",
    "pytest-asyncio>=0.23",
    "pytest-cov>=5.0",
    "respx>=0.21",          # httpx mock
    "freezegun>=1.5",
]

[project.scripts]
pentk = "pentk_cli.main:cli"

[tool.setuptools.packages.find]
where = ["src"]

[tool.pytest.ini_options]
testpaths = ["tests"]
asyncio_mode = "auto"
```

- [ ] **Step 3: Create `.gitignore`**

```
# Python
__pycache__/
*.py[cod]
*$py.class
*.egg-info/
.venv/
.pytest_cache/
.coverage
htmlcov/
dist/
build/

# Secrets and runtime
.env
.env.local

# Editor
.vscode/
.idea/
*.swp
```

- [ ] **Step 4: Create `.env.example`**

```
# PrivadoVPN SOCKS5 credentials. Copy this file to `.env` and fill in real values.
# Get current credentials from: https://privadovpn.com/account/socks5-proxy
PENTK_PROXY_USER=replace_me
PENTK_PROXY_PASS=replace_me

# Optional: override default DB path
# PENTK_DB_PATH=/home/you/.pentk/pentk.db

# Optional: override config dir (defaults to ~/.pentk)
# PENTK_HOME=/home/you/.pentk
```

- [ ] **Step 5: Create empty package init files**

Each of the following files should contain a single line: `"""Package marker."""`

- `src/pentk_core/__init__.py`
- `src/pentk_runner/__init__.py`
- `src/pentk_runner/tools/__init__.py`
- `src/pentk_api/__init__.py`
- `src/pentk_api/routers/__init__.py`
- `src/pentk_web/__init__.py`
- `src/pentk_cli/__init__.py`
- `tests/__init__.py`
- `tests/api/__init__.py`

- [ ] **Step 6: Create stub `README.md`**

```markdown
# pentk

Beginner-friendly pen-test learning toolkit. See [docs/superpowers/specs/2026-04-25-pentk-design.md](docs/superpowers/specs/2026-04-25-pentk-design.md) for design.

## Quickstart (work-in-progress)

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```
```

- [ ] **Step 7: Create venv and install**

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
pytest --collect-only
```

Expected: `no tests ran` (no test files yet) — confirms package installs cleanly.

- [ ] **Step 8: Commit**

```bash
git add pyproject.toml .gitignore .env.example README.md src/ tests/ docs/
git commit -m "chore: scaffold pentk repo and package layout"
```

---

## Task 2: Config Loader

`pentk_core/config.py` loads `~/.pentk/config.toml` (creating defaults if missing) plus secrets from environment.

**Files:**
- Create: `src/pentk_core/config.py`
- Create: `tests/test_config.py`

- [ ] **Step 1: Write failing test**

`tests/test_config.py`:

```python
from pathlib import Path
import os

import pytest

from pentk_core.config import Config, load_config


@pytest.fixture
def tmp_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    return tmp_path


def test_load_config_creates_defaults(tmp_home):
    cfg = load_config()
    assert (tmp_home / "config.toml").exists()
    assert cfg.proxy_host == "us-001.socks5.privadovpn.net"
    assert cfg.proxy_port == 1080
    assert cfg.default_egress == "privado"
    assert cfg.beginner_mode is True


def test_load_config_reads_secrets_from_env(tmp_home, monkeypatch):
    monkeypatch.setenv("PENTK_PROXY_USER", "alice")
    monkeypatch.setenv("PENTK_PROXY_PASS", "s3cret")
    cfg = load_config()
    assert cfg.proxy_user == "alice"
    assert cfg.proxy_pass == "s3cret"


def test_load_config_secrets_default_to_none(tmp_home, monkeypatch):
    monkeypatch.delenv("PENTK_PROXY_USER", raising=False)
    monkeypatch.delenv("PENTK_PROXY_PASS", raising=False)
    cfg = load_config()
    assert cfg.proxy_user is None
    assert cfg.proxy_pass is None


def test_existing_config_is_preserved(tmp_home):
    custom = '''
[proxy]
host = "custom.example.com"
port = 9999

[defaults]
egress = "direct"
beginner_mode = false
'''
    (tmp_home / "config.toml").write_text(custom)
    cfg = load_config()
    assert cfg.proxy_host == "custom.example.com"
    assert cfg.proxy_port == 9999
    assert cfg.default_egress == "direct"
    assert cfg.beginner_mode is False
```

- [ ] **Step 2: Run test, verify failure**

```bash
pytest tests/test_config.py -v
```

Expected: ImportError / ModuleNotFoundError on `pentk_core.config`.

- [ ] **Step 3: Implement `src/pentk_core/config.py`**

```python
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
host = "us-001.socks5.privadovpn.net"
port = 1080

[defaults]
egress = "privado"        # "privado" or "direct"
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
        proxy_host=proxy.get("host", "us-001.socks5.privadovpn.net"),
        proxy_port=int(proxy.get("port", 1080)),
        proxy_user=os.environ.get("PENTK_PROXY_USER"),
        proxy_pass=os.environ.get("PENTK_PROXY_PASS"),
        default_egress=defaults.get("egress", "privado"),
        beginner_mode=bool(defaults.get("beginner_mode", True)),
        nmap_timing=defaults.get("nmap_timing", "T2"),
        ffuf_threads=int(defaults.get("ffuf_threads", 50)),
        db_path=db_path,
    )
```

- [ ] **Step 4: Run tests, verify pass**

```bash
pytest tests/test_config.py -v
```

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_core/config.py tests/test_config.py
git commit -m "feat(core): add TOML config loader with env-secret overlay"
```

---

## Task 3: Input Validators

`pentk_core/validators.py` validates every user-supplied value before it reaches a subprocess. **Single source of truth for what is allowed.**

**Files:**
- Create: `src/pentk_core/validators.py`
- Create: `tests/test_validators.py`

- [ ] **Step 1: Write failing test**

`tests/test_validators.py`:

```python
from pathlib import Path

import pytest

from pentk_core.validators import (
    InvalidInputError,
    is_lab_address,
    validate_lhost,
    validate_port,
    validate_target_address,
    validate_wordlist_path,
)


# --- target validation -------------------------------------------------

@pytest.mark.parametrize("addr", [
    "10.0.0.1",
    "192.168.1.1",
    "172.16.0.5",
    "127.0.0.1",
    "100.64.0.1",          # Tailscale CGNAT
    "scanme.nmap.org",
    "lab.local",
    "host-1.test.lan",
    "10.0.0.0/24",
])
def test_validate_target_address_accepts(addr):
    validate_target_address(addr)


@pytest.mark.parametrize("addr", [
    "",
    " ",
    "10.0.0.1; rm -rf /",
    "10.0.0.1 && curl evil",
    "$(curl evil)",
    "`id`",
    "10.0.0.1 10.0.0.2",
    "../../../etc/passwd",
    "10.0.0.1\n",
    "10.0.0.1\x00",
    "10.0.0.999",
    "999.999.999.999",
])
def test_validate_target_address_rejects(addr):
    with pytest.raises(InvalidInputError):
        validate_target_address(addr)


# --- lab vs public classifier -----------------------------------------

@pytest.mark.parametrize("addr,expected", [
    ("10.0.0.5", True),
    ("192.168.1.1", True),
    ("172.16.0.0", True),
    ("172.31.255.255", True),
    ("127.0.0.1", True),
    ("100.64.0.1", True),
    ("100.127.255.254", True),
    ("8.8.8.8", False),
    ("1.1.1.1", False),
    ("172.32.0.1", False),       # outside 172.16/12
    ("100.128.0.0", False),      # outside CGNAT
    ("scanme.nmap.org", False),  # public hostname
])
def test_is_lab_address(addr, expected):
    assert is_lab_address(addr) is expected


# --- lhost (revshell / msfvenom callback) -----------------------------

@pytest.mark.parametrize("addr", [
    "10.0.0.5",
    "192.168.1.10",
    "172.16.0.5",
    "127.0.0.1",
    "100.64.0.1",
])
def test_validate_lhost_accepts_lab(addr):
    validate_lhost(addr)


@pytest.mark.parametrize("addr", [
    "8.8.8.8",
    "1.1.1.1",
    "203.0.113.5",
    "scanme.nmap.org",
    "",
    "10.0.0.5; rm",
])
def test_validate_lhost_rejects_public_or_invalid(addr):
    with pytest.raises(InvalidInputError):
        validate_lhost(addr)


# --- port -------------------------------------------------------------

@pytest.mark.parametrize("port", [1, 22, 80, 443, 65535])
def test_validate_port_accepts(port):
    assert validate_port(port) == port


@pytest.mark.parametrize("port", [0, -1, 65536, 99999])
def test_validate_port_rejects(port):
    with pytest.raises(InvalidInputError):
        validate_port(port)


def test_validate_port_accepts_string():
    assert validate_port("8080") == 8080


def test_validate_port_rejects_garbage_string():
    with pytest.raises(InvalidInputError):
        validate_port("eighty")


# --- wordlist path ----------------------------------------------------

def test_validate_wordlist_path_under_pentk_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    wl_dir = tmp_path / "wordlists"
    wl_dir.mkdir()
    wl = wl_dir / "common.txt"
    wl.write_text("admin\nlogin\n")
    resolved = validate_wordlist_path(str(wl))
    assert resolved == wl.resolve()


def test_validate_wordlist_path_under_system_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    # /usr/share/wordlists is whitelisted; we need a real file under it for this test.
    # Skip if not present.
    sys_dir = Path("/usr/share/wordlists")
    if not sys_dir.exists():
        pytest.skip("/usr/share/wordlists not present in this environment")
    candidates = list(sys_dir.rglob("*.txt"))
    if not candidates:
        pytest.skip("no .txt wordlists found under /usr/share/wordlists")
    resolved = validate_wordlist_path(str(candidates[0]))
    assert str(resolved).startswith(str(sys_dir))


def test_validate_wordlist_path_rejects_traversal(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    with pytest.raises(InvalidInputError):
        validate_wordlist_path("/etc/passwd")


def test_validate_wordlist_path_rejects_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    (tmp_path / "wordlists").mkdir()
    with pytest.raises(InvalidInputError):
        validate_wordlist_path(str(tmp_path / "wordlists" / "nope.txt"))
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_validators.py -v
```

Expected: ImportError on `pentk_core.validators`.

- [ ] **Step 3: Implement `src/pentk_core/validators.py`**

```python
"""Input validators. Every user-supplied value MUST pass through here before
reaching subprocess or filesystem operations."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from pentk_core.config import _resolve_home


class InvalidInputError(ValueError):
    """Raised when user input fails validation. Always safe to surface to user."""


# A target is one of:
#   - bare IPv4 address
#   - IPv4 with /CIDR suffix
#   - hostname (RFC 1123, may contain dots and hyphens)
# No spaces, shell metacharacters, control chars, traversal.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.(?!-)[A-Za-z0-9-]{1,63})*$"
)
_IPV4_CIDR_RE = re.compile(r"^/(?:[0-9]|[12][0-9]|3[0-2])$")
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def validate_target_address(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidInputError("target must be a string")
    v = value.strip()
    if not v or v != value or any(c in v for c in "\x00\n\r\t ;&|`$<>\"'\\"):
        raise InvalidInputError(f"target contains invalid characters: {value!r}")
    if ".." in v or v.startswith("/"):
        raise InvalidInputError(f"target looks like a path: {value!r}")

    # Try IPv4 first (with optional CIDR)
    if "/" in v:
        ip_part, cidr_part = v.split("/", 1)
        if not _IPV4_CIDR_RE.match("/" + cidr_part):
            raise InvalidInputError(f"invalid CIDR: {value!r}")
        try:
            ipaddress.IPv4Address(ip_part)
            return v
        except ValueError as e:
            raise InvalidInputError(f"invalid IPv4 in CIDR: {value!r}") from e

    try:
        ipaddress.IPv4Address(v)
        return v
    except ValueError:
        pass

    if _HOSTNAME_RE.match(v):
        return v

    raise InvalidInputError(f"target is neither valid IPv4/CIDR nor hostname: {value!r}")


def is_lab_address(value: str) -> bool:
    """True if value is RFC1918, loopback, or Tailscale CGNAT. Hostnames return False."""
    try:
        validate_target_address(value)
    except InvalidInputError:
        return False
    # Strip CIDR for classification
    ip_str = value.split("/", 1)[0]
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip in _TAILSCALE_CGNAT


def validate_lhost(value: str) -> str:
    """lhost (reverse-shell callback) MUST be RFC1918, loopback, or Tailscale CGNAT.
    Refuses public IPs to avoid accidental real-world callback."""
    if not isinstance(value, str):
        raise InvalidInputError("lhost must be a string")
    v = value.strip()
    if v != value or any(c in v for c in "\x00\n\r\t ;&|`$<>\"'\\"):
        raise InvalidInputError(f"lhost contains invalid characters: {value!r}")
    try:
        ip = ipaddress.IPv4Address(v)
    except ValueError as e:
        raise InvalidInputError(f"lhost must be an IPv4 address: {value!r}") from e
    if not (ip.is_private or ip.is_loopback or ip in _TAILSCALE_CGNAT):
        raise InvalidInputError(
            f"lhost {value!r} is public; refusing to build a payload that calls home from a real-world IP"
        )
    return v


def validate_port(value: int | str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError) as e:
        raise InvalidInputError(f"port must be an integer: {value!r}") from e
    if not 1 <= n <= 65535:
        raise InvalidInputError(f"port out of range 1-65535: {n}")
    return n


_WORDLIST_ROOTS = [Path("/usr/share/wordlists")]


def validate_wordlist_path(value: str) -> Path:
    """Wordlist must exist and resolve under PENTK_HOME/wordlists or /usr/share/wordlists."""
    if not isinstance(value, str) or not value:
        raise InvalidInputError("wordlist path must be a non-empty string")
    p = Path(value).expanduser().resolve()
    if not p.exists() or not p.is_file():
        raise InvalidInputError(f"wordlist not found: {value!r}")
    home = _resolve_home().resolve()
    allowed_roots = [home / "wordlists", *_WORDLIST_ROOTS]
    if not any(_is_under(p, root) for root in allowed_roots):
        raise InvalidInputError(
            f"wordlist {value!r} is outside allowed roots {[str(r) for r in allowed_roots]}"
        )
    return p


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_validators.py -v
```

Expected: all tests pass (the `/usr/share/wordlists` test may skip — that is fine).

- [ ] **Step 5: Commit**

```bash
git add src/pentk_core/validators.py tests/test_validators.py
git commit -m "feat(core): add input validators (target/lhost/port/wordlist)"
```

---

## Task 4: ProxyConfig + Credential Redaction

`pentk_core/proxy.py` defines the `ProxyConfig` dataclass and helpers for building a SOCKS5 URL with creds, plus a redacted version safe for logging/UI.

**Files:**
- Create: `src/pentk_core/proxy.py`
- Create: `tests/test_proxy.py`

- [ ] **Step 1: Write failing test**

`tests/test_proxy.py`:

```python
from pentk_core.proxy import ProxyConfig, redact_proxy_url


def test_proxy_url_with_creds():
    cfg = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    assert cfg.url() == "socks5://alice:s3cret@us.example.net:1080"


def test_proxy_url_without_creds():
    cfg = ProxyConfig("us.example.net", 1080, None, None)
    assert cfg.url() == "socks5://us.example.net:1080"


def test_proxy_url_redacted():
    cfg = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    assert cfg.url_redacted() == "socks5://***:***@us.example.net:1080"


def test_redact_proxy_url_in_string():
    s = "ffuf -x socks5://alice:s3cret@us.example.net:1080 -u http://t/FUZZ"
    out = redact_proxy_url(s)
    assert "alice" not in out
    assert "s3cret" not in out
    assert "socks5://***:***@us.example.net:1080" in out


def test_redact_handles_no_creds():
    s = "curl --socks5 us.example.net:1080 https://x"
    out = redact_proxy_url(s)
    assert out == s


def test_proxy_url_url_encodes_special_chars():
    cfg = ProxyConfig("h", 1080, "user@x", "p:ss/word")
    url = cfg.url()
    assert "user%40x" in url
    assert "p%3Ass%2Fword" in url
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_proxy.py -v
```

Expected: ImportError on `pentk_core.proxy`.

- [ ] **Step 3: Implement `src/pentk_core/proxy.py`**

```python
"""Proxy URL construction with cred redaction for safe display/logging."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote


@dataclass(frozen=True)
class ProxyConfig:
    host: str
    port: int
    user: str | None
    password: str | None

    def url(self) -> str:
        if self.user and self.password:
            u = quote(self.user, safe="")
            p = quote(self.password, safe="")
            return f"socks5://{u}:{p}@{self.host}:{self.port}"
        return f"socks5://{self.host}:{self.port}"

    def url_redacted(self) -> str:
        if self.user and self.password:
            return f"socks5://***:***@{self.host}:{self.port}"
        return f"socks5://{self.host}:{self.port}"


# Matches socks5://user:pass@host:port (URL-encoded chars allowed in user/pass)
_SOCKS_CREDS_RE = re.compile(r"socks5://([^:@\s/]+):([^@\s/]+)@")


def redact_proxy_url(text: str) -> str:
    """Replace any socks5://user:pass@... with socks5://***:***@... in `text`."""
    return _SOCKS_CREDS_RE.sub("socks5://***:***@", text)
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_proxy.py -v
```

Expected: 6 passed.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_core/proxy.py tests/test_proxy.py
git commit -m "feat(core): add ProxyConfig with credential redaction"
```

---

## Task 5: SQLAlchemy Models + DB Session

`pentk_core/models.py` defines the ORM models needed for Plan 1 (engagement, host, service, scan, scan_output, finding). `pentk_core/db.py` provides engine + session factory + table creation.

**Files:**
- Create: `src/pentk_core/db.py`
- Create: `src/pentk_core/models.py`
- Create: `tests/test_models.py`
- Create: `tests/conftest.py`

- [ ] **Step 1: Write failing test**

`tests/conftest.py`:

```python
"""Shared fixtures."""
from __future__ import annotations

import pytest

from pentk_core.db import Base, make_engine, make_session


@pytest.fixture
def tmp_home(tmp_path, monkeypatch):
    """PENTK_HOME pointed at a tmp dir for the duration of the test."""
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def db_session(tmp_home):
    """In-memory SQLite session bound to a fresh schema."""
    engine = make_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = make_session(engine)
    with Session() as s:
        yield s
```

`tests/test_models.py`:

```python
from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from pentk_core.models import Engagement, Finding, Host, Scan, ScanOutput, Service


def test_create_engagement(db_session):
    e = Engagement(name="HTB-Lame", notes="easy box")
    db_session.add(e)
    db_session.commit()
    fetched = db_session.scalar(select(Engagement).where(Engagement.name == "HTB-Lame"))
    assert fetched is not None
    assert fetched.notes == "easy box"
    assert isinstance(fetched.created_at, datetime)


def test_engagement_name_unique(db_session):
    db_session.add(Engagement(name="dup"))
    db_session.commit()
    db_session.add(Engagement(name="dup"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_host_unique_per_engagement(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Host(engagement_id=e.id, address="10.0.0.1"))
    db_session.commit()
    db_session.add(Host(engagement_id=e.id, address="10.0.0.1"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_service_uniqueness(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    h = Host(engagement_id=e.id, address="10.0.0.1")
    db_session.add(h)
    db_session.commit()
    db_session.add(Service(host_id=h.id, port=22, protocol="tcp", state="open"))
    db_session.commit()
    db_session.add(Service(host_id=h.id, port=22, protocol="tcp", state="open"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_scan_status_check(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Scan(
        engagement_id=e.id, tool="nmap",
        args_json='{"target":"10.0.0.1"}',
        command="nmap 10.0.0.1",
        egress="privado",
        status="bogus",
    ))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_scan_output_cascade(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    s = Scan(
        engagement_id=e.id, tool="nmap",
        args_json='{}', command="nmap", egress="direct", status="queued",
    )
    db_session.add(s)
    db_session.commit()
    db_session.add(ScanOutput(scan_id=s.id, stream="stdout", chunk="hi", ts=datetime.now(timezone.utc)))
    db_session.commit()
    db_session.delete(s)
    db_session.commit()
    rows = db_session.scalars(select(ScanOutput)).all()
    assert rows == []


def test_finding_attached_to_scan(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    s = Scan(
        engagement_id=e.id, tool="nmap",
        args_json='{}', command="nmap", egress="direct", status="done",
    )
    db_session.add(s)
    db_session.commit()
    db_session.add(Finding(scan_id=s.id, kind="open_port", data_json='{"port":22}'))
    db_session.commit()
    f = db_session.scalars(select(Finding)).one()
    assert f.kind == "open_port"
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_models.py -v
```

Expected: ImportError on `pentk_core.db` / `pentk_core.models`.

- [ ] **Step 3: Implement `src/pentk_core/db.py`**

```python
"""Database engine + session factory."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def make_engine(url_or_path: str | Path) -> Engine:
    """Create a SQLite engine. Accepts a SQLAlchemy URL or a filesystem path."""
    if isinstance(url_or_path, Path) or "://" not in str(url_or_path):
        url = f"sqlite+pysqlite:///{url_or_path}"
    else:
        url = str(url_or_path)
    engine = create_engine(url, echo=False, future=True)

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")
        cur.execute("PRAGMA journal_mode = WAL")
        cur.execute("PRAGMA synchronous = NORMAL")
        cur.close()

    return engine


def make_session(engine: Engine):
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
```

- [ ] **Step 4: Implement `src/pentk_core/models.py`**

```python
"""ORM models for pentk core entities (Plan 1 subset)."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from pentk_core.db import Base, utcnow


class Engagement(Base):
    __tablename__ = "engagement"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    hosts: Mapped[list["Host"]] = relationship(back_populates="engagement", cascade="all, delete-orphan")
    scans: Mapped[list["Scan"]] = relationship(back_populates="engagement", cascade="all, delete-orphan")


class Host(Base):
    __tablename__ = "host"
    __table_args__ = (UniqueConstraint("engagement_id", "address", name="uq_host_eng_addr"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    address: Mapped[str] = mapped_column(String(255), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    os_guess: Mapped[Optional[str]] = mapped_column(String(255))
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    engagement: Mapped["Engagement"] = relationship(back_populates="hosts")
    services: Mapped[list["Service"]] = relationship(back_populates="host", cascade="all, delete-orphan")


class Service(Base):
    __tablename__ = "service"
    __table_args__ = (
        UniqueConstraint("host_id", "port", "protocol", name="uq_service_host_port_proto"),
        CheckConstraint("port BETWEEN 1 AND 65535", name="ck_service_port_range"),
        CheckConstraint("protocol IN ('tcp','udp')", name="ck_service_protocol"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id", ondelete="CASCADE"), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    service_name: Mapped[Optional[str]] = mapped_column(String(64))
    product: Mapped[Optional[str]] = mapped_column(String(255))
    version: Mapped[Optional[str]] = mapped_column(String(255))
    banner: Mapped[Optional[str]] = mapped_column(Text)

    host: Mapped["Host"] = relationship(back_populates="services")


class Scan(Base):
    __tablename__ = "scan"
    __table_args__ = (
        CheckConstraint("egress IN ('direct','privado')", name="ck_scan_egress"),
        CheckConstraint(
            "status IN ('queued','running','done','error','cancelled')",
            name="ck_scan_status",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"), nullable=True)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    args_json: Mapped[str] = mapped_column(Text, nullable=False)
    command: Mapped[str] = mapped_column(Text, nullable=False)
    egress: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    exit_code: Mapped[Optional[int]] = mapped_column(Integer)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    engagement: Mapped["Engagement"] = relationship(back_populates="scans")
    output: Mapped[list["ScanOutput"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class ScanOutput(Base):
    __tablename__ = "scan_output"
    __table_args__ = (CheckConstraint("stream IN ('stdout','stderr')", name="ck_scan_output_stream"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), nullable=False, index=True)
    stream: Mapped[str] = mapped_column(String(8), nullable=False)
    chunk: Mapped[str] = mapped_column(Text, nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="output")


class Finding(Base):
    __tablename__ = "finding"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"))
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    data_json: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="findings")
```

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/test_models.py -v
```

Expected: 7 passed.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_core/db.py src/pentk_core/models.py tests/test_models.py tests/conftest.py
git commit -m "feat(core): add SQLAlchemy models and SQLite engine factory"
```

---

## Task 6: Egress Logic (apply_egress)

`pentk_runner/egress.py` is the **only** place that decides how to wrap a command for a given egress profile.

**Files:**
- Create: `src/pentk_runner/egress.py`
- Create: `tests/test_egress.py`

- [ ] **Step 1: Write failing test**

`tests/test_egress.py`:

```python
import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress import EgressError, apply_egress, supports_native_socks


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


# --- direct -----------------------------------------------------------

def test_direct_returns_command_unchanged():
    out = apply_egress(["nmap", "-sT", "10.0.0.1"], "direct", proxy())
    assert out == ["nmap", "-sT", "10.0.0.1"]


def test_direct_with_no_proxy_config_ok():
    out = apply_egress(["nmap", "10.0.0.1"], "direct", None)
    assert out == ["nmap", "10.0.0.1"]


# --- privado for tools without native SOCKS support -------------------

def test_privado_wraps_nmap_with_proxychains():
    out = apply_egress(["nmap", "-sT", "10.0.0.1"], "privado", proxy())
    assert out[:2] == ["proxychains4", "-q"]
    assert out[2:] == ["nmap", "-sT", "10.0.0.1"]


def test_privado_wraps_whatweb_with_proxychains():
    out = apply_egress(["whatweb", "http://t"], "privado", proxy())
    assert out[0] == "proxychains4"


# --- privado for tools with native SOCKS support ----------------------

def test_privado_uses_native_flag_for_ffuf():
    out = apply_egress(["ffuf", "-u", "http://t/FUZZ", "-w", "/tmp/wl"], "privado", proxy())
    # proxychains is NOT used
    assert out[0] == "ffuf"
    # -x socks5://... is injected
    assert "-x" in out
    idx = out.index("-x")
    assert out[idx + 1] == "socks5://alice:s3cret@us-001.socks5.privadovpn.net:1080"


def test_privado_uses_native_flag_for_gobuster_dir():
    out = apply_egress(["gobuster", "dir", "-u", "http://t", "-w", "/tmp/wl"], "privado", proxy())
    assert out[0] == "gobuster"
    assert "--proxy" in out
    idx = out.index("--proxy")
    assert out[idx + 1].startswith("socks5://")


# --- error cases ------------------------------------------------------

def test_unknown_egress_raises():
    with pytest.raises(EgressError):
        apply_egress(["nmap"], "tor", proxy())


def test_privado_without_proxy_raises():
    with pytest.raises(EgressError):
        apply_egress(["nmap"], "privado", None)


def test_privado_without_creds_uses_anonymous_socks():
    cfg = ProxyConfig("h", 1080, None, None)
    out = apply_egress(["ffuf", "-u", "http://t/FUZZ"], "privado", cfg)
    assert "socks5://h:1080" in out


# --- helper -----------------------------------------------------------

@pytest.mark.parametrize("tool,expected", [
    ("ffuf", True),
    ("gobuster", True),
    ("curl", True),
    ("nmap", False),
    ("whatweb", False),
])
def test_supports_native_socks(tool, expected):
    assert supports_native_socks(tool) is expected
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_egress.py -v
```

Expected: ImportError on `pentk_runner.egress`.

- [ ] **Step 3: Implement `src/pentk_runner/egress.py`**

```python
"""Egress profile application. Single source of truth for how a command is
wrapped/transformed for direct vs proxied execution."""
from __future__ import annotations

from pentk_core.proxy import ProxyConfig

NATIVE_SOCKS_TOOLS: set[str] = {"ffuf", "gobuster", "curl", "wget"}


class EgressError(ValueError):
    pass


def supports_native_socks(tool: str) -> bool:
    return tool in NATIVE_SOCKS_TOOLS


def apply_egress(cmd: list[str], egress: str, proxy: ProxyConfig | None) -> list[str]:
    """Return a command list adjusted for `egress`.

    direct  -> unchanged
    privado -> for tools with native SOCKS support, inject the right flag.
               For others, prepend `proxychains4 -q`.
    """
    if not cmd:
        raise EgressError("cmd must be non-empty")
    if egress == "direct":
        return list(cmd)
    if egress == "privado":
        if proxy is None:
            raise EgressError("egress=privado requires a ProxyConfig")
        tool = cmd[0]
        if supports_native_socks(tool):
            return _inject_native_socks(cmd, proxy)
        return ["proxychains4", "-q", *cmd]
    raise EgressError(f"unknown egress: {egress!r}")


def _inject_native_socks(cmd: list[str], proxy: ProxyConfig) -> list[str]:
    tool = cmd[0]
    rest = cmd[1:]
    url = proxy.url()
    if tool == "ffuf":
        return [tool, "-x", url, *rest]
    if tool == "gobuster":
        # gobuster expects --proxy AFTER the mode subcommand (dir/dns/vhost)
        if not rest:
            raise EgressError("gobuster requires a mode (dir|dns|vhost)")
        mode = rest[0]
        return [tool, mode, "--proxy", url, *rest[1:]]
    if tool == "curl":
        return [tool, "--socks5-hostname", url.removeprefix("socks5://"), *rest]
    if tool == "wget":
        # wget uses env var; here we just prepend an env shim. Simplest: fall back to proxychains.
        return ["proxychains4", "-q", *cmd]
    raise EgressError(f"native SOCKS injection not implemented for tool {tool!r}")
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_egress.py -v
```

Expected: 11 passed.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_runner/egress.py tests/test_egress.py
git commit -m "feat(runner): add apply_egress as single source of truth for proxy wrapping"
```

---

## Task 7: Egress Pre-Flight Check

`pentk_runner/egress_check.py` probes `https://ipinfo.io/json` directly and through the configured Privado proxy, returning a structured result the dashboard can render.

**Files:**
- Create: `src/pentk_runner/egress_check.py`
- Create: `tests/test_egress_check.py`

- [ ] **Step 1: Write failing test**

`tests/test_egress_check.py`:

```python
import json

import httpx
import pytest
import respx

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress_check import EgressCheckResult, check_egress


@respx.mock
def test_check_egress_both_succeed():
    respx.get("https://ipinfo.io/json").mock(
        return_value=httpx.Response(200, json={"ip": "73.10.20.30", "country": "US"})
    )
    proxy = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    result = check_egress(proxy, _http_factory=_fake_factory({"73.10.20.30", "198.50.60.70"}))
    assert isinstance(result, EgressCheckResult)
    assert result.direct_ip == "73.10.20.30"
    assert result.privado_ip == "198.50.60.70"
    assert result.privado_ok is True
    assert result.tunnel_leaks is False


def test_check_egress_tunnel_leaks_when_ips_match():
    proxy = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    result = check_egress(proxy, _http_factory=_fake_factory({"same.ip", "same.ip"}))
    # NOTE: factory returns same IP for both calls
    assert result.direct_ip == "same.ip"
    assert result.privado_ip == "same.ip"
    assert result.tunnel_leaks is True


def test_check_egress_privado_unreachable():
    proxy = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    result = check_egress(proxy, _http_factory=_fake_factory({"73.10.20.30", None}))
    assert result.direct_ip == "73.10.20.30"
    assert result.privado_ip is None
    assert result.privado_ok is False


def test_check_egress_no_proxy_config():
    result = check_egress(None, _http_factory=_fake_factory({"73.10.20.30", None}))
    assert result.direct_ip == "73.10.20.30"
    assert result.privado_ip is None
    assert result.privado_ok is False


# --- helpers ----------------------------------------------------------

def _fake_factory(ips):
    """Returns a factory that yields fake httpx Clients answering with given IPs."""
    ips_iter = iter(list(ips))

    class _Client:
        def __init__(self, *_, **__): pass
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def get(self, url, timeout=None):
            try:
                ip = next(ips_iter)
            except StopIteration:
                ip = None
            if ip is None:
                raise httpx.ConnectError("simulated failure")
            return httpx.Response(200, json={"ip": ip}, request=httpx.Request("GET", url))

    def factory(*, proxy=None):
        return _Client()

    return factory
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_egress_check.py -v
```

Expected: ImportError on `pentk_runner.egress_check`.

- [ ] **Step 3: Implement `src/pentk_runner/egress_check.py`**

```python
"""Pre-flight check: compare direct vs Privado public IP."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import httpx

from pentk_core.proxy import ProxyConfig

IPINFO_URL = "https://ipinfo.io/json"
TIMEOUT_SECONDS = 8.0


@dataclass(frozen=True)
class EgressCheckResult:
    direct_ip: str | None
    privado_ip: str | None
    privado_ok: bool
    tunnel_leaks: bool

    def banner(self) -> str:
        if not self.privado_ok:
            return "Privado tunnel unreachable. Scans set to `privado` egress will refuse to run."
        if self.tunnel_leaks:
            return "TUNNEL BROKEN — direct and Privado IPs match. Don't run scans until fixed."
        return f"Privado OK. Target sees {self.privado_ip}, not your direct IP {self.direct_ip}."


def _default_factory(*, proxy: str | None = None):
    return httpx.Client(proxy=proxy, timeout=TIMEOUT_SECONDS)


def _fetch_ip(client_factory: Callable, *, proxy: str | None) -> str | None:
    try:
        with client_factory(proxy=proxy) as client:
            r = client.get(IPINFO_URL, timeout=TIMEOUT_SECONDS)
            r.raise_for_status()
            return r.json().get("ip")
    except (httpx.HTTPError, ValueError):
        return None


def check_egress(
    proxy: ProxyConfig | None,
    *,
    _http_factory: Callable = _default_factory,
) -> EgressCheckResult:
    direct_ip = _fetch_ip(_http_factory, proxy=None)

    privado_ip = None
    if proxy is not None:
        privado_ip = _fetch_ip(_http_factory, proxy=proxy.url())

    privado_ok = privado_ip is not None
    tunnel_leaks = (
        direct_ip is not None and privado_ip is not None and direct_ip == privado_ip
    )
    return EgressCheckResult(
        direct_ip=direct_ip,
        privado_ip=privado_ip,
        privado_ok=privado_ok,
        tunnel_leaks=tunnel_leaks,
    )
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_egress_check.py -v
```

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_runner/egress_check.py tests/test_egress_check.py
git commit -m "feat(runner): add direct-vs-privado IP pre-flight check"
```

---

## Task 8: ToolWrapper Protocol + Nmap Wrapper (build_command)

`pentk_runner/tools/base.py` defines the protocol all wrappers implement. `pentk_runner/tools/nmap.py` is the first concrete wrapper, command construction only.

**Files:**
- Create: `src/pentk_runner/tools/base.py`
- Create: `src/pentk_runner/tools/nmap.py`
- Create: `tests/test_nmap_wrapper.py`

- [ ] **Step 1: Write failing test (build_command only — parsing is Task 9)**

`tests/test_nmap_wrapper.py`:

```python
import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.nmap import NmapArgs, NmapWrapper


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


def test_build_command_defaults_direct():
    args = NmapArgs(target="10.0.0.5")
    cmd = NmapWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[0] == "nmap"
    assert "-sT" in cmd
    assert "-Pn" in cmd
    assert "-sV" in cmd
    assert "--open" in cmd
    assert "-T2" in cmd
    assert "-oX" in cmd
    assert cmd[-1] == "10.0.0.5"


def test_build_command_with_ports():
    cmd = NmapWrapper().build_command(NmapArgs(target="10.0.0.5", ports="22,80,443"), "direct", None)
    assert "-p" in cmd
    assert "22,80,443" in cmd


def test_build_command_top_ports_default_omitted():
    """Default ports = top-1000, achieved by NOT passing -p (nmap default)."""
    cmd = NmapWrapper().build_command(NmapArgs(target="10.0.0.5"), "direct", None)
    assert "-p" not in cmd


def test_build_command_privado_prepends_proxychains_and_forces_tcp_connect():
    args = NmapArgs(target="10.0.0.5")
    cmd = NmapWrapper().build_command(args, egress="privado", proxy=proxy())
    assert cmd[0] == "proxychains4"
    assert "-sT" in cmd  # forced
    # -sS would never appear in v1, but if a future caller passed it the wrapper still forces -sT


def test_build_command_rejects_invalid_target():
    with pytest.raises(ValueError):
        NmapWrapper().build_command(NmapArgs(target="10.0.0.1; rm"), "direct", None)


def test_build_command_rejects_invalid_timing():
    with pytest.raises(ValueError):
        NmapWrapper().build_command(NmapArgs(target="10.0.0.1", timing="T9"), "direct", None)


def test_build_command_accepts_t0_through_t5():
    for t in ["T0", "T1", "T2", "T3", "T4", "T5"]:
        cmd = NmapWrapper().build_command(NmapArgs(target="10.0.0.1", timing=t), "direct", None)
        assert f"-{t}" in cmd
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_nmap_wrapper.py -v
```

Expected: ImportError.

- [ ] **Step 3: Implement `src/pentk_runner/tools/base.py`**

```python
"""ToolWrapper protocol and shared types."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from pentk_core.proxy import ProxyConfig


@dataclass(frozen=True)
class Finding:
    kind: str
    data: dict[str, Any]
    host_address: str | None = None


class ToolWrapper(Protocol):
    name: str

    def build_command(self, args: Any, egress: str, proxy: ProxyConfig | None) -> list[str]: ...

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]: ...
```

- [ ] **Step 4: Implement `src/pentk_runner/tools/nmap.py` (build_command only — parse_output stub)**

```python
"""nmap tool wrapper — command construction.

XML parsing is added in Task 9.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_VALID_TIMINGS = {"T0", "T1", "T2", "T3", "T4", "T5"}
_PORTS_RE = re.compile(r"^[0-9,\-]+$")


@dataclass(frozen=True)
class NmapArgs:
    target: str
    ports: str | None = None        # e.g. "22,80,443" or "1-1000". None = nmap default top-1000
    timing: str = "T2"
    service_detect: bool = True


class NmapWrapper:
    name = "nmap"

    def build_command(self, args: NmapArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        validate_target_address(args.target)
        if args.timing not in _VALID_TIMINGS:
            raise ValueError(f"invalid nmap timing {args.timing!r}; must be one of {sorted(_VALID_TIMINGS)}")
        if args.ports is not None and not _PORTS_RE.match(args.ports):
            raise ValueError(f"invalid ports spec {args.ports!r}")

        # When egress=privado, we MUST use TCP connect scan; raw scans can't go through SOCKS.
        # We always use -sT in v1 (works with or without root), so this is automatic.
        cmd: list[str] = [
            "nmap",
            "-sT", "-Pn", "--open", f"-{args.timing}",
        ]
        if args.service_detect:
            cmd.append("-sV")
        if args.ports:
            cmd.extend(["-p", args.ports])
        cmd.extend(["-oX", "-"])      # XML to stdout
        cmd.append(args.target)

        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        # Implemented in Task 9.
        return []
```

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/test_nmap_wrapper.py -v
```

Expected: 7 passed.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_runner/tools/base.py src/pentk_runner/tools/nmap.py tests/test_nmap_wrapper.py
git commit -m "feat(runner): add ToolWrapper protocol and nmap build_command"
```

---

## Task 9: Nmap XML Parser

Add `parse_output` to `NmapWrapper`. Parses nmap XML into `Finding` objects with `kind="open_port"` and `kind="banner"`.

**Files:**
- Modify: `src/pentk_runner/tools/nmap.py`
- Modify: `tests/test_nmap_wrapper.py`

- [ ] **Step 1: Add failing tests for parse_output**

Append to `tests/test_nmap_wrapper.py`:

```python
NMAP_XML_SAMPLE = """<?xml version="1.0"?>
<nmaprun>
  <host starttime="0" endtime="0">
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="lab.local" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.41"/>
      </port>
      <port protocol="tcp" portid="135">
        <state state="closed"/>
        <service name="msrpc"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_output_extracts_open_ports_only():
    findings = NmapWrapper().parse_output(NMAP_XML_SAMPLE, "")
    open_ports = [f for f in findings if f.kind == "open_port"]
    assert len(open_ports) == 2
    addrs = {f.data["port"] for f in open_ports}
    assert addrs == {22, 80}


def test_parse_output_includes_service_details():
    findings = NmapWrapper().parse_output(NMAP_XML_SAMPLE, "")
    by_port = {f.data["port"]: f for f in findings if f.kind == "open_port"}
    assert by_port[22].data["service_name"] == "ssh"
    assert by_port[22].data["product"] == "OpenSSH"
    assert by_port[22].data["version"] == "8.2p1"
    assert by_port[22].data["protocol"] == "tcp"
    assert by_port[22].host_address == "10.0.0.5"


def test_parse_output_handles_empty_string():
    assert NmapWrapper().parse_output("", "") == []


def test_parse_output_handles_garbage():
    assert NmapWrapper().parse_output("not xml at all", "") == []
```

- [ ] **Step 2: Run, verify the new tests fail**

```bash
pytest tests/test_nmap_wrapper.py -v
```

Expected: 4 new failures (existing 7 still pass).

- [ ] **Step 3: Implement `parse_output` in `src/pentk_runner/tools/nmap.py`**

Replace the stub `parse_output` method with:

```python
    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        try:
            from lxml import etree
        except ImportError as e:
            raise RuntimeError("lxml required for nmap parsing") from e
        try:
            root = etree.fromstring(raw_stdout.encode("utf-8"))
        except etree.XMLSyntaxError:
            return []

        findings: list[Finding] = []
        for host_el in root.iter("host"):
            addr_el = host_el.find("address[@addrtype='ipv4']")
            if addr_el is None:
                continue
            addr = addr_el.get("addr")
            for port_el in host_el.iterfind(".//ports/port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                proto = port_el.get("protocol", "tcp")
                try:
                    port = int(port_el.get("portid", "0"))
                except ValueError:
                    continue
                svc_el = port_el.find("service")
                data = {
                    "port": port,
                    "protocol": proto,
                    "state": "open",
                    "service_name": svc_el.get("name") if svc_el is not None else None,
                    "product": svc_el.get("product") if svc_el is not None else None,
                    "version": svc_el.get("version") if svc_el is not None else None,
                }
                findings.append(Finding(kind="open_port", data=data, host_address=addr))
        return findings
```

- [ ] **Step 4: Run, verify all pass**

```bash
pytest tests/test_nmap_wrapper.py -v
```

Expected: 11 passed.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_runner/tools/nmap.py tests/test_nmap_wrapper.py
git commit -m "feat(runner): parse nmap XML output into Finding objects"
```

---

## Task 10: Subprocess Runner with Live Streaming

`pentk_runner/runner.py` spawns the subprocess, persists each output line to `scan_output`, fans out lines to subscribers via an `asyncio.Queue`, and updates the `Scan` row's status/exit_code.

**Files:**
- Create: `src/pentk_runner/runner.py`
- Create: `tests/test_runner.py`

- [ ] **Step 1: Write failing test**

`tests/test_runner.py`:

```python
import asyncio
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from pentk_core.models import Engagement, Scan, ScanOutput
from pentk_runner.runner import ScanRunner, SubscriberQueue


@pytest.fixture
def engagement_id(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    return e.id


@pytest.fixture
def queued_scan(db_session, engagement_id):
    s = Scan(
        engagement_id=engagement_id,
        tool="echo",
        args_json='{}',
        command='echo hi',
        egress="direct",
        status="queued",
    )
    db_session.add(s)
    db_session.commit()
    return s


def test_runner_executes_and_streams(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    sub = SubscriberQueue()
    asyncio.run(runner.run(scan_id=queued_scan.id, cmd=["echo", "hello"], subscriber=sub))

    db_session.refresh(queued_scan)
    assert queued_scan.status == "done"
    assert queued_scan.exit_code == 0

    rows = db_session.scalars(select(ScanOutput).where(ScanOutput.scan_id == queued_scan.id)).all()
    chunks = [r.chunk for r in rows]
    assert any("hello" in c for c in chunks)


def test_runner_marks_error_on_nonzero_exit(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(scan_id=queued_scan.id, cmd=["sh", "-c", "exit 42"], subscriber=SubscriberQueue()))
    db_session.refresh(queued_scan)
    assert queued_scan.status == "error"
    assert queued_scan.exit_code == 42


def test_runner_handles_missing_binary(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(
        scan_id=queued_scan.id,
        cmd=["this-binary-does-not-exist-xyzzy"],
        subscriber=SubscriberQueue(),
    ))
    db_session.refresh(queued_scan)
    assert queued_scan.status == "error"


def test_runner_publishes_to_subscriber(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    sub = SubscriberQueue()
    asyncio.run(runner.run(scan_id=queued_scan.id, cmd=["echo", "from-runner"], subscriber=sub))
    drained = sub.drain_nowait()
    assert any("from-runner" in line.chunk for line in drained)
    # Final sentinel should be present
    assert any(line.is_done for line in drained)
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_runner.py -v
```

Expected: ImportError.

- [ ] **Step 3: Implement `src/pentk_runner/runner.py`**

```python
"""Subprocess runner: spawns the tool, streams stdout/stderr to DB and to a queue."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable

from sqlalchemy.orm import Session

from pentk_core.db import utcnow
from pentk_core.models import Scan, ScanOutput


@dataclass
class OutputLine:
    stream: str           # "stdout" | "stderr" | "system"
    chunk: str
    is_done: bool = False


class SubscriberQueue:
    """Thin wrapper around asyncio.Queue with a sync drain for tests."""

    def __init__(self) -> None:
        self._q: asyncio.Queue[OutputLine] = asyncio.Queue()

    async def put(self, line: OutputLine) -> None:
        await self._q.put(line)

    async def get(self) -> OutputLine:
        return await self._q.get()

    def drain_nowait(self) -> list[OutputLine]:
        out: list[OutputLine] = []
        while not self._q.empty():
            out.append(self._q.get_nowait())
        return out


class ScanRunner:
    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    async def run(self, *, scan_id: int, cmd: list[str], subscriber: SubscriberQueue | None = None) -> None:
        sub = subscriber or SubscriberQueue()
        session = self._session_factory()

        scan = session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "running"
        scan.started_at = utcnow()
        session.commit()

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError, OSError) as e:
            scan.status = "error"
            scan.exit_code = -1
            scan.finished_at = utcnow()
            session.add(ScanOutput(scan_id=scan.id, stream="stderr", chunk=str(e), ts=utcnow()))
            session.commit()
            await sub.put(OutputLine(stream="system", chunk=f"failed to start: {e}", is_done=True))
            return

        async def pump(stream_name: str, reader: asyncio.StreamReader) -> None:
            while True:
                raw = await reader.readline()
                if not raw:
                    return
                text = raw.decode("utf-8", errors="replace").rstrip("\n")
                session.add(ScanOutput(scan_id=scan.id, stream=stream_name, chunk=text, ts=utcnow()))
                session.commit()
                await sub.put(OutputLine(stream=stream_name, chunk=text))

        await asyncio.gather(
            pump("stdout", proc.stdout),
            pump("stderr", proc.stderr),
        )
        rc = await proc.wait()
        scan.exit_code = rc
        scan.status = "done" if rc == 0 else "error"
        scan.finished_at = utcnow()
        session.commit()
        await sub.put(OutputLine(stream="system", chunk=f"exit {rc}", is_done=True))
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_runner.py -v
```

Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_runner/runner.py tests/test_runner.py
git commit -m "feat(runner): add subprocess ScanRunner with DB persistence and pub/sub"
```

---

## Task 11: FastAPI App + Health Endpoint

`pentk_api/main.py` is the FastAPI app entry. `pentk_api/deps.py` provides DI. `pentk_api/routers/health.py` is a trivial first endpoint to prove the server boots.

**Files:**
- Create: `src/pentk_api/main.py`
- Create: `src/pentk_api/deps.py`
- Create: `src/pentk_api/schemas.py`
- Create: `src/pentk_api/routers/health.py`
- Create: `tests/api/test_health.py`

- [ ] **Step 1: Write failing test**

`tests/api/test_health.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_health_ok(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "version" in body
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/api/test_health.py -v
```

Expected: ImportError on `pentk_api.main`.

- [ ] **Step 3: Implement `src/pentk_api/schemas.py`**

```python
"""Pydantic request/response schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class HealthOut(BaseModel):
    status: Literal["ok"] = "ok"
    version: str


class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    notes: Optional[str] = None


class EngagementOut(BaseModel):
    id: int
    name: str
    notes: Optional[str]
    created_at: datetime
    updated_at: datetime


class HostIn(BaseModel):
    address: str = Field(min_length=1, max_length=255)
    hostname: Optional[str] = None
    notes: Optional[str] = None


class HostOut(BaseModel):
    id: int
    engagement_id: int
    address: str
    hostname: Optional[str]
    os_guess: Optional[str]
    notes: Optional[str]
    created_at: datetime


class NmapScanArgs(BaseModel):
    target: str
    ports: Optional[str] = None
    timing: str = "T2"
    service_detect: bool = True


class ScanIn(BaseModel):
    engagement_id: int
    host_id: Optional[int] = None
    tool: Literal["nmap"]
    args: NmapScanArgs
    egress: Literal["direct", "privado"] = "privado"


class ScanOut(BaseModel):
    id: int
    engagement_id: int
    host_id: Optional[int]
    tool: str
    egress: str
    status: str
    exit_code: Optional[int]
    command: str
    started_at: Optional[datetime]
    finished_at: Optional[datetime]


class EgressCheckOut(BaseModel):
    direct_ip: Optional[str]
    privado_ip: Optional[str]
    privado_ok: bool
    tunnel_leaks: bool
    banner: str
```

- [ ] **Step 4: Implement `src/pentk_api/deps.py`**

```python
"""FastAPI dependencies."""
from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy.orm import Session

from pentk_core.config import Config, load_config
from pentk_core.db import Base, make_engine, make_session
from pentk_core.proxy import ProxyConfig


@lru_cache(maxsize=1)
def get_config() -> Config:
    return load_config()


@lru_cache(maxsize=1)
def _engine_and_factory():
    cfg = get_config()
    engine = make_engine(cfg.db_path)
    Base.metadata.create_all(engine)
    return engine, make_session(engine)


def get_session() -> Iterator[Session]:
    _, Factory = _engine_and_factory()
    with Factory() as s:
        yield s


def get_proxy() -> ProxyConfig | None:
    cfg = get_config()
    return ProxyConfig(cfg.proxy_host, cfg.proxy_port, cfg.proxy_user, cfg.proxy_pass)


def reset_caches_for_tests() -> None:
    get_config.cache_clear()
    _engine_and_factory.cache_clear()
```

- [ ] **Step 5: Implement `src/pentk_api/routers/health.py`**

```python
from importlib.metadata import PackageNotFoundError, version

from fastapi import APIRouter

from pentk_api.schemas import HealthOut

router = APIRouter()


@router.get("/health", response_model=HealthOut)
def health() -> HealthOut:
    try:
        v = version("pentk")
    except PackageNotFoundError:
        v = "0.0.0+dev"
    return HealthOut(status="ok", version=v)
```

- [ ] **Step 6: Implement `src/pentk_api/main.py`**

```python
"""FastAPI app factory."""
from __future__ import annotations

from fastapi import FastAPI

from pentk_api.routers import health


def create_app() -> FastAPI:
    app = FastAPI(title="pentk", version="0.1.0")
    app.include_router(health.router, prefix="/api")
    return app


app = create_app()
```

- [ ] **Step 7: Update `tests/conftest.py` to reset caches**

Add to `tests/conftest.py`:

```python
@pytest.fixture(autouse=True)
def _reset_api_caches():
    try:
        from pentk_api.deps import reset_caches_for_tests
        reset_caches_for_tests()
    except ImportError:
        pass
    yield
```

- [ ] **Step 8: Run, verify pass**

```bash
pytest tests/api/test_health.py -v
```

Expected: 1 passed.

- [ ] **Step 9: Commit**

```bash
git add src/pentk_api/ tests/api/test_health.py tests/conftest.py
git commit -m "feat(api): add FastAPI app skeleton with /api/health"
```

---

## Task 12: /api/egress/check Endpoint

**Files:**
- Create: `src/pentk_api/routers/egress.py`
- Modify: `src/pentk_api/main.py`
- Create: `tests/api/test_egress_endpoint.py`

- [ ] **Step 1: Write failing test**

`tests/api/test_egress_endpoint.py`:

```python
from unittest.mock import patch

from fastapi.testclient import TestClient

from pentk_api.main import create_app
from pentk_runner.egress_check import EgressCheckResult


def test_egress_check_endpoint(tmp_home):
    fake_result = EgressCheckResult(
        direct_ip="73.10.20.30",
        privado_ip="198.50.60.70",
        privado_ok=True,
        tunnel_leaks=False,
    )
    with patch("pentk_api.routers.egress.check_egress", return_value=fake_result):
        client = TestClient(create_app())
        r = client.get("/api/egress/check")
    assert r.status_code == 200
    body = r.json()
    assert body["direct_ip"] == "73.10.20.30"
    assert body["privado_ip"] == "198.50.60.70"
    assert body["privado_ok"] is True
    assert body["tunnel_leaks"] is False
    assert "Privado OK" in body["banner"]


def test_egress_check_endpoint_tunnel_leak(tmp_home):
    fake_result = EgressCheckResult(
        direct_ip="73.10.20.30",
        privado_ip="73.10.20.30",
        privado_ok=True,
        tunnel_leaks=True,
    )
    with patch("pentk_api.routers.egress.check_egress", return_value=fake_result):
        client = TestClient(create_app())
        r = client.get("/api/egress/check")
    assert r.status_code == 200
    assert r.json()["tunnel_leaks"] is True
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/api/test_egress_endpoint.py -v
```

Expected: ImportError on `pentk_api.routers.egress`.

- [ ] **Step 3: Implement `src/pentk_api/routers/egress.py`**

```python
from fastapi import APIRouter, Depends

from pentk_api.deps import get_proxy
from pentk_api.schemas import EgressCheckOut
from pentk_core.proxy import ProxyConfig
from pentk_runner.egress_check import check_egress

router = APIRouter()


@router.get("/egress/check", response_model=EgressCheckOut)
def egress_check(proxy: ProxyConfig | None = Depends(get_proxy)) -> EgressCheckOut:
    result = check_egress(proxy)
    return EgressCheckOut(
        direct_ip=result.direct_ip,
        privado_ip=result.privado_ip,
        privado_ok=result.privado_ok,
        tunnel_leaks=result.tunnel_leaks,
        banner=result.banner(),
    )
```

- [ ] **Step 4: Wire into `src/pentk_api/main.py`**

Replace the body of `create_app` with:

```python
def create_app() -> FastAPI:
    app = FastAPI(title="pentk", version="0.1.0")
    app.include_router(health.router, prefix="/api")
    app.include_router(egress.router, prefix="/api")
    return app
```

And add the import at the top:

```python
from pentk_api.routers import egress, health
```

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/api/test_egress_endpoint.py -v
```

Expected: 2 passed.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_api/routers/egress.py src/pentk_api/main.py tests/api/test_egress_endpoint.py
git commit -m "feat(api): add /api/egress/check endpoint"
```

---

## Task 13: /api/engagements CRUD

**Files:**
- Create: `src/pentk_api/routers/engagements.py`
- Modify: `src/pentk_api/main.py`
- Create: `tests/api/test_engagements.py`

- [ ] **Step 1: Write failing test**

`tests/api/test_engagements.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_create_and_list_engagement(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements", json={"name": "HTB-Lame", "notes": "easy"})
    assert r.status_code == 201, r.text
    eid = r.json()["id"]

    r = client.get("/api/engagements")
    assert r.status_code == 200
    names = [e["name"] for e in r.json()]
    assert "HTB-Lame" in names

    r = client.get(f"/api/engagements/{eid}")
    assert r.status_code == 200
    assert r.json()["notes"] == "easy"


def test_create_engagement_duplicate_name_409(tmp_home):
    client = TestClient(create_app())
    client.post("/api/engagements", json={"name": "dup"})
    r = client.post("/api/engagements", json={"name": "dup"})
    assert r.status_code == 409


def test_get_missing_engagement_404(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/engagements/999")
    assert r.status_code == 404
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/api/test_engagements.py -v
```

Expected: ImportError on `pentk_api.routers.engagements`.

- [ ] **Step 3: Implement `src/pentk_api/routers/engagements.py`**

```python
from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import EngagementIn, EngagementOut
from pentk_core.models import Engagement

router = APIRouter()


def _to_out(e: Engagement) -> EngagementOut:
    return EngagementOut(
        id=e.id, name=e.name, notes=e.notes,
        created_at=e.created_at, updated_at=e.updated_at,
    )


@router.post("/engagements", response_model=EngagementOut, status_code=status.HTTP_201_CREATED)
def create_engagement(body: EngagementIn, session: Session = Depends(get_session)) -> EngagementOut:
    e = Engagement(name=body.name, notes=body.notes)
    session.add(e)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"engagement name {body.name!r} already exists")
    session.refresh(e)
    return _to_out(e)


@router.get("/engagements", response_model=list[EngagementOut])
def list_engagements(session: Session = Depends(get_session)) -> list[EngagementOut]:
    rows = session.scalars(select(Engagement).order_by(Engagement.created_at.desc())).all()
    return [_to_out(e) for e in rows]


@router.get("/engagements/{eid}", response_model=EngagementOut)
def get_engagement(eid: int, session: Session = Depends(get_session)) -> EngagementOut:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    return _to_out(e)


@router.delete("/engagements/{eid}", status_code=status.HTTP_204_NO_CONTENT)
def delete_engagement(eid: int, session: Session = Depends(get_session)) -> Response:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    session.delete(e)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
```

- [ ] **Step 4: Wire into `src/pentk_api/main.py`**

Update import: `from pentk_api.routers import egress, engagements, health`

Update `create_app`:
```python
    app.include_router(engagements.router, prefix="/api")
```

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/api/test_engagements.py -v
```

Expected: 3 passed.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_api/routers/engagements.py src/pentk_api/main.py tests/api/test_engagements.py
git commit -m "feat(api): add engagements CRUD endpoints"
```

---

## Task 14: /api/engagements/{id}/hosts CRUD

**Files:**
- Create: `src/pentk_api/routers/hosts.py`
- Modify: `src/pentk_api/main.py`
- Create: `tests/api/test_hosts.py`

- [ ] **Step 1: Write failing test**

`tests/api/test_hosts.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _engagement(client) -> int:
    r = client.post("/api/engagements", json={"name": "e1"})
    return r.json()["id"]


def test_add_and_list_hosts(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.5", "hostname": "lab.local"})
    assert r.status_code == 201, r.text
    r = client.get(f"/api/engagements/{eid}/hosts")
    assert r.status_code == 200
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["address"] == "10.0.0.5"


def test_invalid_address_rejected(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.1; rm"})
    assert r.status_code == 400


def test_duplicate_host_409(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.5"})
    r = client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.5"})
    assert r.status_code == 409


def test_engagement_not_found(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements/999/hosts", json={"address": "10.0.0.5"})
    assert r.status_code == 404
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/api/test_hosts.py -v
```

Expected: ImportError on `pentk_api.routers.hosts`.

- [ ] **Step 3: Implement `src/pentk_api/routers/hosts.py`**

```python
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import HostIn, HostOut
from pentk_core.models import Engagement, Host
from pentk_core.validators import InvalidInputError, validate_target_address

router = APIRouter()


def _to_out(h: Host) -> HostOut:
    return HostOut(
        id=h.id, engagement_id=h.engagement_id, address=h.address,
        hostname=h.hostname, os_guess=h.os_guess, notes=h.notes, created_at=h.created_at,
    )


@router.post("/engagements/{eid}/hosts", response_model=HostOut, status_code=status.HTTP_201_CREATED)
def create_host(eid: int, body: HostIn, session: Session = Depends(get_session)) -> HostOut:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    try:
        validate_target_address(body.address)
    except InvalidInputError as ex:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(ex))
    h = Host(
        engagement_id=eid, address=body.address,
        hostname=body.hostname, notes=body.notes,
    )
    session.add(h)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"host {body.address!r} already exists in this engagement")
    session.refresh(h)
    return _to_out(h)


@router.get("/engagements/{eid}/hosts", response_model=list[HostOut])
def list_hosts(eid: int, session: Session = Depends(get_session)) -> list[HostOut]:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    rows = session.scalars(
        select(Host).where(Host.engagement_id == eid).order_by(Host.created_at.desc())
    ).all()
    return [_to_out(h) for h in rows]
```

- [ ] **Step 4: Wire into `src/pentk_api/main.py`**

Update import: `from pentk_api.routers import egress, engagements, health, hosts`

Add: `app.include_router(hosts.router, prefix="/api")`

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/api/test_hosts.py -v
```

Expected: 4 passed.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_api/routers/hosts.py src/pentk_api/main.py tests/api/test_hosts.py
git commit -m "feat(api): add hosts CRUD endpoints under engagements"
```

---

## Task 15: /api/scans (start nmap, get status, list output)

REST half of scans. WebSocket comes in Task 16.

**Files:**
- Create: `src/pentk_api/routers/scans.py`
- Modify: `src/pentk_api/main.py`
- Create: `tests/api/test_scans.py`

- [ ] **Step 1: Write failing test**

`tests/api/test_scans.py`:

```python
import time

from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _setup(client):
    e = client.post("/api/engagements", json={"name": "e1"}).json()
    h = client.post(f"/api/engagements/{e['id']}/hosts", json={"address": "127.0.0.1"}).json()
    return e, h


def test_start_nmap_scan_validates_target(tmp_home):
    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "nmap",
        "args": {"target": "10.0.0.1; rm", "timing": "T2"},
        "egress": "direct",
    })
    assert r.status_code == 400


def test_start_nmap_scan_creates_row_with_redacted_command(tmp_home, monkeypatch):
    # Stub the runner so we don't actually exec nmap during this test.
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "host_id": h["id"],
        "tool": "nmap",
        "args": {"target": "127.0.0.1", "timing": "T2"},
        "egress": "direct",
    })
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    assert r.json()["status"] == "queued"

    r = client.get(f"/api/scans/{sid}")
    assert r.status_code == 200
    assert r.json()["tool"] == "nmap"
    assert "127.0.0.1" in r.json()["command"]


def test_start_scan_unknown_tool_400(tmp_home):
    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "fakecat-9000",
        "args": {"target": "127.0.0.1"},
        "egress": "direct",
    })
    assert r.status_code == 422  # pydantic Literal rejects


def test_get_scan_output(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "host_id": h["id"],
        "tool": "nmap",
        "args": {"target": "127.0.0.1"},
        "egress": "direct",
    })
    sid = r.json()["id"]
    r = client.get(f"/api/scans/{sid}/output")
    assert r.status_code == 200
    assert r.json() == []  # no output yet because runner is stubbed


def test_real_nmap_against_localhost_runs(tmp_home):
    """Integration: actually run nmap against 127.0.0.1. Requires nmap binary."""
    import shutil
    if not shutil.which("nmap"):
        import pytest
        pytest.skip("nmap not installed")
    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "host_id": h["id"],
        "tool": "nmap",
        "args": {"target": "127.0.0.1", "ports": "22", "timing": "T4"},
        "egress": "direct",
    })
    sid = r.json()["id"]

    deadline = time.time() + 30
    while time.time() < deadline:
        r = client.get(f"/api/scans/{sid}")
        if r.json()["status"] in {"done", "error"}:
            break
        time.sleep(0.5)
    assert r.json()["status"] in {"done", "error"}
    out = client.get(f"/api/scans/{sid}/output").json()
    assert any("Nmap" in line["chunk"] or "127.0.0.1" in line["chunk"] for line in out)
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/api/test_scans.py -v
```

Expected: ImportError on `pentk_api.routers.scans`.

- [ ] **Step 3: Implement `src/pentk_api/routers/scans.py`**

```python
"""REST endpoints for scans. WebSocket added in Task 16."""
from __future__ import annotations

import asyncio
import json
import threading
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentk_api.deps import _engine_and_factory, get_proxy, get_session
from pentk_api.schemas import ScanIn, ScanOut
from pentk_core.models import Engagement, Host, Scan, ScanOutput
from pentk_core.proxy import ProxyConfig, redact_proxy_url
from pentk_core.validators import InvalidInputError
from pentk_runner.runner import ScanRunner, SubscriberQueue
from pentk_runner.tools.nmap import NmapArgs, NmapWrapper

router = APIRouter()

WRAPPERS = {
    "nmap": NmapWrapper(),
}

# In-process registry of subscriber queues, keyed by scan_id.
_SUBSCRIBERS: dict[int, list[SubscriberQueue]] = {}


def _to_out(s: Scan) -> ScanOut:
    return ScanOut(
        id=s.id, engagement_id=s.engagement_id, host_id=s.host_id,
        tool=s.tool, egress=s.egress, status=s.status, exit_code=s.exit_code,
        command=s.command, started_at=s.started_at, finished_at=s.finished_at,
    )


def _build_args(tool: str, raw: dict):
    if tool == "nmap":
        return NmapArgs(**raw)
    raise HTTPException(status.HTTP_400_BAD_REQUEST, f"unknown tool {tool!r}")


def _spawn_in_background(scan_id: int, cmd: list[str]) -> None:
    """Run the scan in a background asyncio loop on a dedicated thread.
    Tests patch this with a no-op."""
    _, Factory = _engine_and_factory()
    sub = SubscriberQueue()
    _SUBSCRIBERS.setdefault(scan_id, []).append(sub)
    runner = ScanRunner(session_factory=Factory)

    def _target():
        asyncio.run(runner.run(scan_id=scan_id, cmd=cmd, subscriber=sub))

    threading.Thread(target=_target, daemon=True).start()


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def start_scan(
    body: ScanIn,
    session: Session = Depends(get_session),
    proxy: ProxyConfig | None = Depends(get_proxy),
) -> ScanOut:
    if session.get(Engagement, body.engagement_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    if body.host_id is not None and session.get(Host, body.host_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "host not found")

    wrapper = WRAPPERS[body.tool]
    args = _build_args(body.tool, body.args.model_dump())
    try:
        cmd = wrapper.build_command(args, egress=body.egress, proxy=proxy)
    except (InvalidInputError, ValueError) as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))

    redacted = redact_proxy_url(" ".join(cmd))

    scan = Scan(
        engagement_id=body.engagement_id,
        host_id=body.host_id,
        tool=body.tool,
        args_json=json.dumps(body.args.model_dump()),
        command=redacted,
        egress=body.egress,
        status="queued",
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)

    _spawn_in_background(scan.id, cmd)
    return _to_out(scan)


@router.get("/scans/{sid}", response_model=ScanOut)
def get_scan(sid: int, session: Session = Depends(get_session)) -> ScanOut:
    s = session.get(Scan, sid)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return _to_out(s)


@router.get("/scans/{sid}/output")
def get_scan_output(sid: int, session: Session = Depends(get_session)) -> list[dict]:
    s = session.get(Scan, sid)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    rows = session.scalars(
        select(ScanOutput).where(ScanOutput.scan_id == sid).order_by(ScanOutput.id)
    ).all()
    return [{"stream": r.stream, "chunk": r.chunk, "ts": r.ts.isoformat()} for r in rows]
```

- [ ] **Step 4: Wire into `src/pentk_api/main.py`**

Update import: `from pentk_api.routers import egress, engagements, health, hosts, scans`

Add: `app.include_router(scans.router, prefix="/api")`

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/api/test_scans.py -v
```

Expected: 5 passed (last one may take ~10s if nmap installed; skips otherwise).

- [ ] **Step 6: Commit**

```bash
git add src/pentk_api/routers/scans.py src/pentk_api/main.py tests/api/test_scans.py
git commit -m "feat(api): add /api/scans REST endpoints (start, get, output)"
```

---

## Task 16: WebSocket Live Tail

**Files:**
- Modify: `src/pentk_api/routers/scans.py`
- Modify: `tests/api/test_scans.py`

- [ ] **Step 1: Add failing WS test**

Append to `tests/api/test_scans.py`:

```python
def test_websocket_streams_existing_output_then_closes(tmp_home, monkeypatch):
    """We send pre-existing scan_output rows on connect, then close on done."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "host_id": h["id"],
        "tool": "nmap", "args": {"target": "127.0.0.1"}, "egress": "direct",
    })
    sid = r.json()["id"]

    # Manually mark scan done and insert some output rows so the WS has something to replay.
    from datetime import datetime, timezone
    from pentk_api.deps import _engine_and_factory
    from pentk_core.models import Scan, ScanOutput
    _, Factory = _engine_and_factory()
    with Factory() as s:
        scan = s.get(Scan, sid)
        scan.status = "done"
        scan.exit_code = 0
        s.add(ScanOutput(scan_id=sid, stream="stdout", chunk="hello world", ts=datetime.now(timezone.utc)))
        s.commit()

    with client.websocket_connect(f"/ws/scans/{sid}") as ws:
        msg = ws.receive_json()
        assert msg["stream"] == "stdout"
        assert msg["chunk"] == "hello world"
        # Should receive a done frame and then the server closes.
        msg = ws.receive_json()
        assert msg.get("type") == "done"
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/api/test_scans.py::test_websocket_streams_existing_output_then_closes -v
```

Expected: 404 on websocket route.

- [ ] **Step 3: Add WS route to `src/pentk_api/routers/scans.py`**

Add at the bottom of the file:

```python
from fastapi import WebSocket, WebSocketDisconnect


@router.websocket("/ws/scans/{sid}")
async def scan_ws(websocket: WebSocket, sid: int) -> None:
    await websocket.accept()
    _, Factory = _engine_and_factory()

    # 1. Replay any existing output to the client.
    with Factory() as s:
        scan = s.get(Scan, sid)
        if scan is None:
            await websocket.close(code=4404)
            return
        rows = s.scalars(
            select(ScanOutput).where(ScanOutput.scan_id == sid).order_by(ScanOutput.id)
        ).all()
        for r in rows:
            await websocket.send_json({"stream": r.stream, "chunk": r.chunk, "ts": r.ts.isoformat()})
        terminal = scan.status in {"done", "error", "cancelled"}

    # 2. If scan already finished, send done frame and close.
    if terminal:
        await websocket.send_json({"type": "done"})
        await websocket.close()
        return

    # 3. Otherwise, drain new output via subscriber queue until terminal.
    subs = _SUBSCRIBERS.get(sid, [])
    if not subs:
        # Race: scan ended before we attached a sub. Re-check status.
        with Factory() as s:
            scan = s.get(Scan, sid)
            if scan and scan.status in {"done", "error", "cancelled"}:
                await websocket.send_json({"type": "done"})
                await websocket.close()
                return
        await websocket.send_json({"type": "done"})
        await websocket.close()
        return

    sub = subs[0]
    try:
        while True:
            line = await sub.get()
            await websocket.send_json({"stream": line.stream, "chunk": line.chunk})
            if line.is_done:
                await websocket.send_json({"type": "done"})
                await websocket.close()
                return
    except WebSocketDisconnect:
        return
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/api/test_scans.py -v
```

Expected: all scan tests pass (6 total now).

- [ ] **Step 5: Commit**

```bash
git add src/pentk_api/routers/scans.py tests/api/test_scans.py
git commit -m "feat(api): add /ws/scans/{id} WebSocket for live output tail"
```

---

## Task 17: Static Frontend (Single-Page UI)

A single HTML page at `/` for v1. Tabs for Dashboard / Engagements / Run-Nmap. Tailwind via Play CDN. Vanilla JS for HTMX-light interaction and WebSocket.

**Files:**
- Create: `src/pentk_web/static/index.html`
- Create: `src/pentk_web/static/app.js`
- Modify: `src/pentk_api/main.py`

- [ ] **Step 1: Create `src/pentk_web/static/index.html`**

```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>pentk</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    [x-cloak]{display:none!important;}
    pre.term{background:#0b0f14;color:#cde;border-radius:.5rem;padding:.75rem;font:12px/1.4 ui-monospace,monospace;white-space:pre-wrap;word-break:break-all;max-height:60vh;overflow:auto;}
  </style>
</head>
<body class="bg-slate-100 text-slate-900 min-h-screen">
  <header class="bg-slate-900 text-white px-4 py-3 flex items-center gap-4">
    <h1 class="font-bold text-lg">pentk</h1>
    <span class="text-xs text-slate-300">beginner-friendly pen-test toolkit (v0.1)</span>
  </header>

  <nav class="bg-white border-b px-4 py-2 flex gap-2 overflow-x-auto">
    <button data-tab="dashboard" class="tab-btn px-3 py-1 rounded font-medium">Dashboard</button>
    <button data-tab="engagements" class="tab-btn px-3 py-1 rounded font-medium">Engagements</button>
    <button data-tab="scan" class="tab-btn px-3 py-1 rounded font-medium">Run nmap</button>
  </nav>

  <main class="p-4 max-w-3xl mx-auto space-y-4">

    <!-- Dashboard -->
    <section data-pane="dashboard" class="space-y-3">
      <h2 class="text-xl font-semibold">Egress check</h2>
      <p class="text-sm text-slate-600">Confirms whether your Privado tunnel is up and hiding your real IP. Run before any scan.</p>
      <button id="check-egress" class="bg-blue-600 text-white px-3 py-2 rounded">Run check</button>
      <div id="egress-result" class="hidden mt-3 border rounded p-3 bg-white"></div>
    </section>

    <!-- Engagements -->
    <section data-pane="engagements" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Engagements</h2>
      <p class="text-sm text-slate-600">An <em>engagement</em> is a project folder for one target box, network, or lab. Each scan and host belongs to an engagement.</p>
      <form id="new-eng" class="flex gap-2">
        <input name="name" required placeholder="e.g. HTB-Lame" class="border rounded px-2 py-1 flex-1">
        <button class="bg-blue-600 text-white px-3 py-1 rounded">+ New</button>
      </form>
      <ul id="eng-list" class="divide-y bg-white border rounded"></ul>
    </section>

    <!-- Run nmap -->
    <section data-pane="scan" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Run nmap</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer">What does nmap do?</summary>
        <p class="mt-2">nmap finds which TCP ports are open on a target and tries to identify the service running on each. It is the first thing you run on a new box. Results tell you what to attack next.</p>
      </details>
      <form id="scan-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Engagement</span>
          <select name="engagement_id" required class="block border rounded px-2 py-1 w-full"></select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Target (IP, hostname, or CIDR)</span>
          <input name="target" required placeholder="10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500">Tip: for own lab targets only. Toolkit will warn if target looks public.</span>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Ports (optional)</span>
          <input name="ports" placeholder="leave blank for top 1000" class="block border rounded px-2 py-1 w-full font-mono">
        </label>
        <label class="block text-sm">
          <span class="font-medium">Timing</span>
          <select name="timing" class="block border rounded px-2 py-1 w-full">
            <option value="T2" selected>T2 — Polite (quiet, slower)</option>
            <option value="T3">T3 — Normal</option>
            <option value="T4">T4 — Aggressive (loud, faster)</option>
          </select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin (where scan appears to come from)</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Privado SOCKS5 (your IP hidden)</option>
            <option value="direct">Direct (your real IP visible — own lab only)</option>
          </select>
        </label>
        <div id="cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run scan</button>
      </form>
      <div id="scan-status" class="hidden border rounded p-3 bg-white"></div>
      <pre id="scan-output" class="term hidden"></pre>
    </section>

  </main>

  <script src="/static/app.js"></script>
</body>
</html>
```

- [ ] **Step 2: Create `src/pentk_web/static/app.js`**

```javascript
// pentk minimal frontend.
const $ = (sel, root=document) => root.querySelector(sel);
const $$ = (sel, root=document) => Array.from(root.querySelectorAll(sel));

// --- tabs ----------------------------------------------------------------
function showTab(name) {
  $$("[data-pane]").forEach(p => p.classList.toggle("hidden", p.dataset.pane !== name));
  $$(".tab-btn").forEach(b => {
    b.classList.toggle("bg-slate-200", b.dataset.tab === name);
  });
}
$$(".tab-btn").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
showTab("dashboard");

// --- egress check --------------------------------------------------------
$("#check-egress").addEventListener("click", async () => {
  const out = $("#egress-result");
  out.classList.remove("hidden");
  out.innerHTML = "Checking…";
  const r = await fetch("/api/egress/check");
  const data = await r.json();
  const cls = data.tunnel_leaks ? "bg-red-100 border-red-300"
            : !data.privado_ok ? "bg-red-100 border-red-300"
            : "bg-green-100 border-green-300";
  out.className = `mt-3 border rounded p-3 ${cls}`;
  out.innerHTML = `
    <div class="font-medium mb-1">${escapeHtml(data.banner)}</div>
    <div class="text-sm">Direct IP: <span class="font-mono">${escapeHtml(data.direct_ip ?? "—")}</span></div>
    <div class="text-sm">Privado IP: <span class="font-mono">${escapeHtml(data.privado_ip ?? "—")}</span></div>
  `;
});

// --- engagements ---------------------------------------------------------
async function loadEngagements() {
  const r = await fetch("/api/engagements");
  const rows = await r.json();
  const ul = $("#eng-list");
  ul.innerHTML = rows.length === 0
    ? '<li class="p-3 text-slate-500 text-sm">No engagements yet.</li>'
    : rows.map(e => `<li class="p-3 flex justify-between items-center">
        <span>${escapeHtml(e.name)}</span>
        <span class="text-xs text-slate-500">${new Date(e.created_at).toLocaleString()}</span>
      </li>`).join("");
  // Also populate engagement dropdown on scan form.
  const sel = $("select[name=engagement_id]");
  sel.innerHTML = rows.map(e => `<option value="${e.id}">${escapeHtml(e.name)}</option>`).join("");
}

$("#new-eng").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = ev.target.name.value.trim();
  if (!name) return;
  const r = await fetch("/api/engagements", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({name}),
  });
  if (r.status === 409) { alert("Name already exists."); return; }
  ev.target.reset();
  loadEngagements();
});
loadEngagements();

// --- scan run ------------------------------------------------------------
$("#scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const body = {
    engagement_id: parseInt(f.engagement_id.value, 10),
    tool: "nmap",
    egress: f.egress.value,
    args: {
      target: f.target.value.trim(),
      ports: f.ports.value.trim() || null,
      timing: f.timing.value,
    },
  };
  const r = await fetch("/api/scans", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  });
  if (!r.ok) { alert("Scan rejected: " + await r.text()); return; }
  const scan = await r.json();
  $("#cmd-preview").classList.remove("hidden");
  $("#cmd-preview").textContent = "$ " + scan.command;
  $("#scan-status").classList.remove("hidden");
  $("#scan-status").textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
  const out = $("#scan-output");
  out.classList.remove("hidden");
  out.textContent = "";
  attachWS(scan.id);
});

function attachWS(scanId) {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  const out = $("#scan-output");
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      $("#scan-status").textContent += " — done";
      return;
    }
    out.textContent += msg.chunk + "\n";
    out.scrollTop = out.scrollHeight;
  };
  ws.onerror = () => out.textContent += "\n[ws error]\n";
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
}
```

- [ ] **Step 3: Mount static + root in `src/pentk_api/main.py`**

Replace the file with:

```python
"""FastAPI app factory."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from pentk_api.routers import egress, engagements, health, hosts, scans

WEB_DIR = Path(__file__).resolve().parent.parent / "pentk_web" / "static"


def create_app() -> FastAPI:
    app = FastAPI(title="pentk", version="0.1.0")
    app.include_router(health.router, prefix="/api")
    app.include_router(egress.router, prefix="/api")
    app.include_router(engagements.router, prefix="/api")
    app.include_router(hosts.router, prefix="/api")
    app.include_router(scans.router, prefix="/api")

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def root() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app


app = create_app()
```

- [ ] **Step 4: Smoke-test root serves HTML**

Add to `tests/api/test_health.py`:

```python
def test_root_serves_index(tmp_home):
    client = TestClient(create_app())
    r = client.get("/")
    assert r.status_code == 200
    assert "<title>pentk</title>" in r.text


def test_static_app_js_served(tmp_home):
    client = TestClient(create_app())
    r = client.get("/static/app.js")
    assert r.status_code == 200
    assert "WebSocket" in r.text
```

- [ ] **Step 5: Run, verify pass**

```bash
pytest tests/api -v
```

Expected: all API tests pass.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_web/static/ src/pentk_api/main.py tests/api/test_health.py
git commit -m "feat(web): add minimal single-page UI (dashboard/engagements/scan)"
```

---

## Task 18: CLI Entry (`pentk init`, `pentk serve`)

**Files:**
- Create: `src/pentk_cli/main.py`
- Create: `tests/test_cli.py`

- [ ] **Step 1: Write failing test**

`tests/test_cli.py`:

```python
import subprocess
import sys

import pytest


def test_cli_init_creates_home(tmp_home):
    r = subprocess.run(
        [sys.executable, "-m", "pentk_cli.main", "init"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert (tmp_home / "config.toml").exists()
    assert (tmp_home / "wordlists").is_dir()
    assert (tmp_home / "loot").is_dir()


def test_cli_help_lists_commands():
    r = subprocess.run(
        [sys.executable, "-m", "pentk_cli.main", "--help"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "init" in r.stdout
    assert "serve" in r.stdout
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_cli.py -v
```

Expected: ImportError or "no such file".

- [ ] **Step 3: Implement `src/pentk_cli/main.py`**

```python
"""pentk CLI: `pentk init` and `pentk serve`."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def cmd_init(_args: argparse.Namespace) -> int:
    from pentk_core.config import load_config
    cfg = load_config()  # creates config.toml + ~/.pentk/ if missing
    for sub in ("wordlists", "loot", "screenshots", "payloads", "logs", "backups"):
        (cfg.home / sub).mkdir(parents=True, exist_ok=True)
    print(f"pentk initialized at {cfg.home}")
    print(f"Edit {cfg.home / 'config.toml'} to change defaults.")
    print("Set PENTK_PROXY_USER and PENTK_PROXY_PASS in your environment (or .env) for Privado.")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    uvicorn.run("pentk_api.main:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pentk", description="Beginner-friendly pen-test toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create ~/.pentk and default config")
    p_init.set_defaults(func=cmd_init)

    p_serve = sub.add_parser("serve", help="Run the web server")
    p_serve.add_argument("--host", default="127.0.0.1",
                         help="Bind host. Use your Tailscale IP to expose to phone.")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true", help="Auto-reload on file change (dev)")
    p_serve.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(cli())
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_cli.py -v
```

Expected: 2 passed.

- [ ] **Step 5: Smoke test the installed entry point**

```bash
pentk --help
```

Expected: argparse help showing `init` and `serve` subcommands.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_cli/main.py tests/test_cli.py
git commit -m "feat(cli): add `pentk init` and `pentk serve` commands"
```

---

## Task 19: Loot + Screenshot Models

Extend `pentk_core/models.py` with `Loot` and `Screenshot` tables. The schema mirrors what spec Section 3 calls for. JSON `data_json` field on `Loot` keeps it flexible (cred / hash / token / file / note).

**Files:**
- Modify: `src/pentk_core/models.py`
- Modify: `tests/test_models.py`

- [ ] **Step 1: Append failing tests for new models**

Append to `tests/test_models.py`:

```python
import json

from pentk_core.models import Loot, Screenshot


def test_create_loot_cred(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    payload = {"username": "admin", "password": "P@ss!", "service": "ssh"}
    db_session.add(Loot(
        engagement_id=e.id, kind="cred", label="ssh-admin",
        data_json=json.dumps(payload),
    ))
    db_session.commit()
    row = db_session.scalars(select(Loot)).one()
    assert row.kind == "cred"
    assert json.loads(row.data_json)["username"] == "admin"


def test_loot_cascade_on_engagement_delete(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Loot(engagement_id=e.id, kind="note", data_json='{"text":"hi"}'))
    db_session.commit()
    db_session.delete(e)
    db_session.commit()
    assert db_session.scalars(select(Loot)).all() == []


def test_screenshot_create(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Screenshot(
        engagement_id=e.id,
        file_path=f"screenshots/e1/abc.png",
        caption="login page",
    ))
    db_session.commit()
    row = db_session.scalars(select(Screenshot)).one()
    assert row.file_path.endswith("abc.png")
    assert row.caption == "login page"


def test_screenshot_cascade_on_engagement_delete(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Screenshot(engagement_id=e.id, file_path="screenshots/e1/x.png"))
    db_session.commit()
    db_session.delete(e)
    db_session.commit()
    assert db_session.scalars(select(Screenshot)).all() == []
```

- [ ] **Step 2: Run, verify failure**

```bash
pytest tests/test_models.py -v
```

Expected: 4 new failures (existing 7 still pass).

- [ ] **Step 3: Add `Loot` and `Screenshot` to `src/pentk_core/models.py`**

Append to `src/pentk_core/models.py`:

```python
class Loot(Base):
    __tablename__ = "loot"
    __table_args__ = (
        CheckConstraint("kind IN ('cred','hash','token','file','note')", name="ck_loot_kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    label: Mapped[Optional[str]] = mapped_column(String(255))
    data_json: Mapped[Optional[str]] = mapped_column(Text)
    file_path: Mapped[Optional[str]] = mapped_column(String(1024))   # relative to ~/.pentk/loot/
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Screenshot(Base):
    __tablename__ = "screenshot"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"), nullable=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)   # relative to ~/.pentk/screenshots/
    caption: Mapped[Optional[str]] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
```

- [ ] **Step 4: Run, verify pass**

```bash
pytest tests/test_models.py -v
```

Expected: 11 passed (7 original + 4 new).

- [ ] **Step 5: Commit**

```bash
git add src/pentk_core/models.py tests/test_models.py
git commit -m "feat(core): add Loot and Screenshot ORM models"
```

---

## Task 20: Loot CRUD Endpoints + UI Tab

REST endpoints to create/list/delete loot scoped to an engagement. Loot is the "engagement journal" surface — plain CRUD, no business logic.

**Files:**
- Create: `src/pentk_api/routers/loot.py`
- Modify: `src/pentk_api/main.py`
- Modify: `src/pentk_api/schemas.py`
- Create: `tests/api/test_loot.py`
- Modify: `src/pentk_web/static/index.html`
- Modify: `src/pentk_web/static/app.js`

- [ ] **Step 1: Add schemas**

Append to `src/pentk_api/schemas.py`:

```python
class LootIn(BaseModel):
    host_id: Optional[int] = None
    kind: Literal["cred", "hash", "token", "file", "note"]
    label: Optional[str] = None
    data: Optional[dict] = None       # serialized to data_json server-side


class LootOut(BaseModel):
    id: int
    engagement_id: int
    host_id: Optional[int]
    kind: str
    label: Optional[str]
    data: Optional[dict]
    file_path: Optional[str]
    created_at: datetime
```

- [ ] **Step 2: Write failing test**

`tests/api/test_loot.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _engagement(client) -> int:
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_add_and_list_loot(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/loot", json={
        "kind": "cred",
        "label": "ssh-admin",
        "data": {"username": "admin", "password": "P@ss!", "service": "ssh"},
    })
    assert r.status_code == 201, r.text
    lid = r.json()["id"]
    assert r.json()["data"]["username"] == "admin"

    r = client.get(f"/api/engagements/{eid}/loot")
    assert r.status_code == 200
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["kind"] == "cred"


def test_invalid_kind_rejected(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/loot", json={"kind": "bogus"})
    assert r.status_code == 422


def test_loot_engagement_404(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements/999/loot", json={"kind": "note", "data": {"text": "x"}})
    assert r.status_code == 404


def test_delete_loot(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/loot", json={"kind": "note", "data": {"text": "x"}})
    lid = r.json()["id"]
    r = client.delete(f"/api/engagements/{eid}/loot/{lid}")
    assert r.status_code == 204
    r = client.get(f"/api/engagements/{eid}/loot")
    assert r.json() == []
```

- [ ] **Step 3: Run, verify failure**

```bash
pytest tests/api/test_loot.py -v
```

Expected: ImportError on `pentk_api.routers.loot`.

- [ ] **Step 4: Implement `src/pentk_api/routers/loot.py`**

```python
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import LootIn, LootOut
from pentk_core.models import Engagement, Loot

router = APIRouter()


def _to_out(l: Loot) -> LootOut:
    return LootOut(
        id=l.id, engagement_id=l.engagement_id, host_id=l.host_id,
        kind=l.kind, label=l.label,
        data=json.loads(l.data_json) if l.data_json else None,
        file_path=l.file_path, created_at=l.created_at,
    )


@router.post("/engagements/{eid}/loot", response_model=LootOut, status_code=status.HTTP_201_CREATED)
def create_loot(eid: int, body: LootIn, session: Session = Depends(get_session)) -> LootOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    l = Loot(
        engagement_id=eid,
        host_id=body.host_id,
        kind=body.kind,
        label=body.label,
        data_json=json.dumps(body.data) if body.data is not None else None,
    )
    session.add(l)
    session.commit()
    session.refresh(l)
    return _to_out(l)


@router.get("/engagements/{eid}/loot", response_model=list[LootOut])
def list_loot(eid: int, session: Session = Depends(get_session)) -> list[LootOut]:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    rows = session.scalars(
        select(Loot).where(Loot.engagement_id == eid).order_by(Loot.created_at.desc())
    ).all()
    return [_to_out(l) for l in rows]


@router.delete("/engagements/{eid}/loot/{lid}", status_code=status.HTTP_204_NO_CONTENT)
def delete_loot(eid: int, lid: int, session: Session = Depends(get_session)) -> Response:
    l = session.get(Loot, lid)
    if l is None or l.engagement_id != eid:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "loot not found")
    session.delete(l)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
```

- [ ] **Step 5: Wire into `src/pentk_api/main.py`**

Update import: `from pentk_api.routers import egress, engagements, health, hosts, loot, scans`

Add: `app.include_router(loot.router, prefix="/api")`

- [ ] **Step 6: Add Loot tab to UI**

In `src/pentk_web/static/index.html`, add a new nav button after the existing tabs:

```html
    <button data-tab="loot" class="tab-btn px-3 py-1 rounded font-medium">Loot</button>
```

Add a new `<section>` inside `<main>`:

```html
    <!-- Loot -->
    <section data-pane="loot" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Loot</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer">What is loot?</summary>
        <p class="mt-2">Loot = anything you collect during a test: usernames + passwords, file hashes, tokens, downloaded files, free-form notes. Tied to an engagement so you can find it again later.</p>
      </details>
      <form id="loot-form" class="space-y-2 bg-white border rounded p-3">
        <label class="block text-sm">
          <span class="font-medium">Engagement</span>
          <select name="engagement_id" required class="block border rounded px-2 py-1 w-full"></select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Kind</span>
          <select name="kind" class="block border rounded px-2 py-1 w-full">
            <option value="cred">Credential (username + password)</option>
            <option value="hash">Hash</option>
            <option value="token">Token / API key</option>
            <option value="file">Downloaded file (path note)</option>
            <option value="note">Free note</option>
          </select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Label</span>
          <input name="label" placeholder="e.g. ssh-admin" class="block border rounded px-2 py-1 w-full">
        </label>
        <label class="block text-sm">
          <span class="font-medium">Data (JSON)</span>
          <textarea name="data" rows="3" placeholder='{"username":"admin","password":"hunter2"}' class="block border rounded px-2 py-1 w-full font-mono text-xs"></textarea>
        </label>
        <button class="bg-blue-600 text-white px-3 py-1 rounded">Save loot</button>
      </form>
      <ul id="loot-list" class="divide-y bg-white border rounded"></ul>
    </section>
```

- [ ] **Step 7: Add JS for loot tab in `src/pentk_web/static/app.js`**

Append to `app.js`:

```javascript
// --- loot ----------------------------------------------------------------
async function loadLoot() {
  // Use first engagement for v1 simplicity.
  const eng = await fetch("/api/engagements").then(r => r.json());
  const sel = document.querySelector("#loot-form select[name=engagement_id]");
  sel.innerHTML = eng.map(e => `<option value="${e.id}">${escapeHtml(e.name)}</option>`).join("");
  if (eng.length === 0) {
    document.querySelector("#loot-list").innerHTML =
      '<li class="p-3 text-slate-500 text-sm">No engagements yet — create one first.</li>';
    return;
  }
  const eid = sel.value || eng[0].id;
  const rows = await fetch(`/api/engagements/${eid}/loot`).then(r => r.json());
  const ul = document.querySelector("#loot-list");
  ul.innerHTML = rows.length === 0
    ? '<li class="p-3 text-slate-500 text-sm">No loot yet.</li>'
    : rows.map(l => `<li class="p-3 flex justify-between items-start gap-3">
        <div>
          <div class="text-sm"><span class="font-mono bg-slate-200 px-1 rounded">${escapeHtml(l.kind)}</span> ${escapeHtml(l.label || "")}</div>
          <pre class="text-xs text-slate-600 font-mono whitespace-pre-wrap">${escapeHtml(JSON.stringify(l.data ?? {}, null, 2))}</pre>
        </div>
        <button data-loot-del="${l.id}" data-loot-eng="${eid}" class="text-red-600 text-sm">Delete</button>
      </li>`).join("");
}

document.querySelector("#loot-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  let data = null;
  if (f.data.value.trim()) {
    try { data = JSON.parse(f.data.value); }
    catch (e) { alert("Data must be valid JSON: " + e.message); return; }
  }
  const eid = parseInt(f.engagement_id.value, 10);
  const r = await fetch(`/api/engagements/${eid}/loot`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({kind: f.kind.value, label: f.label.value || null, data}),
  });
  if (!r.ok) { alert("Failed: " + await r.text()); return; }
  f.reset();
  loadLoot();
});

document.querySelector("#loot-list").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-loot-del]");
  if (!btn) return;
  if (!confirm("Delete this loot entry?")) return;
  const lid = btn.dataset.lootDel, eid = btn.dataset.lootEng;
  const r = await fetch(`/api/engagements/${eid}/loot/${lid}`, {method: "DELETE"});
  if (r.ok) loadLoot();
});

// Refresh loot whenever the tab is shown.
document.querySelector('[data-tab="loot"]').addEventListener("click", loadLoot);
```

- [ ] **Step 8: Run, verify pass**

```bash
pytest tests/api/test_loot.py -v
```

Expected: 4 passed.

- [ ] **Step 9: Commit**

```bash
git add src/pentk_api/routers/loot.py src/pentk_api/schemas.py src/pentk_api/main.py \
        src/pentk_web/static/index.html src/pentk_web/static/app.js \
        tests/api/test_loot.py
git commit -m "feat(loot): add loot CRUD endpoints and UI tab"
```

---

## Task 21: Screenshot Upload + UI Gallery

Multipart upload endpoint that saves files under `~/.pentk/screenshots/<engagement_id>/<uuid>.<ext>`. UI tab shows thumbnails. Plain image only (PNG/JPG/WEBP) — content-type checked, magic-bytes sniffed, non-image rejected.

**Files:**
- Create: `src/pentk_api/routers/screenshots.py`
- Modify: `src/pentk_api/main.py`
- Modify: `src/pentk_api/schemas.py`
- Create: `tests/api/test_screenshots.py`
- Modify: `src/pentk_web/static/index.html`
- Modify: `src/pentk_web/static/app.js`

- [ ] **Step 1: Add schema**

Append to `src/pentk_api/schemas.py`:

```python
class ScreenshotOut(BaseModel):
    id: int
    engagement_id: int
    host_id: Optional[int]
    file_path: str
    caption: Optional[str]
    created_at: datetime
```

- [ ] **Step 2: Write failing test**

`tests/api/test_screenshots.py`:

```python
import io
import struct

from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _png_bytes() -> bytes:
    """Minimal valid 1x1 PNG."""
    return (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
        b"\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )


def _engagement(client) -> int:
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_upload_and_list_screenshot(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("login.png", _png_bytes(), "image/png")},
        data={"caption": "login page"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["caption"] == "login page"
    assert body["file_path"].endswith(".png")

    r = client.get(f"/api/engagements/{eid}/screenshots")
    assert r.status_code == 200
    assert len(r.json()) == 1


def test_reject_non_image(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("evil.exe", b"MZ\x90\x00rest of pe", "image/png")},
        data={"caption": "fake"},
    )
    assert r.status_code == 400


def test_reject_oversize(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    big = _png_bytes() + b"\x00" * (15 * 1024 * 1024)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("big.png", big, "image/png")},
    )
    assert r.status_code == 413
```

- [ ] **Step 3: Run, verify failure**

```bash
pytest tests/api/test_screenshots.py -v
```

Expected: ImportError on `pentk_api.routers.screenshots`.

- [ ] **Step 4: Implement `src/pentk_api/routers/screenshots.py`**

```python
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentk_api.deps import get_config, get_session
from pentk_api.schemas import ScreenshotOut
from pentk_core.config import Config
from pentk_core.models import Engagement, Screenshot

router = APIRouter()

MAX_BYTES = 10 * 1024 * 1024
MAGIC = {
    b"\x89PNG\r\n\x1a\n": ".png",
    b"\xff\xd8\xff": ".jpg",
    b"RIFF": ".webp",   # weak; refined below
}


def _sniff(data: bytes) -> Optional[str]:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    return None


def _to_out(s: Screenshot) -> ScreenshotOut:
    return ScreenshotOut(
        id=s.id, engagement_id=s.engagement_id, host_id=s.host_id,
        file_path=s.file_path, caption=s.caption, created_at=s.created_at,
    )


@router.post(
    "/engagements/{eid}/screenshots",
    response_model=ScreenshotOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_screenshot(
    eid: int,
    file: UploadFile = File(...),
    caption: Optional[str] = Form(None),
    host_id: Optional[int] = Form(None),
    session: Session = Depends(get_session),
    cfg: Config = Depends(get_config),
) -> ScreenshotOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")

    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "file too large (max 10MB)")
    ext = _sniff(data)
    if ext is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "file is not a supported image (PNG/JPG/WEBP)")

    target_dir = cfg.home / "screenshots" / str(eid)
    target_dir.mkdir(parents=True, exist_ok=True)
    name = f"{uuid.uuid4().hex}{ext}"
    target = target_dir / name
    target.write_bytes(data)

    rel = str(Path("screenshots") / str(eid) / name)
    s = Screenshot(engagement_id=eid, host_id=host_id, file_path=rel, caption=caption)
    session.add(s)
    session.commit()
    session.refresh(s)
    return _to_out(s)


@router.get("/engagements/{eid}/screenshots", response_model=list[ScreenshotOut])
def list_screenshots(eid: int, session: Session = Depends(get_session)) -> list[ScreenshotOut]:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    rows = session.scalars(
        select(Screenshot).where(Screenshot.engagement_id == eid).order_by(Screenshot.created_at.desc())
    ).all()
    return [_to_out(s) for s in rows]


@router.get("/engagements/{eid}/screenshots/{sid}/raw")
def get_screenshot_raw(eid: int, sid: int, session: Session = Depends(get_session), cfg: Config = Depends(get_config)):
    from fastapi.responses import FileResponse

    s = session.get(Screenshot, sid)
    if s is None or s.engagement_id != eid:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "screenshot not found")
    full = (cfg.home / s.file_path).resolve()
    if not str(full).startswith(str(cfg.home.resolve())):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "path escape")
    if not full.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "file missing")
    return FileResponse(str(full))
```

- [ ] **Step 5: Wire into `src/pentk_api/main.py`**

Update import: `from pentk_api.routers import egress, engagements, health, hosts, loot, scans, screenshots`

Add: `app.include_router(screenshots.router, prefix="/api")`

- [ ] **Step 6: Add Screenshots tab to UI**

In `src/pentk_web/static/index.html`, add nav button:

```html
    <button data-tab="shots" class="tab-btn px-3 py-1 rounded font-medium">Screenshots</button>
```

Add section:

```html
    <!-- Screenshots -->
    <section data-pane="shots" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Screenshots</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer">What goes here?</summary>
        <p class="mt-2">Snap things you find — login pages, error messages, leaked info — and attach them to the engagement. PNG/JPG/WEBP under 10 MB.</p>
      </details>
      <form id="shot-form" class="space-y-2 bg-white border rounded p-3">
        <label class="block text-sm">
          <span class="font-medium">Engagement</span>
          <select name="engagement_id" required class="block border rounded px-2 py-1 w-full"></select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Image</span>
          <input type="file" name="file" accept="image/png,image/jpeg,image/webp" required class="block w-full">
        </label>
        <label class="block text-sm">
          <span class="font-medium">Caption</span>
          <input name="caption" class="block border rounded px-2 py-1 w-full">
        </label>
        <button class="bg-blue-600 text-white px-3 py-1 rounded">Upload</button>
      </form>
      <div id="shot-gallery" class="grid grid-cols-2 sm:grid-cols-3 gap-2"></div>
    </section>
```

- [ ] **Step 7: Add JS for screenshots tab in `src/pentk_web/static/app.js`**

Append to `app.js`:

```javascript
// --- screenshots ---------------------------------------------------------
async function loadShots() {
  const eng = await fetch("/api/engagements").then(r => r.json());
  const sel = document.querySelector("#shot-form select[name=engagement_id]");
  sel.innerHTML = eng.map(e => `<option value="${e.id}">${escapeHtml(e.name)}</option>`).join("");
  const gallery = document.querySelector("#shot-gallery");
  if (eng.length === 0) {
    gallery.innerHTML = '<div class="text-slate-500 text-sm">No engagements yet.</div>';
    return;
  }
  const eid = sel.value || eng[0].id;
  const rows = await fetch(`/api/engagements/${eid}/screenshots`).then(r => r.json());
  gallery.innerHTML = rows.length === 0
    ? '<div class="text-slate-500 text-sm col-span-full">No screenshots yet.</div>'
    : rows.map(s => `<figure class="bg-white border rounded p-1">
        <img src="/api/engagements/${eid}/screenshots/${s.id}/raw" alt="${escapeHtml(s.caption || "")}" class="w-full h-32 object-cover rounded">
        <figcaption class="text-xs p-1 truncate">${escapeHtml(s.caption || "")}</figcaption>
      </figure>`).join("");
}

document.querySelector("#shot-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const eid = parseInt(f.engagement_id.value, 10);
  const fd = new FormData();
  fd.append("file", f.file.files[0]);
  if (f.caption.value) fd.append("caption", f.caption.value);
  const r = await fetch(`/api/engagements/${eid}/screenshots`, {method: "POST", body: fd});
  if (!r.ok) { alert("Upload failed: " + await r.text()); return; }
  f.reset();
  loadShots();
});

document.querySelector('[data-tab="shots"]').addEventListener("click", loadShots);
```

- [ ] **Step 8: Run, verify pass**

```bash
pytest tests/api/test_screenshots.py -v
```

Expected: 3 passed.

- [ ] **Step 9: Commit**

```bash
git add src/pentk_api/routers/screenshots.py src/pentk_api/schemas.py src/pentk_api/main.py \
        src/pentk_web/static/index.html src/pentk_web/static/app.js \
        tests/api/test_screenshots.py
git commit -m "feat(screenshots): add image upload endpoint with magic-byte sniff and gallery"
```

---

## Task 22: Knowledge Framework + Glossary Skeleton

Markdown files under `pentk_web/knowledge/` rendered server-side via `markdown` library to safe HTML. Endpoints expose them by key. Frontend has a "Learn" sidebar drawer that loads relevant content per page (only nmap content in v1; Plan 4 fills the rest).

**Files:**
- Create: `src/pentk_api/routers/knowledge.py`
- Modify: `src/pentk_api/main.py`
- Modify: `src/pentk_api/schemas.py`
- Modify: `pyproject.toml` (add `markdown>=3.6`, `bleach>=6.1`)
- Create: `src/pentk_web/knowledge/nmap.md`
- Create: `src/pentk_web/knowledge/glossary.md`
- Create: `src/pentk_web/knowledge/services/README.md`
- Create: `tests/api/test_knowledge.py`
- Modify: `src/pentk_web/static/index.html`
- Modify: `src/pentk_web/static/app.js`

- [ ] **Step 1: Add markdown deps**

Edit `pyproject.toml`, in `[project] dependencies` add:
```
    "markdown>=3.6",
    "bleach>=6.1",
```

Reinstall:
```bash
pip install -e ".[dev]"
```

- [ ] **Step 2: Create knowledge content (skeletons)**

`src/pentk_web/knowledge/nmap.md`:

```markdown
# nmap

**What it does.** nmap finds which TCP ports on a target accept connections, and tries to identify the program running on each. It is the first tool you run on a new target. Results tell you what to attack next.

**When to use.** Always, on any new host.

**How to read results.**

- `22/tcp open ssh OpenSSH 8.2p1` — port 22 is reachable, running OpenSSH 8.2p1. Try `ssh-audit` next, look up CVEs for that version.
- `80/tcp open http Apache 2.4.41` — web server is up. Move on to web enum (subfinder → whatweb → ffuf).
- `closed` / `filtered` ports — not reachable, ignore.

**Quietness tips.**

- Default timing here is `T2` (polite). Slower than default but much harder to spot in logs.
- TCP-connect scan (`-sT`) only — works through SOCKS proxy. Raw SYN scans don't.
- When egress = Privado, the toolkit forces `-sT -Pn`.
```

`src/pentk_web/knowledge/glossary.md`:

```markdown
# Glossary

Plain-English definitions of terms used in the GUI. Filled out further in Plan 4.

**Egress.** Where your scan traffic appears to come from. "Direct" = your real IP. "Privado" = bounced through PrivadoVPN's SOCKS5 proxy first, so the target sees Privado's IP instead.

**Port.** A numbered slot on a computer where a specific program listens for connections. SSH = port 22, HTTP = 80, HTTPS = 443.

**Service.** The program listening on a port. nmap tries to identify it (e.g. "OpenSSH 8.2p1").

**SOCKS5.** A protocol for forwarding TCP traffic through a proxy. Most pen-test tools support it natively or via `proxychains`.

**RFC1918.** The set of "private" IPv4 ranges that are not routed on the public internet: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. Your home LAN uses one of these.

**CGNAT.** "Carrier-grade NAT", `100.64.0.0/10`. Tailscale uses this range for the addresses it gives your devices.

**Tailscale.** A VPN-like mesh that connects all your own devices privately. Lets your phone reach a server at home without exposing the server to the internet.

**Engagement.** A folder for one target box / network / lab session. Hosts, scans, loot, screenshots all hang off an engagement.
```

`src/pentk_web/knowledge/services/README.md`:

```markdown
# Service explainers

This directory holds per-service markdown explainers shown next to scan
findings. Filename is the port number, e.g. `22.md`, `80.md`, `445.md`.

In Plan 1, only `README.md` (this file) lives here. Plan 4 fills out
the per-port files.
```

- [ ] **Step 3: Add schema**

Append to `src/pentk_api/schemas.py`:

```python
class KnowledgeOut(BaseModel):
    key: str
    title: str
    html: str
```

- [ ] **Step 4: Write failing test**

`tests/api/test_knowledge.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_get_nmap_knowledge(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/nmap")
    assert r.status_code == 200
    body = r.json()
    assert body["key"] == "nmap"
    assert "<h1>nmap</h1>" in body["html"]
    assert "TCP-connect" in body["html"]


def test_get_glossary(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/glossary")
    assert r.status_code == 200
    body = r.json()
    assert "Egress" in body["html"]


def test_unknown_key_404(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/does-not-exist")
    assert r.status_code == 404


def test_path_traversal_rejected(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/..%2F..%2Fetc%2Fpasswd")
    assert r.status_code in {404, 400}
```

- [ ] **Step 5: Run, verify failure**

```bash
pytest tests/api/test_knowledge.py -v
```

Expected: ImportError on `pentk_api.routers.knowledge`.

- [ ] **Step 6: Implement `src/pentk_api/routers/knowledge.py`**

```python
import re
from pathlib import Path

import bleach
import markdown as md
from fastapi import APIRouter, HTTPException, status

from pentk_api.schemas import KnowledgeOut

router = APIRouter()

KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent.parent / "pentk_web" / "knowledge"
KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
ALLOWED_TAGS = [
    "h1", "h2", "h3", "h4", "p", "ul", "ol", "li", "strong", "em",
    "code", "pre", "blockquote", "a", "br", "hr",
]
ALLOWED_ATTRS = {"a": ["href", "title"]}


def _render(text: str) -> str:
    raw_html = md.markdown(text, extensions=["fenced_code", "tables"])
    return bleach.clean(raw_html, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)


def _title_from_md(text: str, default: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("# "):
            return s[2:].strip()
    return default


@router.get("/knowledge/{key}", response_model=KnowledgeOut)
def get_knowledge(key: str) -> KnowledgeOut:
    if not KEY_RE.match(key):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid key")
    candidate = (KNOWLEDGE_DIR / f"{key}.md").resolve()
    if not str(candidate).startswith(str(KNOWLEDGE_DIR.resolve())):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid key")
    if not candidate.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no knowledge entry for {key!r}")
    text = candidate.read_text(encoding="utf-8")
    return KnowledgeOut(key=key, title=_title_from_md(text, key), html=_render(text))
```

- [ ] **Step 7: Wire into `src/pentk_api/main.py`**

Update import: `from pentk_api.routers import egress, engagements, health, hosts, knowledge, loot, scans, screenshots`

Add: `app.include_router(knowledge.router, prefix="/api")`

- [ ] **Step 8: Add Learn drawer to UI**

In `src/pentk_web/static/index.html`, just inside `<body>` at the very top, add:

```html
  <aside id="learn-drawer" class="fixed top-0 right-0 h-full w-80 bg-white shadow-2xl border-l p-4 overflow-y-auto z-50 hidden">
    <div class="flex justify-between items-center mb-2">
      <h3 class="font-semibold">Learn</h3>
      <button id="learn-close" class="text-slate-500">&times;</button>
    </div>
    <article id="learn-content" class="prose prose-sm max-w-none"></article>
  </aside>
  <button id="learn-toggle" class="fixed bottom-4 right-4 bg-blue-600 text-white rounded-full w-12 h-12 shadow-lg z-40">?</button>
```

- [ ] **Step 9: Add JS for the drawer in `src/pentk_web/static/app.js`**

Append:

```javascript
// --- learn drawer --------------------------------------------------------
const learnDrawer = document.querySelector("#learn-drawer");
const learnContent = document.querySelector("#learn-content");

const KEY_FOR_TAB = {
  dashboard: "glossary",
  engagements: "glossary",
  scan: "nmap",
  loot: "glossary",
  shots: "glossary",
};

async function showLearnFor(key) {
  learnContent.innerHTML = "Loading…";
  learnDrawer.classList.remove("hidden");
  const r = await fetch(`/api/knowledge/${key}`);
  if (!r.ok) {
    learnContent.innerHTML = `<p>No content yet for <code>${escapeHtml(key)}</code>.</p>`;
    return;
  }
  const data = await r.json();
  learnContent.innerHTML = data.html;
}

document.querySelector("#learn-toggle").addEventListener("click", () => {
  const activeBtn = document.querySelector(".tab-btn.bg-slate-200");
  const tab = activeBtn ? activeBtn.dataset.tab : "dashboard";
  showLearnFor(KEY_FOR_TAB[tab] || "glossary");
});

document.querySelector("#learn-close").addEventListener("click", () => {
  learnDrawer.classList.add("hidden");
});
```

- [ ] **Step 10: Run, verify pass**

```bash
pytest tests/api/test_knowledge.py -v
```

Expected: 4 passed.

- [ ] **Step 11: Commit**

```bash
git add src/pentk_api/routers/knowledge.py src/pentk_api/schemas.py src/pentk_api/main.py \
        src/pentk_web/knowledge/ src/pentk_web/static/index.html src/pentk_web/static/app.js \
        tests/api/test_knowledge.py pyproject.toml
git commit -m "feat(knowledge): add markdown-rendered explainer endpoint and Learn drawer"
```

---

## Task 23: Manual Test Doc

Document the end-to-end manual test the engineer (and user) should run before declaring Plan 1 complete.

**Files:**
- Create: `docs/manual-test-plan-1.md`

- [ ] **Step 1: Write `docs/manual-test-plan-1.md`**

```markdown
# Plan 1 Manual Test — Walking Skeleton

Run after all 18 tasks complete. Verifies the entire stack works on real hardware.

## Prerequisites

- WSL2 with nmap and proxychains4 installed
- Privado SOCKS5 credentials in `.env` (`PENTK_PROXY_USER`, `PENTK_PROXY_PASS`)
- Tailscale running on Windows host and on Doogee phone
- A target on the local LAN you control (e.g. another VM, your router web UI on `192.168.1.1`)

## Setup

```bash
source .venv/bin/activate
pentk init
```

Note your Windows machine's Tailscale IP (e.g. `100.96.10.5`):
```bash
tailscale ip -4
```

## Start the server

```bash
pentk serve --host 0.0.0.0 --port 8000
```

(Binding to `0.0.0.0` is acceptable for this manual test because Windows firewall plus Tailscale ACLs already restrict access. Future hardening can move to explicit Tailscale-IP binding.)

## Test from desktop browser first

1. Open `http://127.0.0.1:8000`. UI loads.
2. Click **Run check** on Dashboard.
3. Verify the result shows two distinct IPs and `Privado OK`.
4. Switch to **Engagements**, create one called "manual-test".
5. Switch to **Run nmap**:
   - Engagement: manual-test
   - Target: a known-up host on your LAN (e.g. `192.168.1.1`)
   - Ports: leave blank
   - Timing: T2
   - Origin: **Direct** (RFC1918 target — Privado not useful inside LAN)
6. Click **Run scan**.
7. Live output should appear in the terminal pane within a few seconds.
8. Scan ends with `[scan finished]`.

## Test from phone over Tailscale

1. On phone, open Chrome to `http://<windows-tailscale-ip>:8000`.
2. Repeat the egress check. Privado IP should match the desktop result.
3. Run the same nmap scan from the phone form.
4. Confirm live output streams to the phone.

## Test Privado egress against a public lab target

(Optional — use only an authorized internet-facing target you own, e.g. a tiny VPS you've spun up for practice. Skip this step if you have nothing suitable.)

1. Set Origin = **Privado**.
2. Run nmap against the public target.
3. Check the target's web/SSH logs: source IP should match `Privado IP` from the egress check, not your home IP.

## Pass criteria

- All UI flows complete without errors.
- Egress check shows distinct direct vs Privado IPs.
- Scan output streams live to phone within < 1s of appearing in nmap stdout.
- No proxy credentials appear in:
  - Scan command preview
  - Scan output
  - Server logs
  - Browser DevTools network tab

If any criterion fails, file a bug before proceeding to Plan 2.
```

- [ ] **Step 2: Commit**

```bash
git add docs/manual-test-plan-1.md
git commit -m "docs: add Plan 1 manual test procedure"
```

---

## Task 24: Final Sweep — Coverage Check + README Polish

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Run full test suite with coverage**

```bash
pytest --cov=src --cov-report=term-missing
```

Expected: all tests pass. Coverage on `pentk_core/validators.py`, `pentk_core/proxy.py`, `pentk_runner/egress.py`, `pentk_runner/tools/nmap.py` should be 100%. Other files >70%.

If `validators.py`, `proxy.py`, `egress.py`, or `nmap.py` are below 100%, add tests for the missing lines and commit them as `test: cover edge cases in <file>` before continuing.

- [ ] **Step 2: Replace `README.md` with a real quickstart**

```markdown
# pentk

Beginner-friendly pen-test learning toolkit. Mobile-first web GUI, runs on Windows + WSL2, accessible from a phone over Tailscale, with optional egress through PrivadoVPN SOCKS5.

> ⚠️ **Targets must be your own.** This toolkit ships safety guards (RFC1918 callback validation, public-IP target confirmation prompts) but ultimately the operator is responsible for scoping. Scan only systems you own or have written authorization for.

See the design spec at [docs/superpowers/specs/2026-04-25-pentk-design.md](docs/superpowers/specs/2026-04-25-pentk-design.md).

## What works in v0.1 (Plan 1)

- nmap (TCP-connect with service detection) end-to-end via the GUI
- Egress pre-flight: shows direct vs Privado IP side by side
- Per-scan toggle: direct or Privado SOCKS5
- Live output streamed via WebSocket to phone or desktop
- Engagements + hosts CRUD
- Loot tracker (creds, hashes, tokens, files, notes) tied to engagement
- Screenshot upload + gallery (PNG/JPG/WEBP, magic-byte sniff, 10MB cap)
- Knowledge framework: markdown explainers + glossary, "Learn" drawer
- All proxy creds redacted in DB, UI, and logs

## Roadmap (Plans 2–5)

- Plan 2: web enum suite — subfinder, whatweb, ffuf, gobuster
- Plan 3: exploitation — revshell generator, ncat listener with xterm, msfvenom wrapper
- Plan 4: beginner-mode polish + content fill (per-tool knowledge, per-port service explainers, glossary content, "next step" suggestions)
- Plan 5: v2 stretch — vuln scanning, cred attacks, exit chaining, AI assistant

## Quickstart (WSL2 Ubuntu 24.04)

```bash
# 1. Install system deps
sudo apt update
sudo apt install -y python3.11 python3.11-venv python3-pip nmap proxychains4 git

# 2. Clone + venv
git clone <repo>
cd pentk
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 3. Configure secrets
cp .env.example .env
# edit .env, fill PENTK_PROXY_USER and PENTK_PROXY_PASS from Privado dashboard

# 4. Initialize
pentk init

# 5. Start server (bind to 0.0.0.0 to allow phone access via Tailscale)
pentk serve --host 0.0.0.0 --port 8000

# 6. Browser → http://127.0.0.1:8000
#    Phone (after joining same Tailscale net) → http://<windows-tailscale-ip>:8000
```

## Test

```bash
pytest
pytest --cov=src --cov-report=term-missing
```

## Manual test

After all unit tests pass, run [docs/manual-test-plan-1.md](docs/manual-test-plan-1.md) on real hardware before declaring v0.1 done.
```

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: rewrite README for v0.1 quickstart and roadmap"
```

- [ ] **Step 4: Verify clean tree**

```bash
git status
git log --oneline | head -25
```

Expected: working tree clean. ~24 commits, one per task.

---

## Self-Review Notes (engineer should not need to read; left for plan author)

- **Spec coverage check:** Plan 1 covers spec sections 1 (purpose/scope: nmap + loot + screenshots + knowledge framework all in scope; remaining wrappers deferred), 2 (architecture full), 3 (data model: engagement/host/service/scan/scan_output/finding/loot/screenshot covered; listener/payload deferred to Plan 3), 4 (nmap wrapper only; remaining wrappers deferred), 5 (P1 quietness via egress + privado default; P2 mobile-first UI + tooltip-light copy lands here, P3 knowledge framework lands here, full content fill in Plan 4), 6 (testing layers 1+2+4 covered; layer 3 covered for nmap-localhost only; layer 5 covered as manual-test-plan-1.md), 8 (this plan = "Plan 1" of the phasing).
- **Placeholders:** none. `services/README.md` exists explicitly as a placeholder for Plan 4 to fill out per-port files; that is by design, not a TODO.
- **Type consistency:** `NmapArgs`, `NmapWrapper`, `Finding`, `ScanRunner`, `SubscriberQueue`, `ProxyConfig`, `EgressCheckResult`, `Loot`, `Screenshot`, `LootIn/Out`, `ScreenshotOut`, `KnowledgeOut`, schemas — used consistently across tasks. Cross-checked.
- **Beginner Mode:** spec marks ON-by-default; plan ships the `beginner_mode` config flag wired in Task 2 + the Learn drawer + knowledge endpoints in Task 22. Per-tool content + per-port explainers + "next step" wiring lands in Plan 4.
- **Phasing alignment:** matches spec Section 8 — Plan 1 ends with a complete usable loop (recon → record findings → screenshot), not a half-product.
