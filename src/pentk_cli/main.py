"""pentk CLI: `pentk init`, `pentk serve`, `pentk doctor`."""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


def cmd_init(_args: argparse.Namespace) -> int:
    from importlib.resources import files
    from pentk_core.config import load_config
    cfg = load_config()  # creates config.toml + ~/.pentk/ if missing
    for sub in ("wordlists", "loot", "screenshots", "payloads", "logs", "backups"):
        (cfg.home / sub).mkdir(parents=True, exist_ok=True)

    # Copy bundled starter wordlists, never overwriting user files.
    seeds = files("pentk_core.seeds.wordlists")
    dest_dir = cfg.home / "wordlists"
    for entry in seeds.iterdir():
        if entry.name.startswith("__") or not entry.name.endswith(".txt"):
            continue
        dest = dest_dir / entry.name
        if dest.exists():
            continue
        dest.write_text(entry.read_text(encoding="utf-8"), encoding="utf-8")

    print(f"pentk initialized at {cfg.home}")
    print(f"Edit {cfg.home / 'config.toml'} to change defaults.")
    print("Set PENTK_PROXY_USER and PENTK_PROXY_PASS in your environment (or .env) if your proxy needs auth.")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    uvicorn.run("pentk_api.main:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def cmd_test(pytest_args: list[str]) -> int:
    """Run the test suite. Needs the [dev] extras (pytest); the Docker image
    ships tests/ alongside the install so this works in-container too.

    `pytest_args` are forwarded verbatim (e.g. ["-k", "ffuf"]).
    """
    try:
        import pytest
    except ImportError:
        print("pytest not installed. Install dev extras: pip install -e '.[dev]'", file=sys.stderr)
        return 1
    # In both the editable install and a dev checkout, __file__ is
    # <root>/src/pentk_cli/main.py, so the suite lives at <root>/tests.
    tests_dir = Path(__file__).resolve().parents[2] / "tests"
    if not tests_dir.is_dir():
        print(f"tests directory not found at {tests_dir}", file=sys.stderr)
        return 1
    return pytest.main([str(tests_dir), *pytest_args])


@dataclass(frozen=True)
class _ToolCheck:
    name: str
    required: bool
    install_hint: str
    summary: str


# Order = print order. Required items must be present for the toolkit's core
# flow (egress check, nmap scan) to work. Recommended items unlock individual
# tabs in the GUI; pentk still serves without them but those tabs will error.
_TOOLS: tuple[_ToolCheck, ...] = (
    _ToolCheck("nmap", True, "sudo apt install nmap", "port + service scanner (core)"),
    _ToolCheck("tor", True, "sudo apt install tor && sudo systemctl start tor",
               "SOCKS5 proxy daemon (default egress)"),
    _ToolCheck("ffuf", False, "sudo apt install ffuf", "web path / parameter fuzzer"),
    _ToolCheck("gobuster", False, "sudo apt install gobuster",
               "dir / dns / vhost brute-forcer"),
    _ToolCheck("whatweb", False, "sudo apt install whatweb", "web fingerprinter"),
    _ToolCheck("subfinder", False,
               "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
               "passive subdomain OSINT"),
    _ToolCheck("msfvenom", False, "sudo apt install metasploit-framework",
               "binary payload generator"),
    _ToolCheck("socat", False, "sudo apt install socat", "PTY listener backend"),
    _ToolCheck("proxychains4", False, "sudo apt install proxychains4",
               "fallback proxy wrapper (whatweb)"),
    _ToolCheck("searchsploit", False, "sudo apt install exploitdb",
               "offline exploit-DB search"),
    _ToolCheck("wafw00f", False, "sudo apt install wafw00f", "WAF detector"),
    _ToolCheck("httpx-toolkit", False, "sudo apt install httpx-toolkit",
               "HTTP prober (ProjectDiscovery)"),
    _ToolCheck("nikto", False, "sudo apt install nikto", "web server scanner"),
    _ToolCheck("nuclei", False, "sudo apt install nuclei",
               "template-based vuln scanner"),
    _ToolCheck("sqlmap", False, "sudo apt install sqlmap",
               "SQL-injection automation (adversarial)"),
    _ToolCheck("hydra", False, "sudo apt install hydra",
               "online login brute-forcer (adversarial)"),
    _ToolCheck("dalfox", False, "download from github.com/hahwul/dalfox releases",
               "XSS scanner (adversarial)"),
    _ToolCheck("gau", False,
               "download from github.com/lc/gau releases",
               "passive archived-URL discovery"),
    _ToolCheck("curl", False, "sudo apt install curl",
               "InternetDB passive intel (Shodan free API)"),
    _ToolCheck("gowitness", False, "sudo apt install gowitness",
               "web screenshot / visual triage"),
    _ToolCheck("chromium", False, "sudo apt install chromium",
               "headless browser (gowitness backend)"),
)


def _check_proxy_reachable(host: str, port: int, *, timeout: float = 2.0,
                           _connector: Callable | None = None) -> bool:
    """Open a TCP socket to (host, port) and close immediately. Returns True on success."""
    connect = _connector or socket.create_connection
    try:
        s = connect((host, port), timeout)
    except OSError:
        return False
    try:
        s.close()
    except OSError:
        pass
    return True


def cmd_doctor(_args: argparse.Namespace) -> int:
    """Check that external dependencies are installed and the proxy is reachable.

    Exit code = number of REQUIRED items missing. 0 = healthy enough to scan.
    """
    from pentk_core.config import load_config

    cfg = load_config()
    missing_required = 0
    missing_recommended = 0

    print(f"pentk doctor — checking external dependencies")
    print(f"  PENTK_HOME    : {cfg.home}")
    print(f"  proxy config  : socks5://{cfg.proxy_host}:{cfg.proxy_port}")
    print()

    name_width = max(len(t.name) for t in _TOOLS)
    for tool in _TOOLS:
        path = shutil.which(tool.name)
        if path:
            mark, status = "OK ", f"found at {path}"
        else:
            if tool.required:
                mark, status = "MISS", f"MISSING (required) — install: {tool.install_hint}"
                missing_required += 1
            else:
                mark, status = "miss", f"missing (optional) — install: {tool.install_hint}"
                missing_recommended += 1
        print(f"  [{mark}] {tool.name:<{name_width}}  {status}")
        if not path:
            print(f"         {' ' * name_width}  → {tool.summary}")

    print()
    print(f"  [check] proxy socket {cfg.proxy_host}:{cfg.proxy_port}")
    if _check_proxy_reachable(cfg.proxy_host, cfg.proxy_port):
        print(f"         reachable. Egress check should pass.")
    else:
        print(f"         UNREACHABLE. If using Tor, run: sudo systemctl start tor")
        print(f"         If using a remote SOCKS provider, check host/port in"
              f" {cfg.home / 'config.toml'}.")
        if cfg.proxy_host in ("127.0.0.1", "localhost", "::1"):
            missing_required += 1

    print()
    if missing_required == 0 and missing_recommended == 0:
        print("All checks passed. You're ready: pentk serve --host 0.0.0.0 --port 8000")
    elif missing_required == 0:
        print(f"Core dependencies present ({missing_recommended} optional missing).")
        print("Some tabs in the GUI will error until you install the optional tools.")
    else:
        print(f"{missing_required} required item(s) missing. Install them, then re-run"
              f" `pentk doctor`.")
    return missing_required


def cli(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    # `test` forwards everything after it straight to pytest. Intercept before
    # argparse so pytest flags (-k, -x, -q, …) aren't swallowed or rejected —
    # argparse.REMAINDER mishandles leading dashes and leaks the `--` separator.
    if raw and raw[0] == "test":
        return cmd_test(raw[1:])

    parser = argparse.ArgumentParser(prog="pentk", description="Beginner-friendly pen-test toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create ~/.pentk and default config")
    p_init.set_defaults(func=cmd_init)

    p_serve = sub.add_parser("serve", help="Run the web server")
    p_serve.add_argument("--host", default="127.0.0.1",
                         help="Bind host. Use your Tailscale or WireGuard IP to expose to phone.")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true", help="Auto-reload on file change (dev)")
    p_serve.set_defaults(func=cmd_serve)

    p_doctor = sub.add_parser(
        "doctor",
        help="Check external dependencies and proxy reachability.",
    )
    p_doctor.set_defaults(func=cmd_doctor)

    # Registered only so `pentk --help` lists it; real dispatch is intercepted
    # above (cmd_test) before argparse runs, to forward pytest flags cleanly.
    sub.add_parser("test", help="Run the test suite, forwarding args to pytest (e.g. `pentk test -k ffuf`).")

    args = parser.parse_args(raw)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(cli())
