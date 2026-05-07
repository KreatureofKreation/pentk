"""pentk CLI: `pentk init` and `pentk serve`."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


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
