# pentk

Beginner-friendly pen-test learning toolkit. Mobile-first web GUI, runs on Windows + WSL2, accessible from a phone over Tailscale, with optional egress through PrivadoVPN SOCKS5.

> ⚠️ **Targets must be your own.** This toolkit ships safety guards (RFC1918 callback validation, public-IP target confirmation prompts) but ultimately the operator is responsible for scoping. Scan only systems you own or have written authorization for.

See the design spec at [docs/superpowers/specs/2026-04-25-pentk-design.md](docs/superpowers/specs/2026-04-25-pentk-design.md).

## What works in v0.3 (Plans 1 + 2 + 3)

- nmap (TCP-connect with service detection) end-to-end via the GUI
- ffuf — URL `FUZZ` directory enumeration with native SOCKS5 when proxied
- gobuster — `dir`, `dns`, `vhost` modes
- whatweb — passive (aggression 1) by default, `proxychains4` wrapping when proxied
- subfinder — passive subdomain OSINT, always direct egress
- Egress pre-flight: shows direct vs Privado IP side by side
- Per-scan toggle: direct or Privado SOCKS5 (subfinder is passive-only)
- Live output streamed via WebSocket to phone or desktop
- Engagements + hosts CRUD
- All proxy creds redacted in DB, UI, and logs
- Starter `wordlists/common.txt` bundled and copied on `pentk init`
- revshell — 8-language template generator (bash/sh/python/php/perl/powershell/ncat-mkfifo/nc-e)
- msfvenom — curated 6-payload binary generator
- Listener — interactive PTY catcher with xterm.js terminal in the page (sudo/vi/htop work)
- LHOST auto-fill from Tailscale
- Global active-engagement selector in the header
- Finding rows persisted from every wrapper's parse_output (open_port, http_endpoint, subdomain, vhost, web_technology, payload_template, payload_binary, listener_session)

## Roadmap (Plans 4–5)

- Plan 4: knowledge panels, glossary, beginner-mode polish
- Plan 5: loot tracker, screenshot manager

## Quickstart (WSL2 Ubuntu 24.04)

```bash
# 1. Install system deps
sudo apt update
sudo apt install -y python3.11 python3.11-venv python3-pip nmap proxychains4 ffuf gobuster whatweb seclists metasploit-framework git
# subfinder: install from projectdiscovery release or `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`
# (optional) populate ~/.config/subfinder/provider-config.yaml with API keys for richer passive sources
# (optional) install Tailscale + run `tailscale up` so the toolkit can auto-fill LHOST and your phone can reach the GUI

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
pytest                                       # hermetic suite (no network, no real binaries)
pytest -m integration                        # opt in to real-binary tests (e.g. nmap localhost)
pytest --cov=src --cov-report=term-missing   # coverage report
```

## Manual test

After all unit tests pass, run [docs/manual-test.md](docs/manual-test.md) on real hardware before declaring v0.3 done.
