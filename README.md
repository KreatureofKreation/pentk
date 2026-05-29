# pentk

A beginner-friendly pen-test learning toolkit. Mobile-first web GUI, runs on Windows + WSL2 (or any Linux), accessible from a phone over Tailscale or WireGuard. Defaults to Tor for proxied scans; can be pointed at any SOCKS5 provider.

> ⚠️ **Targets must be your own.** This toolkit ships safety guards (RFC1918 callback validation, public-IP target confirmation prompts) but ultimately the operator is responsible for scoping. Scan only systems you own or have written authorization for.

See the design spec at [docs/superpowers/specs/2026-04-25-pentk-design.md](docs/superpowers/specs/2026-04-25-pentk-design.md).

## What's in v0.5

**Scanners (full tab + teaching panel each):**
- nmap — TCP-connect with service detection
- ffuf — URL `FUZZ` directory enumeration, native SOCKS5 when proxied
- gobuster — `dir`, `dns`, `vhost` modes
- whatweb — passive by default, `proxychains4` wrapping when proxied
- subfinder — passive subdomain OSINT, always direct egress

**Payload generation + callback:**
- revshell — 8-language one-liner generator (bash/sh/python/php/perl/powershell/ncat-mkfifo/nc-e)
- msfvenom — curated 6-payload binary generator
- Listener — interactive PTY catcher with xterm.js in the page (sudo/vi/htop all work)

**Workflow:**
- Engagements + hosts CRUD, all scans/findings/loot scoped to one engagement
- Egress pre-flight: side-by-side direct vs proxy IPs before any scan
- Per-scan toggle: direct or proxied origin (Tor by default; swap to any SOCKS5)
- Live output streamed via WebSocket to phone or desktop
- LHOST auto-fill from Tailscale (if installed)
- Loot tracker (creds, hashes, tokens, notes)
- Screenshot manager (PNG/JPG/WEBP under 10 MB, magic-byte sniffed)
- "Learn" drawer with markdown explainers; Glossary tab with 16 concepts + tool index + 8-step workflow

**Safety:**
- All proxy creds redacted in DB, UI, and logs
- Target validators reject shell metachars
- Public-IP targets prompt for explicit confirmation
- LHOST checked against RFC1918 / loopback / Tailscale ranges before a payload is rendered

## Quickstart — total beginner path (Windows + WSL2)

### 1. Install WSL Ubuntu

In an **administrator** PowerShell:

```powershell
wsl --install -d Ubuntu-24.04
```

Reboot when prompted. After reboot Ubuntu finishes setting itself up — pick a username and password when it asks.

### 2. Install pentk's system dependencies

Inside Ubuntu (open the "Ubuntu" app from your Start menu):

```bash
sudo apt update
sudo apt install -y \
    python3.11 python3.11-venv python3-pip \
    nmap proxychains4 ffuf gobuster whatweb seclists \
    metasploit-framework socat tor git curl

# Start the Tor daemon (the default proxy) and make it auto-start on boot.
sudo systemctl enable --now tor

# (Optional) subfinder — apt's package is old; install the upstream build:
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
# subfinder needs no API keys for basic use; populate ~/.config/subfinder/provider-config.yaml
# later if you want richer passive sources.

# (Optional) Tailscale — auto-fills LHOST and lets your phone reach the GUI.
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

### 3. Clone + set up the project

```bash
mkdir -p ~/projects && cd ~/projects
git clone https://github.com/KreatureofKreation/pentk.git
cd pentk

python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Copy the env template (leave it empty if you're sticking with Tor).
cp .env.example .env

# Create ~/.pentk/ and copy bundled wordlists.
pentk init
```

### 4. Sanity-check the install

```bash
pentk doctor
```

Each missing tool prints the apt or go install one-liner. Required: `nmap` and `tor`. Required also: a reachable proxy socket — `pentk doctor` will tell you if Tor isn't listening on `127.0.0.1:9050`.

### 5. Start the server

```bash
pentk serve --host 0.0.0.0 --port 8000
```

Then visit:
- Same machine: <http://127.0.0.1:8000>
- Phone on the same Tailscale net: `http://<your-windows-tailscale-ip>:8000`

### 6. (Windows only) Use the one-click launcher

If you're back at this from a fresh Windows boot, double-click **`start-pentk.bat`** in the repo root. It opens a WSL window, runs `pentk doctor`, starts the server, and opens your browser. Edit the env vars at the top of the .bat if your distro name or project path differ from the defaults (`Ubuntu-24.04` / `~/projects/pentk`).

## Your first scan (no external targets)

Inside the GUI:

1. **Engagements** tab → name it `lab-1` → click `+ New`. The active-engagement dropdown in the header auto-fills.
2. **Run nmap** tab → target `127.0.0.1`, ports `8000`. Origin = Direct (Tor on localhost is silly). Click Run. You should see one open port (the toolkit's own uvicorn).
3. **Glossary** tab → scroll the "Workflow at a glance" card; every step links to the relevant tab.
4. Open the **What does X do?** panel on every tab — beginners benefit from reading those before clicking Run.

When you want a real target, the teaching panels list two trustworthy ones (`scanme.nmap.org` for nmap, `example.com` / `hackerone.com` for the web tools) plus links to free CTF labs (HackTheBox Starting Point, TryHackMe).

## Running the toolkit on a media server (Docker + WireGuard)

See [docs/deploy-mediaserver.md](docs/deploy-mediaserver.md) for the supported deploy: a non-root Docker container behind a WireGuard tunnel, reachable only from your devices.

## Tests

```bash
pytest                                       # hermetic suite (no network, no real binaries)
pytest -m integration                        # opt in to real-binary tests (e.g. nmap localhost)
pytest --cov=src --cov-report=term-missing   # coverage report
```

## Manual test

After all unit tests pass, run [docs/manual-test.md](docs/manual-test.md) on real hardware before declaring a release done.
