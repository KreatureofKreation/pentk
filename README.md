# pentk

A beginner-friendly pen-test learning toolkit. Mobile-first web GUI. Designed to run on a Linux box (your home server, a VPS, a Raspberry Pi, or a WSL2 distro) and be reached from your laptop or phone over WireGuard or Tailscale. Defaults to Tor for proxied scans; can be pointed at any SOCKS5 provider.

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

---

## Quickstart — Docker on a Linux server (recommended)

This is the path you want if you don't have WSL or virtualisation available on your laptop. pentk runs as a container on your home server; you reach it from any device on your WireGuard/Tailscale tunnel via a browser. No local install required on the laptop.

**Prerequisites on the server:**
- Ubuntu/Debian/etc. with `docker` + `docker compose` plugin
- WireGuard (or Tailscale) up, with your other devices peered in
- Your WG interface IP (e.g. `10.0.0.1` on `wg0`)

### Steps

```bash
# 1. Clone on the server.
git clone https://github.com/KreatureofKreation/pentk.git
cd pentk

# 2. Tell compose which UID/GID owns ./data so volume perms match.
echo "PENTK_UID=$(id -u)" > .env.compose
echo "PENTK_GID=$(id -g)" >> .env.compose

# 3. Edit docker-compose.yml — change the ports: line to your WG IP.
#    Default:  - "127.0.0.1:8000:8000"
#    Change:   - "10.0.0.1:8000:8000"     (use YOUR wg interface IP)
$EDITOR docker-compose.yml

# 4. Build + start.
mkdir -p data
docker compose --env-file .env.compose up -d --build

# 5. Tail logs until you see "Uvicorn running on http://0.0.0.0:8000".
docker compose logs -f pentk

# 6. Verify the bind is WG-only, never 0.0.0.0.
ss -tlnp | grep 8000

# 7. Sanity-check container deps.
docker compose exec pentk pentk doctor
```

From any peer on the tunnel (phone, laptop), open `http://10.0.0.1:8000` (substitute your WG IP).

**For listener callbacks**, expose the LPORT through Docker on the WG interface too — see [docs/deploy-mediaserver.md](docs/deploy-mediaserver.md) §"Reverse-shell listeners."

Full hardening checklist + WG setup walkthrough (if you don't already have a tunnel) in [docs/deploy-mediaserver.md](docs/deploy-mediaserver.md).

## Your first scan (no external targets)

Inside the GUI:

1. **Engagements** tab → name it `lab-1` → click `+ New`. The active-engagement dropdown in the header auto-fills.
2. **Run nmap** tab → target `127.0.0.1`, ports `8000`. Origin = Direct (Tor on localhost is silly). Click Run. You should see one open port (the container's own uvicorn).
3. **Glossary** tab → scroll the "Workflow at a glance" card; every step links to the relevant tab.
4. Open the **What does X do?** panel on every tab — beginners benefit from reading those before clicking Run.

When you want a real target, the teaching panels list two trustworthy ones (`scanme.nmap.org` for nmap, `example.com` / `hackerone.com` for the web tools) plus links to free CTF labs (HackTheBox Starting Point, TryHackMe).

## Practice lab target (DVWA)

To practice the full recon chain against a real web app you fully own, start the bundled [DVWA](https://github.com/digininja/DVWA) container alongside pentk:

```bash
docker compose -f docker-compose.yml -f docker-compose.lab.yml \
  --env-file .env.compose up -d --build
```

DVWA joins pentk's docker network and is reachable from the scan tools by the hostname **`dvwa`**. It is **not** published to your host or LAN — it's intentionally vulnerable, so it stays internal-only (no `ports:` mapping; see the security note in `docker-compose.lab.yml`).

Try this chain in the GUI (Origin = **Direct** — `dvwa` is on your own internal network, Tor can't reach it):

1. **nmap** → target `dvwa` → finds `80/tcp open` (Apache + PHP).
2. **whatweb** → target `http://dvwa` → fingerprints Apache / PHP / DVWA.
3. **ffuf** → target `http://dvwa/FUZZ`, wordlist `/data/wordlists/common.txt` → finds `login.php`, `setup.php`, `security.php`, etc.
4. **gobuster** (dir mode) → same target + wordlist → cross-check ffuf's hits.

(The wordlist path is `/data/wordlists/common.txt` — the starter list `pentk init` copies into the data volume. It's inside the validator's allowed roots; arbitrary host paths are rejected.)

Stop just the lab when done (pentk keeps running):

```bash
docker compose -f docker-compose.yml -f docker-compose.lab.yml stop dvwa
```

---

## Optional: local dev on WSL2 Ubuntu

Use this only if you want to hack on pentk's source from a Windows laptop (instead of editing on the server over SSH). Requires hardware virtualisation enabled in BIOS.

### 1. Install WSL Ubuntu

In an **administrator** PowerShell:

```powershell
wsl --install -d Ubuntu-24.04
```

Reboot when prompted. After reboot Ubuntu finishes setting itself up — pick a username and password when it asks.

### 2. Install system dependencies inside Ubuntu

```bash
sudo apt update
sudo apt install -y \
    python3.11 python3.11-venv python3-pip \
    nmap proxychains4 ffuf gobuster whatweb seclists \
    metasploit-framework socat tor git curl

sudo systemctl enable --now tor

# (Optional) subfinder — apt package is old; install upstream:
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

### 3. Clone + venv + run

```bash
mkdir -p ~/projects && cd ~/projects
git clone https://github.com/KreatureofKreation/pentk.git
cd pentk

python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env       # leave empty for Tor; fill creds only for paid SOCKS
pentk init
pentk doctor               # verify deps + Tor reachability
pentk serve --host 0.0.0.0 --port 8000
```

Then visit <http://127.0.0.1:8000>.

### 4. One-click launcher (Windows)

Double-click **`start-pentk.bat`** in the repo root. Opens a WSL window, runs `pentk doctor`, starts the server, and opens the browser. Env vars at the top of the .bat let you change the distro name or project path.

---

## Tests

```bash
pytest                                       # hermetic suite (no network, no real binaries)
pytest -m integration                        # opt in to real-binary tests (e.g. nmap localhost)
pytest --cov=src --cov-report=term-missing   # coverage report
```

## Manual test

After all unit tests pass, run [docs/manual-test.md](docs/manual-test.md) on real hardware before declaring a release done.
