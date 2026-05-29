# Deploy pentk on a media server (Docker + WireGuard)

This is the supported deploy for hosting pentk on a Linux box (Unraid / Debian / Ubuntu / etc.) and reaching it from your phone or laptop over a WireGuard tunnel.

> **Read first:** pentk is a pen-test toolkit. Running it on a shared box means anyone with shell access to that box can launch nmap scans, generate payloads, and bind a reverse-shell listener under your identity. The deploy below is locked down for a *trusted operator on a private network* — it is not appropriate for any multi-tenant environment.

## What you'll end up with

```
+--------------------+        WG tunnel       +-----------------------------+
| Phone / Laptop     | <===================== | Media server (Linux)        |
| WG peer            |  encrypted, 10.0.0.0/24| WG iface 10.0.0.1           |
|                    |                        |                             |
|                    |                        |  Docker container `pentk`   |
|                    |                        |  ├── tor SOCKS5 (internal)  |
|                    |                        |  └── pentk web UI :8000     |
|                    |                        |     bound to 10.0.0.1:8000  |
+--------------------+                        +-----------------------------+
```

- Port 8000 is reachable from anything inside the WG tunnel and **nowhere else**.
- No public port forward.
- Container runs as a non-root user; only the `./data` directory is writable.

---

## Step 1 — install WireGuard on the media server

> **Skip this step if WireGuard is already running on the server.** Jump straight to Step 2 and use your existing WG interface IP (find it with `ip -br addr show wg0`).

Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y wireguard-tools
```

Generate the server keypair:

```bash
umask 077
mkdir -p /etc/wireguard
wg genkey | tee /etc/wireguard/privatekey | wg pubkey > /etc/wireguard/publickey
```

Drop `/etc/wireguard/wg0.conf` (replace placeholders):

```ini
[Interface]
Address    = 10.0.0.1/24
ListenPort = 51820
PrivateKey = <PASTE /etc/wireguard/privatekey HERE>

# One [Peer] block per device that should reach pentk.
# Phone:
[Peer]
PublicKey  = <phone's wg public key>
AllowedIPs = 10.0.0.2/32

# Laptop:
[Peer]
PublicKey  = <laptop's wg public key>
AllowedIPs = 10.0.0.3/32
```

Bring the tunnel up and persist it:

```bash
sudo wg-quick up wg0
sudo systemctl enable wg-quick@wg0
```

Test from a peer device that it can ping `10.0.0.1`.

## Step 2 — fetch pentk and configure the bind

On the media server:

```bash
sudo apt install -y docker.io docker-compose-plugin git
sudo usermod -aG docker $USER   # log out + back in after this

git clone https://github.com/KreatureofKreation/pentk.git
cd pentk
```

Edit `docker-compose.yml` and change the `ports` line:

```yaml
    ports:
      - "10.0.0.1:8000:8000"   # use your WG interface IP
```

This binds the container's port 8000 **only** on the WG interface. Verify after start with:

```bash
ss -tlnp | grep 8000
# should show "10.0.0.1:8000" — never "0.0.0.0:8000" or "*:8000".
```

## Step 3 — build and run

```bash
mkdir -p data        # the volume mount; will own engagements, loot, screenshots
docker compose build
docker compose up -d
docker compose logs -f pentk
```

First-run logs should show:
- `[notice] Bootstrapped 100% (done): Done.` from Tor
- `Uvicorn running on http://0.0.0.0:8000` from pentk

(The container listens on `0.0.0.0:8000` internally; Docker's port mapping is what restricts external visibility to `10.0.0.1`.)

## Step 4 — reach it from a WG peer

From your phone (with the WG tunnel active): open `http://10.0.0.1:8000`.

From your laptop (also on the WG tunnel): same URL.

## Reverse-shell listeners

The Listener tab binds whatever port you specify inside the container. To make those ports reachable from your target machines, you have two choices:

**Option A — target machines are also on the WG tunnel.** Add them as WG peers, give them addresses in `10.0.0.0/24`, and your payloads call back to `10.0.0.1:<lport>`. No extra Docker config needed (because the container's outbound network is fine; we only need inbound on 10.0.0.1).

Add the listener port to `docker-compose.yml` so Docker forwards it from the WG interface to the container:

```yaml
    ports:
      - "10.0.0.1:8000:8000"
      - "10.0.0.1:4444:4444"   # add one per listener LPORT you want exposed
```

Restart with `docker compose up -d`.

**Option B — target machines are on the public internet.** Out of scope for this doc; doing this safely requires a separate jump host and is not a beginner deploy. Stick with Option A.

## Maintenance

```bash
docker compose pull               # if you switch to a published image
docker compose build --no-cache   # rebuild after a git pull
docker compose logs -f pentk
docker compose exec pentk pentk doctor
docker compose down               # stops + removes container; ./data stays
```

Back up `./data` — that's where engagements, loot, screenshots, the SQLite DB, and your wordlists live.

## Hardening checklist

- [x] No public port forward to 8000.
- [x] Container runs as non-root (`USER pentk` in the Dockerfile).
- [x] Only `./data` is writable inside the container; everything else is read-only.
- [ ] Disk encryption on the media server. (Not specific to pentk — but loot includes real credentials, so this matters.)
- [ ] Restrict WG peers to your own devices. Don't share the wg0.conf.
- [ ] Run `docker compose exec pentk pentk doctor` after every rebuild to confirm tor + nmap are present.
- [ ] If you don't need msfvenom inside the container, drop `metasploit-framework` from the Dockerfile to shed ~700 MB of attack surface.
