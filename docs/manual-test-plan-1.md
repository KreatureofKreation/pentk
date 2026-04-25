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
