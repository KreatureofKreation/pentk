# pentk Manual Test (cumulative through Plan 2)

Run after the unit suite passes. Verifies the full stack works on real hardware. Supersedes [manual-test-plan-1.md](manual-test-plan-1.md), which remains as the Plan 1 history.

## Prerequisites

- WSL2 Ubuntu with: `nmap proxychains4 ffuf gobuster whatweb` via apt; `subfinder` from the projectdiscovery release archive (or `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`)
- Privado SOCKS5 credentials in `.env` (rotated)
- Tailscale on Windows host and phone, same tailnet
- A local lab target you control (a VM, your router admin page, a deliberately vulnerable container like DVWA on `127.0.0.1:8080`)

## Setup

```bash
source .venv/bin/activate
pentk init      # also copies wordlists/common.txt now
pentk serve --host 0.0.0.0 --port 8000
```

## Plan 1 walkthrough (regression)

Run the entire [Plan 1 manual test](manual-test-plan-1.md). Egress check + nmap from desktop and phone must still pass before continuing.

## Plan 2 walkthroughs

### ffuf

1. **Run nmap** against your local web target first to confirm an HTTP port (e.g., `127.0.0.1` ports 80/8080/8000).
2. Switch to **Run ffuf**. Engagement: `manual-test-plan-2`.
3. Target URL: `http://127.0.0.1:8080/FUZZ` (adjust port to whatever nmap found).
4. Wordlist: `/home/<you>/.pentk/wordlists/common.txt`.
5. Extensions: leave blank for first run.
6. Origin: **Direct** (loopback target).
7. Click **Run ffuf**. Live JSON appears in the terminal pane.
8. Re-run with extensions `html,php` and confirm the command preview includes `-e html,php`.

### gobuster (dir)

1. Switch to **Run gobuster**, mode **dir**.
2. Target: same URL as ffuf, without `FUZZ`: `http://127.0.0.1:8080/`.
3. Wordlist: `/home/<you>/.pentk/wordlists/common.txt`.
4. Origin: **Direct**.
5. Run. Confirm output lines look like `/admin (Status: 301) [Size: ...]`.

### gobuster (dns)

1. Same tab, mode **dns**.
2. Target: a domain you own or one of `example.com` (its DNS is intentionally bare — fine for a smoke test).
3. Wordlist: `/home/<you>/.pentk/wordlists/common.txt` (the starter list happens to contain plausible subdomain words).
4. Origin: **Direct**.
5. Run. May produce zero results for `example.com` — that is fine; what matters is the runner completes cleanly with `[scan finished]`.

### gobuster (vhost)

1. Same tab, mode **vhost**.
2. Target: `http://127.0.0.1:8080/` (or any URL serving HTTP).
3. Same wordlist, same Origin.
4. Run. Same pass criteria — runner must complete cleanly.

### whatweb

1. Switch to **Run whatweb**.
2. Target URL: `http://127.0.0.1:8080/` (or pentk's own server: `http://127.0.0.1:8000/`).
3. Aggression: 1.
4. Origin: **Direct** (loopback).
5. Run. Output is JSON Lines; one object per `target` with a `plugins` map.
6. Confirm command preview shows `-a 1 --log-json=- --quiet`.
7. Re-run with aggression 3 and confirm command preview updates.
8. Re-run with Origin = Privado against an authorized public target, and confirm command preview begins with `proxychains4 -q whatweb ...`.

### subfinder

1. Switch to **Run subfinder**.
2. Domain: `example.com`.
3. Origin selector is absent — confirm "passive — direct only" notice is shown.
4. Run. Output is one subdomain per line. May be empty for `example.com`; the test passes if runner completes cleanly.
5. Confirm the persisted command in the API has no `proxychains4` and no `--proxy`, even if you submit `egress=privado` via curl directly. The persisted `egress` column should also read `direct` (not `privado`) for any subfinder scan, because the wrapper hard-overrides.

## Pass criteria

- All four tool tabs render and submit cleanly on phone over Tailscale.
- Each runner completes with `[scan finished]` for at least one trial run.
- subfinder UI clearly shows passive/direct-only.
- No proxy creds appear anywhere (re-verify after the new tools, not just nmap).
- `pytest` and `pytest --cov=src` still pass.
- For any 400 response from `/api/scans`, the body contains plain English (`invalid args for 'whatweb': missing target_url` style) and does NOT leak internal class names like `WhatwebArgs.__init__()`.

If any criterion fails, file a bug before proceeding to Plan 3.
