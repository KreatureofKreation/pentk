# pentk — Auto-recon design

**Date:** 2026-06-02
**Status:** Approved (brainstorming)
**Branch:** `feat/auto-recon` (base = `main`)

## Problem

A beginner facing the nmap / subfinder / whatweb / ffuf / gobuster tabs has to know the order to run them in, how to feed one tool's output into the next (which port is the web port? what URL do I fuzz?), and which tool is even relevant. That workflow knowledge is exactly what a beginner lacks.

## Goal

One **Auto-recon** tab: enter a target, click Run, and pentk drives the standard recon chain end-to-end — running each tool, reading its findings, and deciding the next step the way a human would. Each stage is a normal scan under the active engagement, so everything lands in history/loot as usual.

Non-goals: exploitation, payload generation, or any tool outside the five recon tools. No backend/API/DB change (frontend orchestration, reusing the existing `/api/scans` + WebSocket).

## Inputs (Auto-recon tab)

Mirrors the nmap form:
- **Target** — IP, hostname, or domain.
- **Port scope** — Top 1000 / All ports / Custom (same segmented control + behavior as the nmap tab).
- **Timing** — T2 / T3 / T4 select.
- **Origin** — Tor / SOCKS5 or Direct.

One **Run recon** button.

## The chain (frontend sequencer)

```
1. subfinder   — ONLY if the target is a domain (contains a dot AND is not a bare IPv4).
                 egress forced to direct (the wrapper enforces this server-side too). Passive.
2. nmap        — target + chosen port scope / timing / origin.
   └─ on done, read open_port findings → classify web ports:
        a finding is "web" if its service_name contains "http" (case-insensitive)
        OR its port ∈ {80, 443, 8000, 8080, 8443, 8888}.
      Build a URL per web port:
        scheme = https if port ∈ {443, 8443} else http
        host   = the target
        include :port unless it's the scheme default (80 for http, 443 for https)
      Cap at the first 5 web URLs; if more were found, log() the count dropped.
3. per web URL (sequential):
        whatweb   — target_url = <url>,            aggression 1, chosen origin
        ffuf      — target_url = <url>/FUZZ,        wordlist DEFAULT_WORDLIST, chosen origin
        gobuster  — mode dir, target = <url>/,      wordlist DEFAULT_WORDLIST, chosen origin
4. If nmap found no web port → stop after nmap and report "no web services found."
```

`DEFAULT_WORDLIST = "/data/wordlists/common.txt"` (the starter list `pentk init` copies into the container's data volume; inside the validator's allowed roots).

ffuf and gobuster both dir-brute the same URL — deliberately redundant per the user's request (cross-check / familiarity with both tools); they're cheap against the bundled wordlist.

Ordering rationale: subfinder is passive and independent, so it runs first; nmap is the gate for every web stage; web stages run sequentially so the Recon plan reads top-to-bottom and server load stays bounded.

## Mechanism

A new promise wrapper in `app.js`:

```
runScanAsync(body, { onProgress }) -> Promise<{ scanId, status, findings }>
```

- POSTs `body` to `/api/scans`, opens `ws://…/ws/scans/{id}`.
- On the WS `done` frame, fetches `GET /api/scans/{id}` (terminal status) and `GET /api/scans/{id}/findings`, then resolves.
- On WS error, resolves with `{ status: "error", findings: [] }` so the chain continues rather than hanging.
- `onProgress` lets the caller drive a per-stage progress widget.

`runReconChain(opts)` is a plain async function that `await`s each stage, classifies findings between stages, and appends Recon-plan rows. It reuses `getScanProgress`, the existing per-tool finding renderers, and `requireEngagement()`.

This is additive: the existing nmap `#scan-form` handler and `wireToolForm` are untouched. `runScanAsync` is a parallel, promise-shaped path to the same backend; the callback-based `attachWS` stays for the per-tool tabs.

## UI — "Recon plan" panel

A new nav button **Auto-recon** and `<section data-pane="recon">`. Below the form, a `#recon-plan` container that grows as the chain runs. Each stage appends a row:

- **Label** — e.g. `subfinder · example.com`, `nmap · top 1000`, `whatweb · http://host:8080`, `ffuf · http://host:8080`, `gobuster · http://host:8080`.
- **Progress** — a per-row `getScanProgress` widget (running → green/red).
- **Summary** — one line on done: `3 open ports`, `12 subdomains`, `Apache, PHP`, `5 paths`, or `failed`.
- **Expand** — a `<details>` per row holding the existing findings table for that tool (reusing `renderNmapFindings` / `renderFfufFindings`; whatweb/gobuster/subfinder render a simple list, matching their per-tab raw output).

A final summary line: `Recon complete · 3 ports · 2 web techs · N paths`.

## Edge cases

- **No engagement** → `requireEngagement()` alert, abort before any scan.
- **Target is a bare IP** → subfinder stage skipped (logged in the plan as "skipped — not a domain").
- **Origin = Tor but target is internal** (RFC1918 IPv4, loopback, or a single-label hostname like `dvwa`) → show an inline warning under the form: "Tor can't reach internal targets — switch Origin to Direct." Soft (does not block; the user may know better).
- **No web port** → chain stops after nmap with a clear message; subfinder results (if any) still shown.
- **>5 web URLs** → first 5 run; `log()`/plan note states how many were dropped (no silent truncation).
- **Tab closed mid-chain** → the in-flight scan finishes server-side (it's a normal background scan) but the chain does not advance to the next stage. Documented v1 limitation of the frontend approach; a future backend orchestrator would remove it.

## What does NOT change

- No Python, API, schema, DB, or validator change.
- Existing per-tool tabs and their handlers are untouched.
- No new dependency.

## Testing

No JS test framework (backend pytest unaffected). `node --check` + browser manual:

1. **Domain, web target** — target `scanme.nmap.org`, Top 1000, T4, Direct → plan shows subfinder (skipped or results), nmap (finds 22/80/…), then whatweb+ffuf+gobuster against `http://scanme.nmap.org`. Each row's bar runs then greens; summaries populate.
2. **Lab target** — start the dvwa lab; target `dvwa`, Top 1000, T3, Direct → nmap finds 80, then whatweb/ffuf/gobuster run against `http://dvwa`, ffuf/gobuster surface `login.php` etc.
3. **No web port** — target `127.0.0.1`, Custom `22`, Direct → nmap runs, no web port, chain stops with "no web services found."
4. **Tor + internal warning** — target `dvwa` (or a `192.168.x` IP), Origin Tor → inline warning appears; chain still runnable.
5. **No engagement selected** → Run recon alerts and does nothing.

## Risks

- **Runtime** — up to 1 (subfinder) + 1 (nmap) + 5×3 (web) = 17 sequential scans; with All-ports + Tor this is long. The per-stage progress bars + the existing nmap ETA intuition keep it legible; the Origin/scope inputs let the user keep it short.
- **Wordlist path** — hardcoded to the container default `/data/wordlists/common.txt`. On a non-container (WSL) install `PENTK_HOME` differs; out of scope for v1 since the deployed runtime is the container. A future `/api/config` endpoint could surface the real path.
