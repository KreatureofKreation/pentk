# pentk — Plan 2 Design (web-recon tools)

**Status:** Design approved, awaiting implementation plan
**Date:** 2026-04-26
**Author:** kreat (with Claude)
**Builds on:** [2026-04-25-pentk-design.md](2026-04-25-pentk-design.md) (locked v1 design); ships on top of Plan 1 ([2026-04-25-pentk-foundation.md](../plans/2026-04-25-pentk-foundation.md))

---

## 1. Purpose

Add four web-recon tools (ffuf, gobuster, whatweb, subfinder) to the pentk GUI as the natural follow-up to the nmap walking skeleton. After Plan 2, the toolkit covers the full early-recon workflow a beginner runs against a freshly discovered host: port scan → tech fingerprint → directory and subdomain enumeration.

All four tools are pre-existing CLIs maintained by other projects. pentk does not reimplement them; it shells out via subprocess, builds command lines through validated wrappers, captures live output, and renders results in a mobile-friendly UI.

## 2. Scope

### In scope (this plan)

- Four `ToolWrapper` implementations: `FfufWrapper`, `GobusterWrapper`, `WhatwebWrapper`, `SubfinderWrapper`
- Per-tool argument schemas in `pentk_api/schemas.py`
- Output parsers extracting structured `Finding` objects per tool
- Wiring through the existing `/api/scans` POST endpoint (one new `tool` Literal value per wrapper)
- Four new tabs in the single-page UI, each with: argument form, command preview, live output stream, results pane
- A starter `common.txt` wordlist (~50 entries) bundled in the repo and copied to `~/.pentk/wordlists/` by `pentk init`
- Per-tool inline teaching panel matching the nmap one ("What does ffuf do?")
- Coverage gate of 100% on each new wrapper module (matching Plan 1's standard for security-critical code)

### Out of scope (deferred)

- Reverse shells, msfvenom payloads, listener (Plan 3)
- Knowledge panels, glossary, beginner-mode polish beyond inline help (Plan 4)
- Loot tracker, screenshot manager (Plan 5)
- gobuster modes other than `dir`, `dns`, `vhost`
- ffuf modes other than URL `FUZZ` substitution (no header fuzzing, no POST body fuzzing)
- subfinder API-key management; users manage `~/.config/subfinder/provider-config.yaml` themselves

## 3. Inherits from Plan 1

These are unchanged and reused as-is:

- `pentk_core.config`, `pentk_core.proxy`, `pentk_core.validators`, `pentk_core.db`, `pentk_core.models`
- `pentk_runner.runner.ScanRunner` and `SubscriberQueue`
- `pentk_runner.egress.apply_egress` (already special-cases ffuf and gobuster native SOCKS injection)
- `pentk_runner.egress_check`
- `pentk_runner.tools.base.ToolWrapper` protocol
- `Scan`, `ScanOutput`, `Finding` ORM models
- `/api/scans` REST + `/ws/scans/{id}` WebSocket
- All FastAPI routers under `pentk_api.routers.*`
- The single-page UI shell (header, tab nav, dashboard, engagements pane)

The only Plan 1 additions are listed below; nothing is rewritten.

## 4. Per-tool design

### 4.1 ffuf — directory/file fuzzing

**Purpose:** Find hidden web pages by trying words from a list against a `FUZZ` placeholder in the URL.

**`FfufArgs` schema:**
- `target_url: str` — must contain literal `FUZZ` substring; passes through `validate_target_address` for the host portion
- `wordlist: str` — path; runs through `validate_wordlist_path`
- `extensions: str | None` — comma-separated, e.g. `"php,html,txt"`; restricted to `[a-z0-9,]{1,64}`
- `match_codes: str` — defaults to `"200,204,301,302,307,401,403"`; restricted to `[0-9,]{1,64}`
- `threads: int` — default 50, range 1-200

**Command construction:** `ffuf -u <target_url> -w <wordlist> -mc <match_codes> -t <threads> [-e <extensions>] -of json -o /dev/stdout -s`

`-of json -o /dev/stdout` makes parsing trivial. `-s` silences the banner so output is pure JSON.

**Egress:** `apply_egress` already injects `-x socks5://...` when egress=privado.

**Parser:** Reads the JSON document from stdout, emits one `Finding(kind="http_endpoint", data={"url": ..., "status": ..., "length": ..., "words": ...})` per result entry.

### 4.2 gobuster — multi-mode enumeration

**Purpose:** Same family as ffuf (directories) plus subdomain (`dns`) and virtual host (`vhost`) discovery.

**`GobusterArgs` schema:**
- `mode: Literal["dir", "dns", "vhost"]`
- `target: str` — URL for `dir` and `vhost`; bare domain for `dns`; both validated against the appropriate validator
- `wordlist: str` — `validate_wordlist_path`
- `extensions: str | None` — only meaningful for `dir` mode
- `threads: int` — default 50

**Command construction:**
- `dir`: `gobuster dir -u <url> -w <wordlist> [-x <extensions>] -t <threads> -q -o /dev/stdout`
- `dns`: `gobuster dns -d <domain> -w <wordlist> -t <threads> -q -o /dev/stdout`
- `vhost`: `gobuster vhost -u <url> -w <wordlist> -t <threads> -q -o /dev/stdout`

**Egress:** `apply_egress` already inserts `--proxy <socks5-url>` after the mode.

**Parser:** gobuster `-q -o` produces one finding per line. Parser dispatches on mode:
- `dir`: `kind="http_endpoint"`, parses `/path (Status: 200) [Size: 1234]`
- `dns`: `kind="subdomain"`, parses `Found: api.example.com`
- `vhost`: `kind="vhost"`, parses `Found: dev.example.com Status: 200`

### 4.3 whatweb — technology fingerprint

**Purpose:** Identify the web stack (server, CMS, framework, plugins) of a single URL.

**`WhatwebArgs` schema:**
- `target_url: str` — host validated
- `aggression: Literal[1, 3, 4]` — default `1` (stealthy passive plugin set), per the quietness principle. (`2` is "polite" but flagged for removal upstream; we expose 1 / 3 / 4 only.)

**Command construction:** `whatweb -a <aggression> --log-json=- --quiet <target_url>`

**Egress:** No native SOCKS flag → falls through to `proxychains4 -q whatweb ...` via `apply_egress`.

**Parser:** Reads JSON Lines from stdout, flattens each plugin hit into `Finding(kind="web_technology", data={"plugin": ..., "version": ..., "string": ...})`.

### 4.4 subfinder — passive subdomain enumeration

**Purpose:** Find subdomains of a target apex via OSINT sources (cert transparency, AlienVault OTX, HackerTarget, etc.). Passive — does not touch the target.

**`SubfinderArgs` schema:**
- `domain: str` — bare apex domain; reuses `validate_target_address` and additionally rejects values containing `/` (no URLs, no CIDRs)

**Command construction:** `subfinder -d <domain> -silent -all -nc`

`-silent` suppresses banner; `-all` uses all available sources subject to the user's own `~/.config/subfinder/provider-config.yaml`; `-nc` disables ANSI color.

**Egress:** **Always direct.** The locked design decision in the v1 spec applies here: subfinder is passive OSINT — proxying it through Privado adds nothing (the OSINT sources observe Privado, not the user, but they also observe pentk's user-agent string, and there's no scan footprint at the target). We document this in the UI as "passive — no proxy needed". Implementation enforces by overriding `egress` to `direct` inside `SubfinderWrapper.build_command` regardless of what the API caller passed. The redaction layer still scrubs any creds that happen to appear.

**Parser:** Reads one subdomain per line, dedupes, emits `Finding(kind="subdomain", data={"name": ...})` per entry.

## 5. UI changes

### 5.1 Tab nav

Adds four tabs to the existing nav (in this order, after **Run nmap**):

`Dashboard | Engagements | Run nmap | Run ffuf | Run gobuster | Run whatweb | Run subfinder`

The nav already has `overflow-x-auto`, so phone horizontal scroll is the affordance for the long row.

### 5.2 Per-tool form pattern

Every form follows the nmap form's shape:
- Engagement dropdown
- Tool-specific fields (targets, wordlists, options)
- Origin selector (privado / direct) — except subfinder, which forces direct and shows a disabled "passive — direct only" indicator
- Live command preview block (revealed after submit)
- Live terminal output pane (`<pre class="term">`)

### 5.3 Inline teaching panel

Each tab opens with a collapsible "What does X do?" `<details>` element matching the nmap one, two-to-three sentence plain-English explanation, plus one example use case. Content lives inline in `index.html` for v1; moved to a knowledge-panels system in Plan 4.

### 5.4 JS

`app.js` gains four near-identical submit handlers, each posting to `/api/scans` with the right tool/args shape and reusing `attachWS(scan.id)` for the live tail. Total JS growth: ~80 lines, no new abstractions in v1 (extracted into a helper in Plan 4 if it actually pays off).

## 6. Data model

No schema changes. Existing `Scan`, `ScanOutput`, and `Finding` tables absorb the new tool runs:
- `Scan.tool` already an open `String(64)` — accepts `"ffuf"`, `"gobuster"`, etc.
- `Finding.kind` already an open `String(64)` — accepts the new kinds (`http_endpoint`, `subdomain`, `vhost`, `web_technology`)
- `Finding.data_json` is the per-kind payload

## 7. Wordlist policy

- A starter `wordlists/common.txt` (~50 entries, hand-curated, dedicated to the public domain) ships in `src/pentk_core/seeds/wordlists/common.txt` and is loaded via `importlib.resources` so it travels with the installed package — no external download
- `pentk init` copies any file under the `pentk_core.seeds.wordlists` package resource into `~/.pentk/wordlists/` if not already present (skip-if-exists, never overwrite user changes)
- `src/pentk_core/seeds/__init__.py` and `src/pentk_core/seeds/wordlists/__init__.py` are added so the directories are package-discoverable; `pyproject.toml` `[tool.setuptools.package-data]` declares `pentk_core.seeds.wordlists` includes `*.txt`
- `validate_wordlist_path` continues to enforce that any user-supplied wordlist resolves under `~/.pentk/wordlists/` or `/usr/share/wordlists/`. No change to the validator.
- Documentation pointer: README's prereq list adds `apt install seclists` for richer SecLists wordlists once a user is past the starter list.

## 8. Testing strategy

Inherits Plan 1's layered approach (unit per wrapper, API-level for routes, hermetic by default, opt-in `@pytest.mark.integration` for real-binary runs). Per-tool acceptance:

- 100% line coverage on each of `ffuf.py`, `gobuster.py`, `whatweb.py`, `subfinder.py` (security boundary — same gate as Plan 1's validators/proxy/egress/nmap)
- Unit tests verify: arg validation, command construction across all modes/options, parser correctness against captured fixture output (one fixture per tool stored in `tests/fixtures/`), egress wrapping invariants
- API-level tests: POST `/api/scans` with each tool name returns 202 + scan row with redacted command; invalid args return 400
- One opt-in integration test per tool against an obviously safe local target where feasible (`whatweb http://127.0.0.1:8000` against pentk's own running server is a candidate; ffuf/gobuster/subfinder need a controlled target — defer the live test to manual procedure)
- Manual test plan extended in Plan 2's manual-test doc to walk through one run of each tool from the phone

## 9. Network-quiet discipline

Same constraint as Plan 1 dev workflow: tests do not fire real outbound traffic; integration tests are deselected by default; real tool runs against external targets require per-run go-ahead. Specifically for Plan 2:

- subfinder integration test must NOT actually query OSINT sources during automated runs
- Any fixture captures used for parser tests are committed to the repo, not regenerated on demand
- whatweb fixture captures must not contain any real third-party server fingerprints — generate against a local controlled service or hand-author plausible JSON

## 10. Acceptance Checklist (for Plan 2 completion)

- [ ] All four wrappers implemented with build_command + parse_output
- [ ] All four tabs render on phone over Tailscale; each form submits and tails live
- [ ] subfinder UI clearly indicates passive/direct-only
- [ ] Wordlist starter file copied to `~/.pentk/wordlists/` on `pentk init`
- [ ] Per-tool teaching panel renders on each tab
- [ ] 100% coverage on each new wrapper file
- [ ] No proxy creds appear in DB, UI, or logs for any of the four tools
- [ ] Public-target attempt against any of the four triggers the same confirmation prompt the nmap path uses
- [ ] App still refuses scans with egress=privado when the pre-flight check fails (regression check)
- [ ] Manual phone test executes one ffuf, one gobuster (each mode), one whatweb, one subfinder run against authorized targets
