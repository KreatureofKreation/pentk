# pentk — five Kali tools + configurable auto-recon design

**Date:** 2026-06-02
**Status:** Approved (brainstorming)
**Branch:** `feat/kali-tools` (base = `main`)

## Problem

pentk covers recon (nmap, subfinder, whatweb, ffuf, gobuster) and post-exploitation (revshell, msfvenom, listener), but has gaps a beginner hits immediately: no way to (a) look up known exploits for a discovered service, (b) detect web vulns, (c) triage which hosts are alive, (d) scan a web server for misconfigs, or (e) tell whether a WAF is blocking scans. The Glossary workflow even says "Pick an exploit (research outside pentk)" — the chain dead-ends.

## Goal

Add five Kali tools — **searchsploit, nuclei, httpx, nikto, wafw00f** — each as a full first-class tool (wrapper + GUI tab + teaching panel + tests), and make the Auto-recon chain a **configurable pipeline**: the user checks which stages run; the chain executes the selected stages in a fixed logical order.

Non-goals: interactive/destructive tools (sqlmap, hydra). No backend orchestration change (reuse the scan API + `runScanAsync`). No DB migration (findings store free-form `data_json`).

## Confirmed Kali packages (verified against kalilinux/kali-rolling)

| Tool | apt package | binary | first-run note |
|------|-------------|--------|----------------|
| searchsploit | `exploitdb` | `searchsploit` | offline local DB at /usr/share/exploitdb |
| wafw00f | `wafw00f` | `wafw00f` | — |
| httpx | `httpx-toolkit` | `httpx` (ProjectDiscovery, /usr/bin/httpx — NOT the python lib) | — |
| nikto | `nikto` | `nikto` | — |
| nuclei | `nuclei` | `nuclei` | needs a one-time template download — baked into the image at build (see Dockerfile) |

## Dockerfile changes

Add all five packages to the core apt install line: `exploitdb wafw00f httpx-toolkit nikto nuclei`. (All in the Kali repo already used.) `exploitdb` adds ~1.7 GB of exploit files; included unconditionally per the operator's call (disk is available).

After `USER pentk` (so templates land in /home/pentk and the image carries them), add:
```dockerfile
RUN nuclei -update-templates || true
```
`|| true` so a transient template-fetch failure doesn't break the build; `pentk doctor` will still report nuclei present, and a first scan would re-fetch.

`pentk doctor` `_TOOLS` list gains the five as **optional** (recommended) checks with install hints.

## Tool wrappers

Each is a new module `src/pentk_runner/tools/<tool>.py` following the existing wrapper contract: a frozen `<Tool>Args` dataclass + `build_command(args, egress, proxy) -> list[str]` (validates input, returns argv, calls `apply_egress`) + `parse_output(raw_stdout, raw_stderr) -> list[Finding]`. Registered in `scans.py` `WRAPPERS` and `_ARGS_BUILDERS`, and added to `ScanIn.tool`'s Literal.

Egress: all except searchsploit go through `apply_egress` (proxychains4 `-q` when proxied — none are in `NATIVE_SOCKS_TOOLS`). searchsploit forces `direct` (offline; no network) like subfinder forces direct.

### searchsploit (`exploit_ref`)
- Args: `query: str` (free text, e.g. "OpenSSH 9.1"). Validate: non-empty, length ≤ 256, reject control chars and shell metachars `;&|`$<>"'\` (defense-in-depth; runner uses exec not shell).
- Command: `["searchsploit", "--json", query]` — egress forced direct.
- Parse: `json.loads(stdout)`; iterate `RESULTS_EXPLOIT` (list of dicts); finding `exploit_ref {title: e["Title"], edb_id: e["EDB-ID"], path: e["Path"]}`. Empty/malformed → [].

### wafw00f (`waf`)
- Args: `target_url: str`. Validate via `validate_http_url` + host via `validate_target_address`.
- Command: `["wafw00f", "-a", url]` (`-a` = check all known WAFs). `apply_egress`.
- Parse: text lines. `"is behind <NAME>"` → `waf {detected: true, name: <NAME>}`; `"No WAF detected"`/`"seems to be behind"` → handle; if no WAF line found, emit `waf {detected: false, name: null}`. Regex: `is behind (?P<name>.+?)( WAF)?\.?$`. (Strip ANSI.)

### httpx (`http_probe`)
- Args: `target: str` (URL or host). Validate host via `validate_target_address` (strip scheme for host check).
- Command: `["httpx", "-u", target, "-json", "-silent", "-status-code", "-title", "-tech-detect", "-web-server", "-no-color"]`. `apply_egress`.
- Parse: JSONL (one JSON object per line). Each → `http_probe {url, status: status_code, title, webserver: webserver, tech: ",".join(tech or [])}`. Skip non-JSON lines.

### nikto (`web_finding`)
- Args: `target_url: str`. Validate URL + host.
- Command: `["nikto", "-h", url, "-nointeractive", "-ask", "no"]`. `apply_egress` (proxychains for Tor).
- Parse: lines beginning with `+ ` (after ANSI strip + trim) → `web_finding {message: <rest of line>}`. Skip the banner/summary lines.

### nuclei (`vulnerability`)
- Args: `target: str` (URL), `severity: str = "medium,high,critical"`. Validate URL + host; validate severity against an allow-set `{info,low,medium,high,critical}` (comma-list).
- Command: `["nuclei", "-u", target, "-jsonl", "-silent", "-severity", severity, "-no-color"]`. `apply_egress`.
- Parse: JSONL. Each → `vulnerability {template_id: o["template-id"], severity: o["info"]["severity"], name: o["info"]["name"], matched_at: o.get("matched-at") or o.get("host")}`. Skip non-JSON.

## Findings rendering

No schema change. Extend the shared recon renderer (`reconRenderFindings` in app.js) `detailOf` switch with the new kinds:
- `exploit_ref` → `"{title} (EDB-{edb_id})"`
- `waf` → `detected ? name : "no WAF detected"`
- `http_probe` → `"{url} ({status}) {title}"`
- `web_finding` → `message`
- `vulnerability` → `"[{severity}] {name} — {matched_at}"`

Each standalone tab reuses a small generic findings renderer (kind + detail table, same shape as `reconRenderFindings`) plus a raw-output `<details>` like the existing tabs.

## New GUI tabs

Five `<section data-pane="…">` panes + nav buttons (nav already scrolls; 13 → 18 tabs). Each: a teaching `<details>` panel (4-section structure, matching existing tabs), a form, a status line, a findings container, and a raw-output `<details>`. Forms:
- **searchsploit**: query text input. No origin select (offline).
- **wafw00f**: target URL + origin select.
- **httpx**: target URL/host + origin select.
- **nikto**: target URL + origin select.
- **nuclei**: target URL + **severity** `<select>` (info/low/medium/high/critical, multi-ish presets: "medium+ (default)", "high+", "all") + origin select.

Wire each via `wireToolForm(...)` (the generic path) with a findings renderer + raw-output details, exactly like ffuf/msfvenom.

## Configurable auto-recon

The Auto-recon form gains a **stage checklist** (`<fieldset id="recon-stages">` of checkboxes). nmap is always-on (the gate); the rest are toggles with these defaults:

| Stage | Default | Runs |
|-------|---------|------|
| subfinder | ☑ | once, if target is a domain |
| searchsploit | ☑ | per unique service+version from nmap findings |
| wafw00f | ☑ | per web URL (first — explains blocks) |
| whatweb | ☑ | per web URL |
| httpx | ☐ | per web URL |
| ffuf | ☑ | per web URL |
| gobuster | ☑ | per web URL |
| nikto | ☐ | per web URL (slow/loud) |
| nuclei | ☐ | per web URL (slow/loud; severity medium+) |

**Fixed execution order** (the code enforces it regardless of checkbox order):
```
subfinder → nmap → searchsploit → (per web URL) wafw00f → whatweb → httpx → ffuf → gobuster → nikto → nuclei
```
`runReconChain` reads the checked set and skips unchecked stages (logging a one-line "skipped" plan row only for stages the user explicitly turned off is unnecessary — just omit them).

**searchsploit-from-nmap:** after nmap, collect unique non-empty `"{product} {version}"` (fall back to `service_name`) from `open_port` findings; dedupe; cap at 8 queries; run a searchsploit scan per query, each a plan row labelled `searchsploit · <query>`.

**nuclei in chain:** fixed severity `medium,high,critical` (the standalone tab is where you tune it).

The existing `runScanAsync`, `getScanProgress`, `addReconStageRow`, per-stage progress + expandable findings all carry over unchanged.

## pentk doctor

Add the five binaries to `_TOOLS` as optional checks (`searchsploit`, `wafw00f`, `httpx`, `nikto`, `nuclei`) with apt install hints, so `pentk doctor` reports them.

## Safety

- searchsploit is offline (forced direct) — zero target traffic.
- nuclei/nikto are active + loud → **off by default** in the chain; sane standalone defaults (nuclei medium+).
- All target/URL inputs run through the existing validators (`validate_http_url`, `validate_target_address`); searchsploit query gets its own metachar guard.
- No sqlmap/hydra.

## Testing

Per-tool wrapper unit tests (mirror the existing `test_<tool>_wrapper.py` files): build_command shape + egress wrapping + input rejection; parse_output on representative captured output (inline fixtures). New API-level smoke: each tool starts a scan (202) via `/api/scans`. Auto-recon: pure-JS (no framework) — `node --check` + browser verification of the stage checklist driving which rows appear.

Backend suite must stay green: `pentk test`.

## Risks

- **Image weight + build time:** exploitdb (~1.7 GB of exploit files) + nuclei templates add significant size. Included unconditionally per the operator's call (disk available). A future `INSTALL_EXPLOITDB` build arg could gate it like metasploit if image size ever matters.
- **nuclei first-run templates:** baked at build; if the build-time fetch fails (`|| true`), the first nuclei scan re-downloads (slow, needs egress). Documented.
- **Tor + nuclei/nikto:** very slow over proxychains; default-off in chain mitigates. Standalone users warned in the teaching panel.
- **Auto-recon runtime:** with nuclei+nikto enabled on several web URLs, a run can take many minutes. The per-stage progress bars keep it legible; defaults keep the common run fast.

## Decomposition

The implementation plan splits into independently-testable task groups, each landing green before the next:
1. Dockerfile + `pentk doctor` (deps available).
2. searchsploit (wrapper + tab + tests).
3. wafw00f. 4. httpx. 5. nikto. 6. nuclei. (each: wrapper + register + tab + panel + renderer + tests)
7. Configurable auto-recon (stage checklist + chain rework + searchsploit-from-nmap).
8. Deploy + manual verification.
