# Adversarial tools + free passive intel + nav regroup — design

**Date:** 2026-06-04
**Status:** approved (design phase)

## Goal

Expand pentk with the canonical "first real attack" web tools plus a free,
no-key passive-intel source, and reorganise the now-large tab bar into
kill-chain groups with the offensive tools clearly fenced off.

Five deliverables, each on its own branch:

1. **InternetDB** — free Shodan (no API key); passive host intel by IP.
2. **sqlmap** — SQL-injection automation (adversarial).
3. **hydra** — network login brute-forcer (adversarial).
4. **dalfox** — XSS scanner (adversarial).
5. **Nav regroup** — labelled kill-chain groups, red-tinted adversarial group,
   and a gated recon → adversarial hand-off bridge.
6. **PDF report** — downloadable per-engagement report (chromium
   `--print-to-pdf`): vulnerabilities highlighted by severity + per-tool
   findings + embedded gowitness screenshots.

## Non-goals

- No GPU crackers (hashcat), no AD/LAN tooling (responder/netexec/impacket) — no
  environment for them in the single-container lab.
- Adversarial tools are **never** auto-recon pipeline stages.
- InternetDB does not resolve hostnames in v1 — it takes a public IP.

## Existing contract (followed by all wrappers)

- `src/pentk_runner/tools/<tool>.py`: frozen `@dataclass <Tool>Args` +
  `<Tool>Wrapper` with `build_command(args, egress, proxy) -> list[str]` and
  `parse_output(raw_stdout, raw_stderr) -> list[Finding]`.
- Register in `src/pentk_api/routers/scans.py`: `WRAPPERS`, `_ARGS_BUILDERS`,
  and the `ScanIn.tool` `Literal`.
- Egress via `apply_egress(cmd, egress, proxy)`:
  - python/C tools (sqlmap, hydra) → default path → `proxychains4 -q …` on privado.
  - Go tools (dalfox) → **native `--proxy`**, then `apply_egress(cmd,"direct",None)`.
    Rationale: proxychains uses `LD_PRELOAD`, which Go's static net stack ignores
    (same reason gowitness/gau avoid proxychains).
  - `curl` is already in `NATIVE_SOCKS_TOOLS` → InternetDB gets SOCKS for free.
- Frontend: tab markup + teaching panel in `index.html`; `wireToolForm` call +
  `detailOf` case(s) in `app.js`.
- `pentk doctor` `_TOOLS` entry; tests per wrapper under `tests/`.

New finding kinds (3): `sql_injection`, `credential`, `xss`. InternetDB reuses
existing kinds so it merges into the recon report.

---

## 1. InternetDB (branch `feat/internetdb`)

Free Shodan endpoint: `GET https://internetdb.shodan.io/<ip>` → JSON
`{ip, ports:[int], hostnames:[str], cpes:[str], tags:[str], vulns:[str]}`.
No key, no signup. Public IPs only (private/lab IPs → 404 `{"detail": …}`).

- **Args:** `InternetdbArgs(ip: str)`.
  - Validate with `ipaddress.ip_address(ip)`; require `.is_global` (reject
    RFC1918, loopback, link-local, reserved) with message:
    `"InternetDB only indexes public IPs — lab/private targets return nothing."`
- **Command:** `["curl", "-s", "-m", "20", "https://internetdb.shodan.io/<ip>"]`,
  then `apply_egress(...)`. Egress follows the engagement (Tor by default).
  Caveat surfaced in teaching panel: Shodan may block Tor exit nodes → if the
  query fails, switch that run to direct.
- **parse_output:** JSON-decode stdout. If non-dict, or a `detail` key present
  (404 body), return `[]`. Otherwise emit, deduped:
  - each `ports[]` → `open_port {port, protocol:"tcp", service_name:"", source:"shodan"}`, `host_address=ip`
  - each `vulns[]` (CVE id) → `vulnerability {name:<cve>, severity:"unknown", matched_at:ip, source:"shodan"}`
  - each `hostnames[]` → `subdomain {name}`
  - each `cpes[]` → `web_technology {plugin:<cpe>, source:"shodan"}`
  - `tags[]` (if any) → one `web_finding {message:"Shodan tags: a, b, c"}`
- **doctor:** entry `("internetdb", "curl")` (curl is core; entry documents the dep).
- **Auto-recon:** **stage 1**, default-ON. No-touch recon runs first
  (best practice). Chain resolves the target to its public IP, queries
  InternetDB, then proceeds. Private target → empty result, chain continues.
- **Reuses** existing renderer cases — no `detailOf` change.

## 2. sqlmap (branch `feat/sqlmap`, adversarial)

- **Pkg:** apt `sqlmap` (python → proxychains for privado).
- **Args:** `SqlmapArgs(target_url, data: str|None=None, cookie: str|None=None, dump: bool=False)`.
  - `target_url` via `validate_http_url` + host via `validate_target_address`.
- **Command base:**
  `sqlmap -u <url> --batch --flush-session --banner --current-user --current-db --dbs --tables`
  - `--data <data>` if provided (POST); `--cookie <cookie>` if provided
    (DVWA needs `PHPSESSID=…; security=low`).
  - `--dump` appended only when `dump=True` (the opt-in data-dump toggle).
  - `--output-dir <PENTK_HOME>/sqlmap` to keep session/output ephemeral & tidy.
- **parse_output:** scan stdout text for markers →
  one `sql_injection` finding per injectable parameter:
  - `Parameter: <name> (<GET|POST>)` + following `Type:` lines → `param`, `types[]`
  - `back-end DBMS: <name>` → `dbms`
  - `available databases [N]:` then `[*] <db>` → `dbs[]`
  - when dumped: `Database: <db>\nTable: <t>` + `[N entries]` → `dumped[] = ["db.table (N rows)"]`
    (table/row **counts only** — raw rows stay in the scan stdout log, never copied into findings)
  - finding: `sql_injection {param, place, types, dbms, dbs, dumped}`
- **detailOf:** `[SQLi] <param> (<place>) — <dbms>`.
- **doctor:** `sqlmap`. **Auto-recon:** never. Hand-off target.
- **Notes:** sqlmap is slow; relies on existing scan timeout. `--flush-session`
  makes runs deterministic for teaching (re-tests each time).

## 3. hydra (branch `feat/hydra`, adversarial)

- **Pkg:** apt `hydra` (C → proxychains for privado).
- **Args:** `HydraArgs(service: Literal["ssh","ftp","http-post-form"], host, port:int|None=None, username:str|None=None, userlist:str|None=None, password:str|None=None, passlist:str|None=None, form_path:str|None=None, form_body:str|None=None, form_fail:str|None=None)`.
  - `host` via `validate_target_address`.
  - exactly one of `username`/`userlist`; exactly one of `password`/`passlist`.
  - wordlists validated against existing wordlist roots (SecLists at
    `/usr/share/seclists`, `/data/wordlists`).
  - `http-post-form` requires `form_path`, `form_body`, `form_fail`.
- **Command:** auth flags `-l <user>` or `-L <list>`, `-p <pass>` or `-P <list>`,
  plus `-f` (stop on first hit) `-I` (fresh) `-t 4` (modest threads).
  - ssh/ftp: `hydra <auth> -t4 -f -I <service>://<host>[:port]`
  - http-post-form: `hydra <auth> -t4 -f -I [-s port] <host> http-post-form "<form_path>:<form_body>:F=<form_fail>"`
    (e.g. body `username=^USER^&password=^PASS^&Login=Login`)
- **parse_output:** match success lines
  `\[(\d+)\]\[(\w+)\] host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(\S+)` →
  `credential {service, host, port, username, password}` per hit.
- **detailOf:** `<service> <host> — <user>:<pass>`.
- **doctor:** `hydra`. **Auto-recon:** never. Hand-off target (ssh/ftp ports).
- **Safety:** teaching panel + red banner warn about account lockout.

## 4. dalfox (branch `feat/dalfox`, adversarial)

- **Pkg:** apt `dalfox` if available; else prebuilt Go release binary to
  `/usr/local/bin/dalfox` (`DALFOX_VERSION` build arg), mirroring the gau
  pattern. Plan step verifies on the server.
- **Egress:** Go → native `--proxy <socks-url>` on privado, then
  `apply_egress(cmd,"direct",None)`. Never proxychains.
- **Args:** `DalfoxArgs(target_url, data:str|None=None, cookie:str|None=None)`.
- **Command:** `dalfox url <url> --format json --silence [--data <d>] [-C <cookie>]`.
- **parse_output:** JSON (array or per-line objects) → one `xss` finding per POC:
  `xss {param, type, severity, url, payload}` (fields from dalfox: `param`,
  `type`/`inject_type`, `severity`, `data`/`url`, `payload`/`evidence`).
- **detailOf:** `[XSS <severity>] <param> — <url>`.
- **doctor:** `dalfox`. **Auto-recon:** never. Hand-off target (web URLs).

## 5. Nav regroup + hand-off bridge (branch `feat/nav-groups`)

Frontend only. Reorder the `data-tab` buttons into labelled groups with
separators; tab behaviour (`showTab(data-tab)`) unchanged.

```
Start:            Dashboard · Engagements · Auto-recon
Recon — passive:  InternetDB · subfinder · gau
Recon — active:   nmap · whatweb · httpx · wafw00f
Content disco:    ffuf · gobuster
Vuln scan:        searchsploit · nikto · nuclei
Visual:           gowitness · Screenshots
⚠ Adversarial:    sqlmap · hydra · dalfox · revshell · msfvenom · listener   (RED)
Data:             Loot · Glossary
```

- Group = a wrapper `<div>` with a small muted label + separator. The
  adversarial group gets a CSS class (red-tinted label/border; red-tinted
  `tab-btn`s). Each adversarial **tab body** gets a persistent red banner:
  `⚠ Active attack — only run against systems you own or are authorised to test.`
- **Hand-off bridge** (the "pipe recon into adversarial, with warnings" ask):
  in the Findings report (`renderReconReport`), add buttons:
  - each discovered web URL → **"Test SQLi (sqlmap)"**, **"Test XSS (dalfox)"**
  - each open ssh/ftp port → **"Brute (hydra)"**
  - Handler `handOffToAdversary(tool, prefill)` → `confirm()` warning
    (`"This launches an ACTIVE attack against <target>. Only proceed on systems
    you own or are authorised to test."`) → on OK: `showTab(tool)` + populate the
    target field(s). **Never auto-runs** — user reviews and clicks Run. Nothing
    enabled by default; the buttons are the only entry point.
  - v1 uses `window.confirm()` (no styled modal — YAGNI).

## 6. PDF report (branch `feat/pdf-report`)

Downloadable per-engagement report. **Not** a `WRAPPERS` tool — an aggregation
endpoint that reads the engagement's scans + findings from SQLite, builds a
styled HTML report, and renders it to PDF with the chromium already in the image.

- **Module `src/pentk_api/report.py`:**
  - `build_report_html(engagement, scans, findings, shots_dir) -> str` — pure
    function, returns the full HTML document. The testable core (no chromium).
  - `_chromium_argv(html_path, out_path) -> list[str]` — factored out so the
    argv is unit-testable.
  - `render_pdf(html: str, eid: int) -> Path` — writes HTML to a temp file under
    `<PENTK_HOME>/reports/<eid>/`, runs chromium, returns the PDF path.
- **chromium invocation:**
  `chromium --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer
  --print-to-pdf=<out.pdf> file://<report.html>`.
  (`--no-sandbox` because pentk drives chrome directly as non-root; plan step
  verifies headless print on the server. Fallback if it fights us: WeasyPrint.)
- **Endpoint:** `GET /api/engagements/{eid}/report.pdf` →
  `FileResponse(path, media_type="application/pdf",
  filename="pentk-report-<eid>.pdf")`. 404 if engagement missing.
- **HTML structure (CSS print-friendly, page-breaks between sections,
  severity colour-coding):**
  1. **Header** — engagement name, target(s), generated date, egress used.
  2. **Executive summary** — count grid: hosts, open ports, web tech, paths,
     subdomains, archived URLs, WAF, exploit refs, vulns-by-severity, SQLi,
     credentials, XSS, screenshots. (Server-side version of the recon-report
     aggregation.)
  3. **Vulnerability highlights** — all `vulnerability` + `sql_injection` +
     `xss` + `credential` findings, ranked by severity
     (critical→high→medium→low→info→unknown), colour-coded badges, table of
     (severity, name, where, source tool).
  4. **Per-tool sections** — grouped by scan (tool + timestamp + command +
     exit status); each scan's findings rendered per kind (nmap ports table,
     ffuf/gobuster paths, sqlmap injections, hydra creds, dalfox XSS,
     nikto/nuclei issues, subfinder subs, gau URLs, InternetDB Shodan data,
     whatweb/httpx tech).
  5. **Screenshots** — gowitness PNGs from `<PENTK_HOME>/screenshots/gowitness/<eid>/`
     embedded as base64 `<img>` thumbnails (CSS-capped size). All finding data
     HTML-escaped.
- **Frontend:** **"Download PDF report"** button per engagement (Engagements
  tab) and in the Auto-recon Findings card. Click → navigate to
  `/api/engagements/<eid>/report.pdf` → browser downloads.
- **Sequenced last** so the report renders every new finding kind
  (sql_injection / credential / xss) and InternetDB data.

## Data flow

```
Auto-recon target
  └─ stage 1: InternetDB (no-touch, public IP) ─┐
  └─ subfinder (passive) ───────────────────────┤
  └─ gau (passive) ─────────────────────────────┤→ Findings report ──(gated button)──▶ sqlmap/dalfox/hydra tab (prefilled, manual Run)
  └─ nmap → whatweb/httpx/wafw00f/ffuf/… (active)┘
```

Adversarial tools sit outside the chain; the only automated link is the manual,
warned hand-off button.

## Error handling

- Invalid/private IP (InternetDB), bad URL (sqlmap/dalfox), missing
  user+pass source or form fields (hydra) → `ValueError` in `build_command`
  (surfaced as 400, same as existing wrappers).
- Empty/non-JSON tool output → `parse_output` returns `[]` (no crash).
- Tor blocked by Shodan → empty InternetDB result; teaching panel tells the user
  to retry that run on direct egress.

## Testing

Per wrapper, mirroring `test_gowitness_wrapper.py`:
- `build_command` basic (argv shape, required flags present)
- `build_command` privado (proxychains for sqlmap/hydra; native `--proxy` for
  dalfox; `--socks5-hostname` for InternetDB via curl)
- `build_command` input validation (bad url / private IP / missing creds / bad form)
- `parse_output` happy path (extracts the new finding kind)
- `parse_output` empty + junk → `[]`
- sqlmap: dump-summary parsing (counts only, no raw rows)
- InternetDB: public-IP guard + 404 `detail` body → `[]`

PDF report (chromium not invoked in tests):
- `build_report_html` with synthetic engagement/scans/findings → asserts exec
  summary counts, severity-ordered vuln rows, per-tool sections present,
  screenshot `<img>` when files exist, finding data HTML-escaped.
- `_chromium_argv` → asserts headless/print-to-pdf/file:// argv shape.

`pentk test` runs the suite in-container after each branch's build.

## Build / deploy sequence

Branches built and verified one at a time on the media server
(`docker compose up -d --build` to bake; in-container `pentk test`; GUI smoke):

1. `feat/internetdb`
2. `feat/sqlmap`
3. `feat/hydra`
4. `feat/dalfox`
5. `feat/nav-groups`
6. `feat/pdf-report`

Each: build → deploy+verify → ff-merge to main → prune branch.
