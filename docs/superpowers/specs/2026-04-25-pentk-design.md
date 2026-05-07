# pentk — Pen-Test Learning Toolkit

**Status:** Design approved, awaiting implementation plan
**Date:** 2026-04-25
**Author:** kreat (with Claude)
**Scope:** v1

---

## 1. Purpose & Scope

### Purpose
Personal pen-test learning toolkit for a beginner. Wraps existing CLI tools (nmap, ffuf, gobuster, whatweb, subfinder, msfvenom, ncat) behind a single mobile-first web GUI accessible from a phone (Doogee Blade GT) or desktop browser. Targets are **own lab only** — own hardware/software the user controls.

The product optimizes for three things, in order:

1. **Quietness** — hide scan origin as well as a free, single-user, no-root setup allows.
2. **Beginner-friendly GUI** — every form, field, and result includes plain-English explanations.
3. **Teaching** — concepts explained inline so the user learns OPSEC and methodology while using the tool.

### In Scope (v1)

- **Recon/scanning** — nmap (TCP-connect scan, service detection, version probe).
- **Web enum** — ffuf (path/file fuzz), gobuster (dir/dns/vhost), whatweb (tech fingerprint), subfinder (passive subdomain enum).
- **Exploitation helpers** — reverse-shell one-liner generator, msfvenom wrapper, ncat-based listener manager.
- **Post-exploit notes** — engagements, hosts, services, findings, loot (creds/hashes/files), screenshots, markdown notes.
- **Egress routing** — per-scan toggle: `direct` or via PrivadoVPN SOCKS5 (`us-001.socks5.privadovpn.net:1080`). Default = `privado`.
- **Beginner Mode** — ON by default; adds confirmations, longer explanations, extra warnings.

### Out of Scope (v1)

- Vuln scanning (nikto/nuclei) — defer to v2.
- Online cred attacks (hydra), offline hash cracking (hashcat/john) — defer to v2.
- Multi-user, authentication, role separation.
- Cloud hosting, public exposure of the GUI.
- DB encryption at rest (relies on host disk encryption).
- AI assistant integration (interesting v2 candidate given Claude Code present).

### Success Criteria

- All defaults route through Privado SOCKS5; opting out of hiding requires conscious toggle per scan.
- Pre-flight check on startup confirms Privado tunnel is up and shows direct-vs-Privado public IPs side by side.
- A first-time user with no prior pen-test background can complete an HTB easy-tier box (recon → enum → shell → notes) using only the GUI and in-app explanations, without external docs.
- End-to-end workflow runs from phone browser via Tailscale to home Windows/WSL2 backend.
- Unit-test coverage on input validation and command construction = 100%.

---

## 2. Architecture

### Stack

```
[Doogee Blade GT phone]                 [Windows 11 host]
 ├─ Browser (Chrome) → web GUI           ├─ WSL2 (Ubuntu 24.04 or Kali rolling)
 ├─ Tailscale client                     │   ├─ Python 3.11+, FastAPI, uvicorn
 └─ Termux (optional fallback only)      │   ├─ SQLite WAL mode (~/.pentk/pentk.db)
                                         │   ├─ Tool wrappers (subprocess only)
                                         │   ├─ Static frontend (HTML+HTMX+vanilla JS)
                                         │   └─ proxychains4, nmap, ffuf, gobuster,
                                         │      whatweb, subfinder, msfvenom, ncat
                                         └─ Tailscale node on tailnet

Egress paths (per-scan toggle):
  direct:  WSL2 tool ─────────────────────────────► target
  privado: WSL2 tool → SOCKS5 us-001.privadovpn ──► target
```

### Components (Logical Units)

#### `pentk_core`
Pure Python package. SQLAlchemy 2.0 (typed, async-capable) models for engagement / host / service / scan / scan_output / finding / loot / screenshot / listener / payload. SQLite layer, config loader (TOML), env loader for secrets. **No web, no subprocess, no network I/O.** Fully unit-testable in isolation.

**Public interface:** classes/functions for CRUD on each model, validation helpers (`validate_target_address`, `validate_lhost`, `validate_wordlist_path`), config accessors.

**Depends on:** `sqlalchemy>=2.0`, `pydantic>=2`, `tomllib` (stdlib).

#### `pentk_runner`
Tool execution layer. One submodule per wrapped tool under `pentk_runner/tools/`. Each wrapper exposes:

```python
class ToolWrapper(Protocol):
    name: str
    def build_command(self, args: ToolArgs, egress: EgressProfile) -> list[str]: ...
    def parse_output(self, raw: str) -> list[Finding]: ...
```

Runner spawns subprocess (`shell=False`, list args), streams stdout/stderr line-by-line to the DB (`scan_output` table) and to a per-scan asyncio queue consumed by the WebSocket layer in `pentk_api`. On exit, parses tool output into structured `finding` rows.

`apply_egress(cmd, egress, proxy_cfg)` is the **only** place egress logic lives:

```python
def apply_egress(cmd: list[str], egress: str, proxy_cfg) -> list[str]:
    if egress == "direct":
        return cmd
    if egress == "privado":
        if tool_supports_native_proxy(cmd[0]):
            return inject_proxy_flags(cmd, proxy_cfg)   # ffuf, gobuster, curl
        return ["proxychains4", "-q", *cmd]              # nmap, whatweb, hydra
    raise ValueError(f"unknown egress {egress}")
```

**Depends on:** `pentk_core`, stdlib `subprocess`, `asyncio`.

#### `pentk_api`
FastAPI application. Thin layer: REST + WebSocket. Translates HTTP requests into core/runner calls. No business logic of its own.

**Endpoints (sketch):**

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Returns app health + Privado tunnel state. |
| GET | `/api/egress/check` | Returns `{direct_ip, privado_ip, privado_ok}`. |
| GET/POST | `/api/engagements` | List/create engagements. |
| GET/PATCH/DELETE | `/api/engagements/{id}` | Engagement CRUD. |
| GET/POST | `/api/engagements/{id}/hosts` | Hosts under an engagement. |
| GET/POST | `/api/scans` | List/start scans. Body = `{tool, args, egress, host_id?}`. |
| GET | `/api/scans/{id}` | Scan detail (status, parsed findings). |
| POST | `/api/scans/{id}/cancel` | Cancel running scan. |
| GET | `/api/scans/{id}/output` | Full output dump. |
| WS | `/ws/scans/{id}` | Live tail of stdout/stderr. |
| GET/POST | `/api/listeners` | Manage reverse-shell listeners. |
| WS | `/ws/listeners/{id}` | Live shell I/O via xterm.js. |
| GET/POST | `/api/loot` | Loot CRUD. |
| POST | `/api/screenshots` | Multipart upload. |
| GET | `/api/knowledge/{key}` | Static markdown explainers. |
| GET | `/api/glossary` | Term dictionary. |

**Bind:** `127.0.0.1` and Tailscale-assigned IP only. No `0.0.0.0`.

**Depends on:** `pentk_core`, `pentk_runner`, `fastapi`, `uvicorn`, `python-multipart`.

#### `pentk_web`
Static frontend served by FastAPI from `/static`. Mobile-first responsive (Tailwind CSS, no build step required — use Play CDN in v1, switch to compiled in v1.1 if needed). HTMX for interactivity, vanilla JS for WebSocket clients (live scan tail, listener xterm).

**Pages:**

- **Dashboard** — Privado tunnel status (direct vs Privado IP comparison card), running scans, recent findings.
- **Engagements** — list, create, open.
- **Engagement detail** — hosts table, scans timeline, loot, notes (markdown editor).
- **Host detail** — services table, findings, "next step" suggestions, scan history.
- **Run scan** — per-tool form pages (nmap, ffuf, gobuster, whatweb, subfinder, msfvenom, revshell). Live command preview. Egress badge. "What is this?" expandable card. Per-field tooltips.
- **Listeners** — list, start/stop, live xterm view.
- **Loot** — credentials, hashes, files, organized per engagement.
- **Screenshots** — gallery per engagement/host.
- **Knowledge** — index of explainers.
- **Glossary** — A–Z term dictionary.
- **Settings** — proxy config (host/port stored, creds via env), Beginner Mode toggle, default egress, default timing, theme.

**No build pipeline in v1.** Source = served files.

#### `pentk_cli` (optional v1)
Thin CLI wrapper for headless use: `pentk scan nmap --target 10.0.0.5 --egress privado`. Reuses `pentk_core` + `pentk_runner` directly. Skip if time-constrained.

### Data Flow Example

User runs nmap from phone:

```
phone Chrome → POST /api/scans
              {tool:"nmap", args:{target:"10.0.0.5", ports:"top-1000", scan_type:"tcp_connect"}, egress:"privado"}
  ↓
pentk_api validates body (pydantic), creates scan row (status=queued)
  ↓
pentk_runner.run(scan_id):
  - build cmd = nmap_wrapper.build_command(args, egress=privado)
              = ["proxychains4","-q","nmap","-sT","-Pn","-sV","--open","-T2","-oX","-","10.0.0.5"]
  - apply_egress already applied (proxychains4 prepended)
  - spawn subprocess.Popen(cmd, shell=False, stdout=PIPE, stderr=PIPE)
  - update scan.status=running, scan.command=cmd_str_with_creds_redacted
  ↓
async reader loop:
  - each line → INSERT scan_output (scan_id, stream, chunk, ts)
  - each line → publish to asyncio.Queue
  ↓
WS /ws/scans/{id}:
  - phone subscribes, drains queue, pushes line to browser
  - browser appends to <pre> tail
  ↓
on subprocess exit:
  - update scan.status=done, exit_code, finished_at
  - parse XML output (lxml) → host/service/finding rows
  - notify WS clients: scan complete, refresh findings table
```

---

## 3. Data Model

SQLite, WAL mode, single file at `~/.pentk/pentk.db`.

### Schema

```sql
engagement(
  id INTEGER PK,
  name TEXT NOT NULL UNIQUE,
  notes TEXT,                           -- markdown
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);

host(
  id INTEGER PK,
  engagement_id INTEGER NOT NULL FK engagement(id) ON DELETE CASCADE,
  address TEXT NOT NULL,                -- IP or hostname
  hostname TEXT,
  os_guess TEXT,
  notes TEXT,
  created_at TIMESTAMP NOT NULL,
  UNIQUE(engagement_id, address)
);

service(
  id INTEGER PK,
  host_id INTEGER NOT NULL FK host(id) ON DELETE CASCADE,
  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
  protocol TEXT NOT NULL CHECK(protocol IN ('tcp','udp')),
  state TEXT NOT NULL,
  service_name TEXT,
  product TEXT,
  version TEXT,
  banner TEXT,
  UNIQUE(host_id, port, protocol)
);

scan(
  id INTEGER PK,
  engagement_id INTEGER NOT NULL FK engagement(id),
  host_id INTEGER FK host(id),          -- nullable for multi-host scans
  tool TEXT NOT NULL,
  args_json TEXT NOT NULL,              -- structured input
  command TEXT NOT NULL,                -- final cmd, proxy creds redacted as ***
  egress TEXT NOT NULL CHECK(egress IN ('direct','privado')),
  status TEXT NOT NULL CHECK(status IN ('queued','running','done','error','cancelled')),
  exit_code INTEGER,
  started_at TIMESTAMP,
  finished_at TIMESTAMP
);

scan_output(
  id INTEGER PK,
  scan_id INTEGER NOT NULL FK scan(id) ON DELETE CASCADE,
  stream TEXT NOT NULL CHECK(stream IN ('stdout','stderr')),
  chunk TEXT NOT NULL,
  ts TIMESTAMP NOT NULL
);
CREATE INDEX idx_scan_output_scan ON scan_output(scan_id, id);

finding(
  id INTEGER PK,
  scan_id INTEGER NOT NULL FK scan(id) ON DELETE CASCADE,
  host_id INTEGER FK host(id),
  kind TEXT NOT NULL,                   -- open_port|web_path|subdomain|tech|banner
  data_json TEXT NOT NULL
);

loot(
  id INTEGER PK,
  engagement_id INTEGER NOT NULL FK engagement(id) ON DELETE CASCADE,
  host_id INTEGER FK host(id),
  kind TEXT NOT NULL,                   -- cred|hash|token|file|note
  label TEXT,
  data_json TEXT,                       -- {username,password,hash_type,...}
  file_path TEXT,                       -- relative to ~/.pentk/loot/
  created_at TIMESTAMP NOT NULL
);

screenshot(
  id INTEGER PK,
  engagement_id INTEGER NOT NULL FK engagement(id) ON DELETE CASCADE,
  host_id INTEGER FK host(id),
  file_path TEXT NOT NULL,              -- relative to ~/.pentk/screenshots/
  caption TEXT,
  created_at TIMESTAMP NOT NULL
);

listener(
  id INTEGER PK,
  engagement_id INTEGER NOT NULL FK engagement(id),
  host_bind TEXT NOT NULL,              -- e.g. "0.0.0.0" inside WSL
  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
  protocol TEXT NOT NULL CHECK(protocol IN ('tcp')),
  status TEXT NOT NULL CHECK(status IN ('starting','running','stopped','error')),
  pid INTEGER,
  started_at TIMESTAMP,
  stopped_at TIMESTAMP
);

payload(
  id INTEGER PK,
  engagement_id INTEGER NOT NULL FK engagement(id),
  kind TEXT NOT NULL,                   -- rev_shell|msfvenom
  os TEXT,
  arch TEXT,
  lhost TEXT NOT NULL,
  lport INTEGER NOT NULL,
  format TEXT,                          -- bash|python|exe|elf|powershell|...
  output_text TEXT,                     -- one-liner if text payload
  file_path TEXT,                       -- relative to ~/.pentk/payloads/ if binary
  created_at TIMESTAMP NOT NULL
);
```

### Filesystem Layout

```
~/.pentk/
  config.toml                  -- non-secret settings (proxy host/port, defaults, prefs)
  pentk.db                     -- SQLite WAL
  pentk.db-wal
  pentk.db-shm
  loot/<engagement_slug>/...
  screenshots/<engagement_slug>/...
  payloads/<engagement_slug>/...
  wordlists/                   -- user wordlists (whitelisted dir)
  logs/
    pentk.log                  -- rotated 10MB x 5
  backups/
    pentk-YYYY-MM-DD.db        -- nightly, keep 7

<repo_root>/
  .env                         -- proxy creds, gitignored
  .env.example                 -- template, in repo
```

### Why JSON Columns

`args_json`, `data_json` shapes vary per tool (nmap args ≠ ffuf args; web_path finding ≠ open_port finding). Storing as JSON keeps schema stable while accommodating per-tool evolution. Queryable columns (host_id, scan_id, kind) stay typed and indexed.

---

## 4. Tool Wrappers (v1)

Each wrapper lives at `pentk_runner/tools/<name>.py`, implements the `ToolWrapper` protocol, and is registered in `pentk_runner/registry.py`.

### nmap

- **Inputs:** target (IP, CIDR, hostname), ports (default `top-1000`), scan_type (`tcp_connect`/`service_detect`), timing (T0–T5, default T2), egress.
- **Build:** `nmap -sT -Pn -sV --open -T<n> -oX - <target>`.
- **Egress=privado:** prepend `proxychains4 -q`. Forced to `-sT -Pn` regardless of UI selection (raw scans break SOCKS, would leak source).
- **Parse:** lxml on XML output → host + service + finding(open_port) rows.
- **Guard:** non-RFC1918 target requires explicit "I confirm I own this target" checkbox. Beginner Mode shows extra warning text.

### ffuf

- **Inputs:** URL with `FUZZ` keyword, wordlist (path), extensions, status filter (default 200/204/301/302/307/401/403), threads (default 50), egress.
- **Build:** `ffuf -u <url> -w <wordlist> -mc <statuses> -t <threads> -of json -o <tmpfile>`.
- **Egress=privado:** `-x socks5://USER:PASS@us-001.socks5.privadovpn.net:1080`. Native flag, not proxychains.
- **Parse:** JSON output → finding(web_path) rows.
- **Guard:** wordlist path resolved + checked under `~/.pentk/wordlists/` or `/usr/share/wordlists/`.

### gobuster

- **Inputs:** mode (`dir`/`dns`/`vhost`), target, wordlist, threads, egress.
- **Build:** `gobuster <mode> -u <target> -w <wordlist> -t <threads> -q`.
- **Egress=privado:** `--proxy socks5://...` for `dir`/`vhost`. **DNS mode does not support SOCKS** — UI warns and forces `direct`, explains why.
- **Parse:** stdout line parser → finding(web_path | subdomain | vhost).

### whatweb

- **Inputs:** URL.
- **Build:** `whatweb -a 3 --log-json - <url>`.
- **Egress=privado:** prepend `proxychains4 -q`.
- **Parse:** JSON → finding(tech).

### subfinder

- **Inputs:** domain.
- **Build:** `subfinder -d <domain> -silent -oJ`.
- **Egress:** **Always `direct`.** Tool queries OSINT APIs (crt.sh, etc.); routing through SOCKS adds latency without privacy benefit (the API providers see the queries either way). UI displays this and explains.
- **Parse:** JSONL → finding(subdomain).

### revshell (pure Python, no subprocess)

- **Inputs:** lhost, lport, OS (linux/windows), shell type (bash, python, powershell, nc, nc-mkfifo, perl, php, ruby).
- **Output:** one-liner string. UI shows in copy-friendly box with copy button.
- **Saved as:** `payload(kind=rev_shell, output_text=...)`.
- **Guard:** `validate_lhost` requires RFC1918 (10/8, 172.16/12, 192.168/16) or Tailscale CGNAT (100.64.0.0/10) or loopback. Refuses public IPs to avoid accidental real-world callback.

### msfvenom

- **Inputs:** payload name (e.g. `windows/x64/shell_reverse_tcp`), lhost, lport, format (`exe`/`elf`/`raw`/`python`/`powershell`), encoder (optional).
- **Build:** `msfvenom -p <payload> LHOST=<lhost> LPORT=<lport> -f <fmt> [-e <encoder>] -o <outfile>`.
- **Output file:** `~/.pentk/payloads/<engagement_slug>/<uuid>.<ext>` — saved without exec bit.
- **Guard:** same lhost validator as revshell (RFC1918/Tailscale/loopback only).

### listener (ncat-based)

- **Inputs:** bind address (default `0.0.0.0` inside WSL), port, engagement.
- **Backend:** `ncat -lvnp <port>` preferred; fallback `nc -lvnp <port>`.
- **Spawn:** managed `subprocess.Popen`, PID stored in `listener` row.
- **I/O:** dedicated WebSocket `/ws/listeners/{id}`. Frontend uses xterm.js for terminal-like view. User can type commands (sent to subprocess stdin), see output live.
- **Stop:** kill PID via `psutil`, mark `stopped`.

### Common Egress Application

```python
def apply_egress(cmd: list[str], egress: str, proxy_cfg: ProxyConfig) -> list[str]:
    if egress == "direct":
        return cmd
    if egress == "privado":
        tool = cmd[0]
        if tool in NATIVE_PROXY_TOOLS:           # ffuf, gobuster (dir/vhost), curl
            return inject_proxy_flag(cmd, proxy_cfg)
        return ["proxychains4", "-q", *cmd]      # nmap, whatweb, hydra (v2)
    raise ValueError(f"unknown egress: {egress}")
```

### Security Rules (Runner)

- `subprocess.Popen([...], shell=False)` — never `shell=True`, never string concatenation into a shell.
- All user inputs validated before reaching `build_command`:
  - Target: regex match against IP/CIDR/hostname grammar.
  - Port: integer 1–65535.
  - Wordlist path: `Path.resolve()`, must be under `~/.pentk/wordlists/` or `/usr/share/wordlists/`.
  - Output paths: must resolve under `~/.pentk/`.
  - lhost: RFC1918 / Tailscale CGNAT / loopback only.
- Proxy creds:
  - Read from env (`PENTK_PROXY_USER`, `PENTK_PROXY_PASS`) at runtime.
  - Stored in `scan.command` column with creds replaced by `***` (e.g. `socks5://***:***@us-001...`).
  - Never logged at INFO level; DEBUG logs redact.
  - UI command preview shows `***`.
- proxychains4.conf written by toolkit on first run with `proxy_dns` enabled to prevent DNS leaks. Lives at `~/.pentk/proxychains4.conf`, passed via `proxychains4 -f <path>` to avoid touching system config.

---

## 5. Cross-Cutting Principles

### P1. Quietness — Hide Origin As Best As Possible

#### Defaults set quiet, not fast
- `egress = privado` by default. Opting out requires conscious per-scan toggle.
- nmap `--timing T2` default; T3+ requires confirmation, T4+ requires Beginner Mode off.
- ffuf default rate: 50 req/sec. Slider 1–200; >100 shows yellow warning.
- Random User-Agent rotation default for web tools (rotated from common pool stored in `pentk_core/user_agents.txt`).
- subfinder = passive only by default (no DNS brute hammering).
- Per-request jitter where supported.

#### Origin layers stacked
1. Phone → Tailscale → Windows/WSL2 (private mesh; target sees nothing of phone).
2. WSL2 tool → Privado SOCKS5 → target (target sees Privado US IP, not home IP).
3. v2 stretch: chain Privado → Tor or → second SOCKS via proxychains.

#### Egress safety checks
- **Startup egress check** (also reachable as GET `/api/egress/check`):
  - Fetch `https://ipinfo.io/json` directly → record `direct_ip`.
  - Fetch same through Privado SOCKS5 → record `privado_ip`.
  - Show side-by-side on dashboard.
  - If `direct_ip == privado_ip` → red banner "TUNNEL BROKEN — direct and Privado IPs match. Don't run scans until fixed."
  - If Privado fetch fails → red banner "Privado unreachable. Scans set to `privado` egress will refuse to run."
- **Per-scan badge** on Run-scan page before clicking Run:
  - 🟢 "Origin hidden via Privado-US" (egress=privado, tunnel verified).
  - 🔴 "DIRECT — your real IP visible to target" (egress=direct).
- **Refusal** to start scan if `egress=privado` and pre-flight failed; no silent fallback to direct.

#### Tool-level rules
- nmap forced to `-sT -Pn` when `egress=privado` (raw scans bypass SOCKS).
- Native proxy flags preferred over proxychains (more reliable, fewer leak surfaces).
- DNS through proxy: `proxy_dns` set in toolkit's proxychains4.conf.

### P2. Beginner-Friendly GUI With Explanations

#### Three layers of info on every page
1. **The thing** — form, button, results.
2. **Inline tooltips** on every field (hover/tap). Plain English.
   - Example: "Wordlist — a list of guesses to try. `common.txt` (4,500 paths) is fast and finds most things. `big.txt` (200,000 paths) is thorough but slow."
3. **"What does this do?"** expandable card at top of every page. 2–3 sentences plain English.

#### UI design choices
- **Mobile-first** responsive (Tailwind). Big tap targets. No tiny buttons.
- **Forms over flags.** Dropdown labels: "Quiet TCP scan" instead of `-sT`. Live command preview below shows actual flags so user learns by association.
- **Live command preview** (with proxy creds masked): user fills form, monospace command renders below. "Show me what this means" expands to per-flag explanation.
- **Sane defaults pre-filled** (top-1000 ports, T2 timing, common wordlist). Beginner can hit Run.
- **Color coding:** green = safe/quiet, yellow = loud/slow, red = leaks origin / dangerous.
- **No jargon in labels.** "Origin" not "egress". "Hidden via VPN" not "Proxied". "Find hidden web pages" not "Directory enumeration". Tooltips contain the technical term so user learns it.
- **Empty states teach.** Blank Engagements page = "Engagements are like project folders. Each box you tackle (an HTB room, a VM in your lab, your home router) gets one. Click + New to start."

### P3. Teaches Concepts Plainly

#### "Learn" panel on every tool page
Always-visible sidebar/drawer with ~200-word explainer: what the tool does, when to use it, what to do with results. Stored as markdown in `pentk_web/knowledge/<tool>.md`.

Example for ffuf page:
> **What is web fuzzing?** Servers often have hidden pages (admin panels, backup files, dev pages) not linked anywhere. Fuzzing means asking the server about every path in a list to find which exist. Look for status `200` (page exists) and `403` (exists but forbidden — interesting). `301`/`302` = redirects, often boring. Filter by status to cut noise.

#### Per-result explainers
Result rows include short context based on a service/port lookup table.
- nmap finds open port 445 → row shows "SMB (Windows file sharing). Try `enum4linux` or check for EternalBlue (CVE-2017-0144) on old systems."
- Knowledge keyed by `(service_name, port)` in `pentk_web/knowledge/services/<port>.md`.

#### "Next step" suggestions
- nmap done, found port 80 → button "Run web enum on this" pre-fills ffuf form for that host.
- ffuf finds `/login` → "Try cred attack? (v2)" + link to learn about authentication testing.
- Builds workflow muscle memory.

#### Glossary
A–Z list of every term used in UI. Plain definitions. Linked from every tooltip. `pentk_web/knowledge/glossary.md` rendered by `/api/glossary`.

#### Beginner Mode (default ON in v1)
Settings toggle. ON adds:
- Confirmation dialogs on potentially loud / leaky actions.
- Extra warnings on non-RFC1918 targets.
- Longer inline explanations.
- "Why this default?" hints next to pre-filled form values.

OFF strips these for users who've graduated.

---

## 6. Testing, Non-Functional, Security, Risks

### Testing Strategy

| Layer | Scope | Tooling | Speed |
|---|---|---|---|
| 1. Unit (`pentk_core`) | Models, validators, egress logic, command builders | pytest | <2s |
| 2. Wrapper (`pentk_runner`) | Mock subprocess; verify cmd lists, proxy injection, guards, cred redaction | pytest + monkeypatch | <5s |
| 3. Integration | Real tools vs Docker `vulhub/dvwa` on 127.0.0.1:8080 | pytest + docker | seconds–minutes |
| 4. GUI smoke | Playwright headless; create eng → add host → run nmap → see results; mobile viewports (iPhone SE, Pixel) | Playwright | seconds |
| 5. Manual | Documented HTB Lame box workflow over Tailscale from phone | docs/manual-test.md | hands-on |

**Coverage goals:** 100% on input validation and command construction. Best-effort elsewhere.

### Non-Functional Requirements

| Requirement | Target |
|---|---|
| App boot time | < 3s on Windows/WSL2 |
| Live output latency | < 200ms tool stdout → phone browser |
| Mobile first paint | < 2s on Doogee Blade GT over 4G |
| DB headroom | comfortable to 100k findings before considering rotation |
| Concurrent scans | up to 5 in parallel |
| Logs | rotate 10MB, keep last 5 |
| Crash recovery | running scans marked `error` on restart, never stuck `running` |
| Offline | GUI loads + reads DB offline (scans need network obviously) |

### Security Threat Model

#### In scope (defended against)

| Threat | Mitigation |
|---|---|
| Command injection via form input | `subprocess.run([...], shell=False)`; whitelist regex per field; parameterized lists. |
| Path traversal in wordlist/output | `Path.resolve()` + check under approved roots. |
| Accidental scan of public IP | Confirm-before-run for non-RFC1918 targets; Beginner Mode adds extra confirm. |
| Origin leak via direct egress when user expected proxy | Pre-flight IP check; red banner if tunnel down; refuse to run, no silent fallback. |
| Proxy creds leak to logs/UI | Redacted in command preview; serialized in DB `command` column with `***`; runtime uses real creds via env only. |
| DNS leaks through SOCKS | `proxy_dns` set in toolkit's proxychains4.conf. |
| Reverse-shell payload calls public IP | `validate_lhost` enforces RFC1918 / Tailscale CGNAT / loopback only. |
| XSS in scan output rendering | Rendered as preformatted text; never `innerHTML`; CSP set. |

#### Out of scope (accepted v1)

- Multi-user auth — single-user local app, bind 127.0.0.1 + Tailscale IP only, no public exposure.
- DB encryption at rest — host disk encryption (BitLocker/LUKS) covers this.
- Loot/payload file encryption — same.

### Risks & Mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Privado SOCKS5 unreachable → can't scan | Medium | Pre-flight check, clear error; suggest direct only with explicit confirm. |
| Termux on phone falls behind WSL feature parity | Low (phone = thin client) | Phone runs browser only. Termux optional fallback. |
| Tool output format changes between versions | Medium | Pin tool versions in install script; parser tests against pinned versions. |
| User scans something they don't own | Low (lab-only intent) | Public-IP confirm prompt; Beginner Mode warnings; in-app legal disclaimer first run. |
| msfvenom payload accidentally executed on dev machine | Low | Saved as `.bin` no exec bit, in `~/.pentk/payloads/`, never auto-run. |
| Tailscale exit-node misconfig leaks home traffic | Medium | Toolkit doesn't manage Tailscale config; user manages separately; docs warn. |
| SQLite corruption | Low | WAL mode + nightly auto-backup to `~/.pentk/backups/` (last 7). |

### Open Questions / Deferred to v2+

- Multi-user / team mode.
- Cloud sync for engagements.
- AI assistant (Claude API integration) for "explain this nmap result" / "suggest next step".
- Vuln scanning (nuclei/nikto).
- Cred attacks (hydra, hashcat wrappers).
- Exit chaining (Privado → Tor; Privado → second SOCKS).
- Compiled frontend pipeline (replace Tailwind Play CDN).

---

## 7. Setup Sketch (informational, not part of v1 deliverables)

For reference only; full install steps belong in implementation plan + README.

1. On Windows: `wsl --install -d Ubuntu-24.04` (or `kali-linux`).
2. Inside WSL: `apt install python3 python3-venv nmap ffuf gobuster whatweb subfinder ncat proxychains4 metasploit-framework`.
3. Clone repo. `python -m venv .venv`. `pip install -e .`.
4. Copy `.env.example` → `.env`. Fill `PENTK_PROXY_USER` / `PENTK_PROXY_PASS` from PrivadoVPN dashboard.
5. `pentk init` → creates `~/.pentk/` skeleton, writes `config.toml` defaults, writes managed `proxychains4.conf`.
6. `pentk serve` → uvicorn binds 127.0.0.1 + Tailscale IP, port 8000.
7. Install Tailscale on Windows + phone, link to same tailnet.
8. Phone Chrome → `http://<windows-tailscale-ip>:8000`.

---

## 8. Implementation Phasing (Plans 1–5)

The v1 scope is too large for a single implementation plan. It is split into five sequential plans, each of which produces working, testable software on its own. The order is chosen so that:

- A complete end-to-end workflow loop (scan → see results → record findings) exists at the end of Plan 1, not Plan 5.
- Notes/loot capture is available throughout, not bolted on at the end.
- The knowledge/glossary framework lands early (empty shells in Plan 1), so each subsequent tool plugs into existing UX patterns rather than retrofitting.
- Beginner-mode polish is a final pass once all tools exist, so polish work is done once instead of repeatedly.
- Real pen-test workflow order is respected (passive recon before active scans, listener exists before payload generators).

### Plan 1 — Foundation + nmap + Loot + Knowledge Framework
- Project scaffolding, config loader, validators, models (incl. loot/screenshot tables).
- ProxyConfig + redaction, egress logic, egress pre-flight check.
- nmap wrapper (build + parse) wired end-to-end.
- FastAPI: health, egress, engagements, hosts, scans (REST + WS).
- Loot CRUD endpoints + UI tab. Screenshot upload endpoint.
- Knowledge panel framework: markdown files in `pentk_web/knowledge/`, sidebar render component, glossary endpoint (skeleton, content fills in Plan 4).
- CLI (`pentk init`, `pentk serve`).
- Single-page web GUI: Dashboard, Engagements, Hosts, Run-nmap, Loot, Screenshots tabs.

End state: scan a lab box with nmap from phone, see live output, record creds and screenshots, all via Privado SOCKS5.

### Plan 2 — Web Enumeration Suite
Order within plan mirrors real recon flow:
1. **subfinder** (passive subdomain enum, always direct egress).
2. **whatweb** (tech fingerprint, Privado-capable via proxychains).
3. **ffuf** (path/file fuzz, native `-x` flag).
4. **gobuster** (`dir`/`vhost`/`dns` modes; `dns` forced to direct, others Privado-capable via `--proxy`).

Each tool gets its own form page. Findings flow into the same `finding` table. Knowledge markdown files for each tool added.

### Plan 3 — Exploitation Helpers
Order within plan: listener first, then payload generators (so user can catch what they generate).
1. **Reverse-shell one-liner generator** (pure Python, no subprocess).
2. **ncat-based listener manager** (start/stop/list, dedicated WebSocket, xterm.js client).
3. **msfvenom wrapper** (binary payload builder, output saved without exec bit, lhost validated to RFC1918/CGNAT/loopback).

### Plan 4 — Beginner Mode Polish + Content
With every tool now in place, polish lands once:
- Fill knowledge markdown content for every tool page.
- Glossary content (A–Z terms used in the UI).
- Per-result explainers keyed by `(service_name, port)` for nmap findings; `(status_code)` for ffuf; etc.
- "Next step" suggestions wired (nmap finds port 80 → button "Run web enum on this", etc.).
- Beginner Mode toggle behaviors (extra confirmations on loud/leaky ops, longer explainers, "why this default?" hints next to pre-filled values).
- Empty-state teaching copy on every page.

### Plan 5 — v2 Stretch (optional)
- Vuln scanning wrappers (nuclei, nikto).
- Online cred attacks (hydra) and offline hash cracking (hashcat) wrappers.
- Egress chaining (Privado → Tor; Privado → second SOCKS).
- AI assistant integration (explain-result, suggest-next via Anthropic SDK).
- Multi-region Privado endpoint dropdown.

Each plan must produce a passing test suite + a working manual-test scenario before declaring it done. Plan N+1 should not begin until Plan N's manual test is signed off.

---

## 9. Acceptance Checklist (for implementation completion)

- [ ] All v1 tool wrappers implemented and unit-tested.
- [ ] Egress check endpoint shows direct vs Privado IP correctly.
- [ ] Per-scan egress badge accurate; refusal-to-run when tunnel down works.
- [ ] Beginner Mode toggle visibly changes UI behavior.
- [ ] Knowledge panels render on every tool page; glossary accessible.
- [ ] Live scan tail works on phone over Tailscale (verified manually).
- [ ] Listener xterm receives + sends to a test reverse shell from a lab VM.
- [ ] Loot, screenshots, notes CRUD usable on mobile.
- [ ] Unit tests pass; coverage on validation + command construction = 100%.
- [ ] Manual test: full HTB-easy-style workflow completed via phone GUI only.
- [ ] No proxy creds appear in logs, DB, or UI command preview.
- [ ] Public-IP target triggers confirmation prompt.
- [ ] App refuses to launch scan with `egress=privado` if pre-flight failed.
