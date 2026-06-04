# InternetDB (free Shodan) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a free, no-key Shodan passive-intel tool (`internetdb`) that, given a public IP, returns Shodan's cached open ports, hostnames, CPEs, tags, and CVEs — and runs as auto-recon **stage 1** (no-touch recon first).

**Architecture:** Standard pentk wrapper (`build_command`/`parse_output`). No new binary — shells out to `curl https://internetdb.shodan.io/<ip>` (curl is already in the image and in `NATIVE_SOCKS_TOOLS`, so Tor egress works for free). Findings reuse existing kinds (`open_port`, `vulnerability`, `subdomain`, `web_technology`, `web_finding`) so they merge into the recon report and existing renderer with zero renderer changes.

**Tech Stack:** Python 3 (stdlib `ipaddress`, `json`), FastAPI registry, vanilla-JS frontend.

**Branch:** `feat/internetdb` off `main`.

---

### Task 0: Branch setup

- [ ] **Step 1: Create the branch**

```bash
cd "C:/Users/kreat/Pentest Toolkit/pentk"
git checkout main && git pull --ff-only
git checkout -b feat/internetdb
```

---

### Task 1: InternetDB wrapper (TDD)

**Files:**
- Create: `src/pentk_runner/tools/internetdb.py`
- Test: `tests/test_internetdb_wrapper.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_internetdb_wrapper.py`:

```python
import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.internetdb import InternetdbArgs, InternetdbWrapper


def test_build_command_public_ip_direct():
    cmd = InternetdbWrapper().build_command(
        InternetdbArgs(ip="1.1.1.1"), egress="direct", proxy=None)
    assert cmd == ["curl", "-s", "-m", "20", "https://internetdb.shodan.io/1.1.1.1"]


def test_build_command_privado_injects_socks():
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = InternetdbWrapper().build_command(
        InternetdbArgs(ip="8.8.8.8"), egress="privado", proxy=p)
    assert cmd[0] == "curl"
    i = cmd.index("--socks5-hostname")
    assert cmd[i + 1] == "127.0.0.1:9050"
    assert cmd[-1] == "https://internetdb.shodan.io/8.8.8.8"


def test_build_command_rejects_private_ip():
    with pytest.raises(ValueError):
        InternetdbWrapper().build_command(
            InternetdbArgs(ip="192.168.0.10"), egress="direct", proxy=None)


def test_build_command_rejects_loopback():
    with pytest.raises(ValueError):
        InternetdbWrapper().build_command(
            InternetdbArgs(ip="127.0.0.1"), egress="direct", proxy=None)


def test_build_command_rejects_non_ip():
    with pytest.raises(ValueError):
        InternetdbWrapper().build_command(
            InternetdbArgs(ip="example.com"), egress="direct", proxy=None)


def test_parse_output_extracts_all_kinds():
    body = (
        '{"ip":"1.1.1.1","ports":[80,443],"hostnames":["one.one.one.one"],'
        '"cpes":["cpe:/a:nginx:nginx"],"tags":["cdn"],"vulns":["CVE-2021-1234"]}'
    )
    findings = InternetdbWrapper().parse_output(body, "")
    kinds = [f.kind for f in findings]
    assert kinds.count("open_port") == 2
    assert kinds.count("vulnerability") == 1
    assert kinds.count("subdomain") == 1
    assert kinds.count("web_technology") == 1
    assert kinds.count("web_finding") == 1
    port = next(f for f in findings if f.kind == "open_port")
    assert port.data["port"] == 80
    assert port.data["source"] == "shodan"
    assert port.host_address == "1.1.1.1"
    vuln = next(f for f in findings if f.kind == "vulnerability")
    assert vuln.data["name"] == "CVE-2021-1234"


def test_parse_output_404_detail_body():
    body = '{"detail":"No information available for that IP."}'
    assert InternetdbWrapper().parse_output(body, "") == []


def test_parse_output_empty_and_junk():
    assert InternetdbWrapper().parse_output("", "") == []
    assert InternetdbWrapper().parse_output("not json", "") == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_internetdb_wrapper.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'pentk_runner.tools.internetdb'`

- [ ] **Step 3: Write the wrapper**

Create `src/pentk_runner/tools/internetdb.py`:

```python
"""InternetDB wrapper - free Shodan host intel (no API key).

Queries Shodan's free InternetDB endpoint (https://internetdb.shodan.io/<ip>)
for what Shodan already knows about a PUBLIC IP: open ports, hostnames, CPEs,
tags, and known CVEs. Passive - we query Shodan's cache, never the target.
Public IPs only; private/lab IPs return a 404 'detail' body (no findings).

No dedicated binary: shells out to curl (already in the image and in
NATIVE_SOCKS_TOOLS, so apply_egress gives us Tor for free on privado).
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_ENDPOINT = "https://internetdb.shodan.io"


@dataclass(frozen=True)
class InternetdbArgs:
    ip: str


class InternetdbWrapper:
    name = "internetdb"

    def build_command(self, args: InternetdbArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.ip, str):
            raise ValueError("internetdb ip must be a string")
        raw = args.ip.strip()
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError as e:
            raise ValueError(f"internetdb requires a valid IP address: {args.ip!r}") from e
        if not parsed.is_global:
            raise ValueError(
                "InternetDB only indexes public IPs - lab/private targets return nothing."
            )
        ip = str(parsed)  # canonical form
        # curl is in NATIVE_SOCKS_TOOLS -> apply_egress injects --socks5-hostname on privado.
        cmd: list[str] = ["curl", "-s", "-m", "20", f"{_ENDPOINT}/{ip}"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        body = raw_stdout.strip()
        if not body:
            return []
        try:
            o = json.loads(body)
        except json.JSONDecodeError:
            return []
        if not isinstance(o, dict) or "detail" in o:
            # 404 body: {"detail": "No information available for that IP."}
            return []
        ip = o.get("ip")
        findings: list[Finding] = []
        for port in o.get("ports", []) or []:
            if isinstance(port, int):
                findings.append(Finding(
                    kind="open_port",
                    data={"port": port, "protocol": "tcp", "service_name": "", "source": "shodan"},
                    host_address=ip,
                ))
        for cve in o.get("vulns", []) or []:
            if isinstance(cve, str):
                findings.append(Finding(
                    kind="vulnerability",
                    data={"name": cve, "severity": "unknown", "matched_at": ip, "source": "shodan"},
                    host_address=ip,
                ))
        for name in o.get("hostnames", []) or []:
            if isinstance(name, str):
                findings.append(Finding(kind="subdomain", data={"name": name}))
        for cpe in o.get("cpes", []) or []:
            if isinstance(cpe, str):
                findings.append(Finding(kind="web_technology", data={"plugin": cpe, "source": "shodan"}))
        tags = [t for t in (o.get("tags", []) or []) if isinstance(t, str)]
        if tags:
            findings.append(Finding(
                kind="web_finding",
                data={"message": "Shodan tags: " + ", ".join(tags)},
            ))
        return findings
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m pytest tests/test_internetdb_wrapper.py -q`
Expected: PASS (8 passed)

- [ ] **Step 5: Commit**

```bash
git add src/pentk_runner/tools/internetdb.py tests/test_internetdb_wrapper.py
git commit -m "feat(internetdb): wrapper for free Shodan passive intel"
```

---

### Task 2: Register internetdb in the API

**Files:**
- Modify: `src/pentk_api/routers/scans.py` (imports, `WRAPPERS`, `_ARGS_BUILDERS`)
- Modify: `src/pentk_api/schemas.py` (`ScanIn.tool` Literal)

- [ ] **Step 1: Add the import**

In `src/pentk_api/routers/scans.py`, after the line:
```python
from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper
```
add:
```python
from pentk_runner.tools.internetdb import InternetdbArgs, InternetdbWrapper
```

- [ ] **Step 2: Register in `WRAPPERS`**

In the `WRAPPERS` dict, after the `"gowitness": GowitnessWrapper(),` line add:
```python
    "internetdb": InternetdbWrapper(),
```

- [ ] **Step 3: Register in `_ARGS_BUILDERS`**

In the `_ARGS_BUILDERS` dict, after the `"gowitness": GowitnessArgs,` line add:
```python
    "internetdb": InternetdbArgs,
```

- [ ] **Step 4: Extend the `ScanIn.tool` Literal**

In `src/pentk_api/schemas.py`, change the `tool` field of `ScanIn` from:
```python
    tool: Literal["nmap", "ffuf", "gobuster", "whatweb", "subfinder", "revshell", "msfvenom", "listener", "searchsploit", "wafw00f", "httpx", "nikto", "nuclei", "gau", "gowitness"]
```
to (append `"internetdb"`):
```python
    tool: Literal["nmap", "ffuf", "gobuster", "whatweb", "subfinder", "revshell", "msfvenom", "listener", "searchsploit", "wafw00f", "httpx", "nikto", "nuclei", "gau", "gowitness", "internetdb"]
```

- [ ] **Step 5: Run the suite to verify nothing broke**

Run: `python -m pytest -q`
Expected: PASS (all existing tests + the 8 new ones).

- [ ] **Step 6: Commit**

```bash
git add src/pentk_api/routers/scans.py src/pentk_api/schemas.py
git commit -m "feat(internetdb): register tool in scan API"
```

---

### Task 3: doctor entry for curl

**Files:**
- Modify: `src/pentk_cli/main.py` (`_TOOLS`)

- [ ] **Step 1: Add the check**

In `src/pentk_cli/main.py`, inside the `_TOOLS` tuple, after the `gau` entry (the `_ToolCheck("gau", ...)` lines) add:
```python
    _ToolCheck("curl", False, "sudo apt install curl",
               "InternetDB passive intel (Shodan free API)"),
```

- [ ] **Step 2: Smoke-check doctor parses**

Run: `python -c "from pentk_cli.main import _TOOLS; print([t.name for t in _TOOLS if t.name=='curl'])"`
Expected: `['curl']`

- [ ] **Step 3: Commit**

```bash
git add src/pentk_cli/main.py
git commit -m "feat(internetdb): add curl to pentk doctor checks"
```

---

### Task 4: Dockerfile — no change needed (verify)

`curl` is already installed (see `Dockerfile` apt block: `curl \`). No edit required.

- [ ] **Step 1: Confirm curl is present in the Dockerfile**

Run: `grep -n "curl" Dockerfile`
Expected: at least one line inside the apt install block. No commit.

---

### Task 5: Frontend — tab, form, recon-stage checkbox (index.html)

**Files:**
- Modify: `src/pentk_web/static/index.html`

- [ ] **Step 1: Add the nav tab button**

After the line:
```html
    <button data-tab="gau" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">gau</button>
```
add:
```html
    <button data-tab="internetdb" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">InternetDB</button>
```

- [ ] **Step 2: Add the recon-stage checkbox as the FIRST stage**

In the `#recon-stages` fieldset's `<div class="grid grid-cols-2 gap-1">`, immediately before the line:
```html
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="subfinder" checked> subfinder (domains)</label>
```
add:
```html
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="internetdb" checked> InternetDB (public IP, no-touch)</label>
```

- [ ] **Step 3: Add the tool tab section**

Immediately after the gau section's closing `</section>` (the one that ends the `data-pane="gau"` block, right before `<!-- httpx -->`), add:

```html
    <!-- internetdb -->
    <section data-pane="internetdb" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">InternetDB <span class="text-sm font-normal text-slate-500">(free Shodan)</span></h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does InternetDB do?</summary>
        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Asks Shodan's free InternetDB API what it already knows about a <em>public</em> IP: open ports, hostnames, detected software (CPEs), tags, and known CVEs. Passive in the strongest sense — you query Shodan's cache, sending <em>zero</em> packets to the target. No API key needed.</p>
        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>The very first recon step on a real, internet-facing target — including your own perimeter. See what the internet already knows before you touch anything. Great for auditing your own exposure: enter your WAN IP and read back what Shodan has indexed about you.</p>
        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Ports = what Shodan last saw open. CVEs = vulnerabilities Shodan inferred from banners (confirm before trusting).</li>
          <li>Nothing returned = the IP isn't indexed, or it's private/lab (InternetDB only has public IPs).</li>
        </ul>
        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2"><p><span class="font-medium">Public:</span> <code>1.1.1.1</code> or <code>8.8.8.8</code> → ports + hostnames instantly. (Private IPs like <code>192.168.x.x</code> are rejected — Shodan doesn't index them.)</p></div>
        <p class="text-xs text-slate-500 mt-2">Note: over Tor, Shodan may block exit nodes. If a run returns nothing on Tor, switch Origin to Direct and retry.</p>
      </details>
      <form id="internetdb-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Public IP</span>
          <input name="ip" required placeholder="1.1.1.1" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">A single public IPv4/IPv6 address. Private/lab IPs are rejected.</span>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Tor / SOCKS5</option>
            <option value="direct">Direct</option>
          </select>
        </label>
        <div id="internetdb-cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Look up</button>
      </form>
      <div id="internetdb-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="internetdb-findings" class="hidden"></div>
      <details class="hidden" id="internetdb-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw JSON (advanced)</summary>
        <pre id="internetdb-output" class="term mt-2"></pre>
      </details>
    </section>
```

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(internetdb): GUI tab, teaching panel, recon-stage checkbox"
```

---

### Task 6: Frontend JS — wire form, renderer, recon stage 1 (app.js)

**Files:**
- Modify: `src/pentk_web/static/app.js`

- [ ] **Step 1: Add the findings renderer**

In `src/pentk_web/static/app.js`, immediately before the existing `function renderFfufFindings(findings, containerEl) {` line, add:

```javascript
// Render InternetDB findings (reused kinds) as a compact kind/detail table.
function renderInternetdbFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No Shodan data (private IP, or nothing indexed for it).</div>';
    return;
  }
  const detail = (f) => {
    const d = f.data || {};
    switch (f.kind) {
      case "open_port": return `port ${d.port}/tcp`;
      case "vulnerability": return d.name;
      case "subdomain": return d.name;
      case "web_technology": return d.plugin;
      case "web_finding": return d.message;
      default: return JSON.stringify(d);
    }
  };
  const rows = findings.map(f =>
    `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs">${escapeHtml(f.kind)}</td><td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(detail(f))}</td></tr>`
  ).join("");
  containerEl.innerHTML = `<table class="w-full text-sm"><tbody>${rows}</tbody></table>`;
}
```

- [ ] **Step 2: Wire the tool form**

In `src/pentk_web/static/app.js`, immediately after the `wireToolForm("gau", ...)` call block (find it by searching for `"gau", "gau-form"`), add:

```javascript
wireToolForm("internetdb", "internetdb-form", "internetdb-status", "internetdb-output", "internetdb-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "internetdb",
  egress: f.egress.value,
  args: { ip: f.ip.value.trim() },
}), {
  findingsContainerId: "internetdb-findings",
  findingsRenderer: renderInternetdbFindings,
  outputDetailsId: "internetdb-output-details",
});
```

- [ ] **Step 3: Add the public-IP helper**

In `src/pentk_web/static/app.js`, immediately after the `reconIsInternal` function (the block ending with its closing `}` near the `reconBuildWebUrls` comment), add:

```javascript
function reconIsPublicIp(t) { return reconIsIPv4(t) && !reconIsInternal(t); }
```

- [ ] **Step 4: Insert InternetDB as recon stage 1**

In `runReconChain`, immediately after the line `let totalPorts = 0, totalTechs = 0, totalPaths = 0, totalVulns = 0, totalExploits = 0;` and before the `// 1. subfinder` comment, add:

```javascript
  // 0. InternetDB - no-touch Shodan intel. Public IP only; runs first.
  if (on("internetdb")) {
    if (reconIsPublicIp(target)) {
      const row = addReconStageRow(`InternetDB · ${target}`);
      row.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "internetdb", egress, args: { ip: target } });
      row.done(res.status, res.findings, "internetdb"); collect(res.findings);
    } else {
      addReconNote("InternetDB skipped — needs a public IP (domain/lab targets aren't indexed).");
    }
  }
```

- [ ] **Step 5: Syntax-check the JS**

Run: `node --check src/pentk_web/static/app.js`
Expected: no output (exit 0). If `node` is unavailable, skip — it will be exercised in the browser smoke test.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(internetdb): wire GUI form + recon stage 1 (no-touch first)"
```

---

### Task 7: Deploy + verify on the media server

> Run these on the server (paste output back). The laptop only edits; the container is the runtime. App code is **baked** at build — must rebuild to pick up changes.

- [ ] **Step 1: Push the branch**

```bash
# laptop
git push -u origin feat/internetdb
```

- [ ] **Step 2: Build + run on the server**

```bash
# server
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/internetdb && git pull --ff-only
docker compose up -d --build
```

- [ ] **Step 3: In-container test suite + doctor**

```bash
docker compose exec pentk pentk test
docker compose exec pentk pentk doctor
```
Expected: suite green with **8 more tests than the last baseline (463 → 471)**; `doctor` shows `curl  OK`.

- [ ] **Step 4: GUI smoke test**

- Open the GUI → **InternetDB** tab → enter `1.1.1.1`, Origin **Direct** → **Look up** → findings table shows ports/hostnames; raw JSON visible under the details disclosure.
- Enter `192.168.0.1` → expect a 400 rejection ("public IPs only").
- **Auto-recon** tab → target = a public IP you own/are authorised to test (e.g. your WAN IP), Origin Direct → confirm the **InternetDB** stage runs **first** in the plan and its findings appear in the report card. Then try a domain target → confirm the "InternetDB skipped — needs a public IP" note appears and the chain continues.

- [ ] **Step 5: Update task tracker**

Mark task #33 complete once verified.

---

## Finishing

After verification, use the **superpowers:finishing-a-development-branch** skill to ff-merge `feat/internetdb` into `main`, push, and prune the branch. Then proceed to Plan 2 (`feat/sqlmap`), which will be written just-in-time.

## Self-review notes

- **Spec coverage:** InternetDB wrapper ✓ (Task 1), public-IP guard + 404 handling ✓ (Task 1 tests), reuse of existing finding kinds ✓ (no renderer change), auto-recon stage 1 default-on ✓ (Tasks 5–6), Tor caveat surfaced ✓ (teaching panel). doctor ✓ (Task 3).
- **No new finding-kind renderer needed** — `detailOf` in the recon report already handles `open_port`/`vulnerability`/`subdomain`/`web_technology`/`web_finding`.
- **Type consistency:** `InternetdbArgs(ip)` / `InternetdbWrapper` used identically across wrapper, tests, and registry; stage id `internetdb` matches the checkbox `data-stage="internetdb"` and the `on("internetdb")` guard.
