# Five Kali Tools + Configurable Auto-recon — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (or subagent-driven-development) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Add searchsploit, wafw00f, httpx, nikto, nuclei as first-class tools (wrapper + tab + teaching panel + tests), and turn Auto-recon into a configurable pipeline where the user checks which stages run (fixed logical order).

**Architecture:** Each tool follows the existing wrapper contract (`build_command`/`parse_output`) registered in `scans.py`, exposed as a GUI tab wired through the existing `wireToolForm` + `runScanAsync`. No backend orchestration change, no DB migration (findings store free-form `data_json`). Auto-recon gains a checkbox stage-list read by `runReconChain`.

**Tech Stack:** Python 3.11 wrappers, FastAPI, vanilla JS, Kali apt packages.

**Reference spec:** [`docs/superpowers/specs/2026-06-02-kali-tools-and-configurable-recon-design.md`](../specs/2026-06-02-kali-tools-and-configurable-recon-design.md).

**Branch:** `feat/kali-tools` (base = `main`).

**Verified Kali packages:** `exploitdb`→searchsploit, `wafw00f`, `httpx-toolkit`→httpx, `nikto`, `nuclei`.

**Testing note:** No venv on the dev laptop; pytest runs **in-container** via `pentk test` (Task 9). Per-task local gate = `py_compile` (Python) / `node --check` (JS). Write tests as you go; they run green at the end.

---

## Task 1: Dockerfile deps + nuclei templates + pentk doctor

**Files:**
- Modify: `Dockerfile` (apt list + nuclei template bake)
- Modify: `src/pentk_cli/main.py` (`_TOOLS`)

- [ ] **Step 1: Add the five packages to the apt install line**

In `Dockerfile`, find the core apt block (the `RUN apt-get update && apt-get install -y --no-install-recommends \` that lists `nmap ffuf gobuster …`). Add these to the list (alongside the existing tools, before the `&& if [ "$INSTALL_METASPLOIT" …` line):

```
        exploitdb \
        wafw00f \
        httpx-toolkit \
        nikto \
        nuclei \
```

- [ ] **Step 2: Bake nuclei templates after USER pentk**

In `Dockerfile`, find the `USER pentk` line. Immediately AFTER it (and after the existing `WORKDIR /home/pentk`), add:

```dockerfile
# Pre-download nuclei templates so the first scan isn't slow / network-gated.
RUN nuclei -update-templates || true
```

- [ ] **Step 3: Add the five to `pentk doctor` as optional checks**

In `src/pentk_cli/main.py`, find the `_TOOLS` tuple. Add these entries before the closing `)`:

```python
    _ToolCheck("searchsploit", False, "sudo apt install exploitdb",
               "offline exploit-DB search"),
    _ToolCheck("wafw00f", False, "sudo apt install wafw00f", "WAF detector"),
    _ToolCheck("httpx", False, "sudo apt install httpx-toolkit", "HTTP prober (ProjectDiscovery)"),
    _ToolCheck("nikto", False, "sudo apt install nikto", "web server scanner"),
    _ToolCheck("nuclei", False, "sudo apt install nuclei", "template-based vuln scanner"),
```

- [ ] **Step 4: Verify Python compiles**

Run: `python -m py_compile src/pentk_cli/main.py`
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add Dockerfile src/pentk_cli/main.py
git commit -m "build(docker): add searchsploit/wafw00f/httpx/nikto/nuclei + nuclei templates; doctor checks"
```

---

## Task 2: Extend the shared findings renderer for the new kinds

**Files:**
- Modify: `src/pentk_web/static/app.js` (the `reconRenderFindings` function's `detailOf`)

**Why:** All five new tabs reuse `reconRenderFindings` as their findings renderer (DRY). Teach its `detailOf` switch the new kinds first.

- [ ] **Step 1: Add the new cases to `detailOf`**

In `src/pentk_web/static/app.js`, find `function reconRenderFindings` → its inner `detailOf` `switch (f.kind)`. Add these cases before `default:`:

```javascript
      case "exploit_ref": return `${d.title} (EDB-${d.edb_id})`;
      case "waf": return d.detected ? `WAF: ${d.name}` : "no WAF detected";
      case "http_probe": return `${d.url} (${d.status ?? "?"}) ${d.title ?? ""}`.trim();
      case "web_finding": return d.message;
      case "vulnerability": return `[${d.severity}] ${d.name} — ${d.matched_at ?? ""}`.trim();
```

- [ ] **Step 2: Verify JS parses**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0.

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): render exploit_ref/waf/http_probe/web_finding/vulnerability findings"
```

---

## Task 3: searchsploit (offline exploit search)

**Files:**
- Create: `src/pentk_runner/tools/searchsploit.py`
- Modify: `src/pentk_api/routers/scans.py` (imports, WRAPPERS, _ARGS_BUILDERS)
- Modify: `src/pentk_api/schemas.py` (ScanIn.tool Literal)
- Create: `tests/test_searchsploit_wrapper.py`
- Modify: `src/pentk_web/static/index.html` (nav + section)
- Modify: `src/pentk_web/static/app.js` (wireToolForm)

- [ ] **Step 1: Create the wrapper**

Create `src/pentk_runner/tools/searchsploit.py`:

```python
"""searchsploit wrapper - offline Exploit-DB search. Always direct (no network)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_BAD_CHARS = set("\x00\n\r\t;&|`$<>\"'\\")
_MAX_QUERY_LEN = 256


@dataclass(frozen=True)
class SearchsploitArgs:
    query: str


class SearchsploitWrapper:
    name = "searchsploit"

    def build_command(self, args: SearchsploitArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        q = args.query
        if not isinstance(q, str) or not q.strip():
            raise ValueError("searchsploit query must be a non-empty string")
        if len(q) > _MAX_QUERY_LEN:
            raise ValueError(f"searchsploit query too long (>{_MAX_QUERY_LEN})")
        if any(c in _BAD_CHARS for c in q):
            raise ValueError(f"searchsploit query contains invalid characters: {q!r}")
        # --json: machine output. -- terminates options so a query starting with
        # '-' can't be read as a flag. Always direct (offline DB, no egress).
        cmd = ["searchsploit", "--json", "--", *q.split()]
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        try:
            data = json.loads(raw_stdout)
        except json.JSONDecodeError:
            return []
        results = data.get("RESULTS_EXPLOIT")
        if not isinstance(results, list):
            return []
        findings: list[Finding] = []
        for e in results:
            if not isinstance(e, dict):
                continue
            findings.append(Finding(
                kind="exploit_ref",
                data={
                    "title": e.get("Title"),
                    "edb_id": e.get("EDB-ID"),
                    "path": e.get("Path"),
                },
            ))
        return findings
```

- [ ] **Step 2: Register in scans.py**

In `src/pentk_api/routers/scans.py`, add the import near the other tool imports:

```python
from pentk_runner.tools.searchsploit import SearchsploitArgs, SearchsploitWrapper
```

Add to the `WRAPPERS` dict:

```python
    "searchsploit": SearchsploitWrapper(),
```

Add to the `_ARGS_BUILDERS` dict:

```python
    "searchsploit": SearchsploitArgs,
```

- [ ] **Step 3: Add to ScanIn.tool Literal**

In `src/pentk_api/schemas.py`, change the `ScanIn.tool` line to include the new tool:

```python
    tool: Literal["nmap", "ffuf", "gobuster", "whatweb", "subfinder", "revshell", "msfvenom", "listener", "searchsploit"]
```

- [ ] **Step 4: Write the wrapper test**

Create `tests/test_searchsploit_wrapper.py`:

```python
import pytest

from pentk_runner.tools.searchsploit import SearchsploitArgs, SearchsploitWrapper


def test_build_command_basic():
    cmd = SearchsploitWrapper().build_command(
        SearchsploitArgs(query="OpenSSH 9.1"), egress="direct", proxy=None)
    assert cmd[:3] == ["searchsploit", "--json", "--"]
    assert "OpenSSH" in cmd and "9.1" in cmd


def test_build_command_forces_direct_even_when_privado():
    # No proxychains wrapping — searchsploit is offline.
    cmd = SearchsploitWrapper().build_command(
        SearchsploitArgs(query="apache"), egress="privado", proxy=None)
    assert cmd[0] == "searchsploit"


@pytest.mark.parametrize("bad", ["", "   ", "a; rm -rf /", "x`whoami`", "a|b"])
def test_build_command_rejects_bad_query(bad):
    with pytest.raises(ValueError):
        SearchsploitWrapper().build_command(
            SearchsploitArgs(query=bad), egress="direct", proxy=None)


def test_parse_output_extracts_exploits():
    raw = (
        '{"RESULTS_EXPLOIT": ['
        '{"Title": "OpenSSH 9.1 RCE", "EDB-ID": "51234", "Path": "/x/51234.py"},'
        '{"Title": "OpenSSH DoS", "EDB-ID": "40888", "Path": "/x/40888.txt"}'
        ']}'
    )
    findings = SearchsploitWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert findings[0].kind == "exploit_ref"
    assert findings[0].data["edb_id"] == "51234"
    assert findings[0].data["title"] == "OpenSSH 9.1 RCE"


def test_parse_output_handles_empty_and_garbage():
    assert SearchsploitWrapper().parse_output("", "") == []
    assert SearchsploitWrapper().parse_output("not json", "") == []
    assert SearchsploitWrapper().parse_output('{"x": 1}', "") == []
```

- [ ] **Step 5: Add the nav button + section to index.html**

In `src/pentk_web/static/index.html`, find the nav button for gobuster:
```html
    <button data-tab="gobuster" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run gobuster</button>
```
Add AFTER it:
```html
    <button data-tab="searchsploit" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">searchsploit</button>
```

Then find the closing `</section>` of the gobuster pane (the `<section data-pane="gobuster" …>` block; it ends just before `<!-- Run whatweb -->`). Insert this new section immediately before `<!-- Run whatweb -->`:

```html
    <!-- searchsploit -->
    <section data-pane="searchsploit" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">searchsploit</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does searchsploit do?</summary>
        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Searches a local copy of the Exploit-DB for known exploits matching a product/version string. Fully offline — no traffic leaves your machine.</p>
        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>After nmap or whatweb gives you a service and version (e.g. <code>OpenSSH 9.1</code>, <code>Apache 2.4.49</code>). Paste that here to see if public exploits exist — the bridge from recon to exploitation.</p>
        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Each row is one Exploit-DB entry: a title and its EDB-ID.</li>
          <li>The EDB-ID maps to <code>https://www.exploit-db.com/exploits/&lt;id&gt;</code> and to a local file under <code>/usr/share/exploitdb</code>.</li>
          <li>No rows = nothing in the DB for that string. Try a looser query (drop the version, or just the product).</li>
        </ul>
        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Try:</span> query <code>Apache 2.4.49</code> — returns the path-traversal/RCE entries for that version.</p>
        </div>
      </details>
      <form id="searchsploit-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Search query (product + version)</span>
          <input name="query" required placeholder="OpenSSH 9.1" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">e.g. "Apache 2.4.49" or just "wordpress". Offline — no scan traffic.</span>
        </label>
        <div id="searchsploit-cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Search</button>
      </form>
      <div id="searchsploit-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="searchsploit-findings" class="hidden"></div>
      <details class="hidden" id="searchsploit-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw searchsploit JSON (advanced)</summary>
        <pre id="searchsploit-output" class="term mt-2"></pre>
      </details>
    </section>
```

- [ ] **Step 6: Wire the form in app.js**

In `src/pentk_web/static/app.js`, find the `wireToolForm("subfinder", …)` call. Add AFTER it:

```javascript
wireToolForm("searchsploit", "searchsploit-form", "searchsploit-status", "searchsploit-output", "searchsploit-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "searchsploit",
  egress: "direct",
  args: { query: f.query.value.trim() },
}), {
  findingsContainerId: "searchsploit-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "searchsploit-output-details",
});
```

- [ ] **Step 7: Verify**

Run: `python -m py_compile src/pentk_runner/tools/searchsploit.py src/pentk_api/routers/scans.py src/pentk_api/schemas.py tests/test_searchsploit_wrapper.py`
Then: `node --check src/pentk_web/static/app.js`
Expected: both exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/pentk_runner/tools/searchsploit.py src/pentk_api/routers/scans.py src/pentk_api/schemas.py tests/test_searchsploit_wrapper.py src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(tools): searchsploit wrapper + tab (offline exploit-DB search)"
```

---

## Task 4: wafw00f (WAF detector)

**Files:**
- Create: `src/pentk_runner/tools/wafw00f.py`
- Modify: `src/pentk_api/routers/scans.py`, `src/pentk_api/schemas.py`
- Create: `tests/test_wafw00f_wrapper.py`
- Modify: `src/pentk_web/static/index.html`, `src/pentk_web/static/app.js`

- [ ] **Step 1: Create the wrapper**

Create `src/pentk_runner/tools/wafw00f.py`:

```python
"""wafw00f wrapper - detect whether a WAF sits in front of a web app."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_BEHIND_RE = re.compile(r"is behind\s+(?P<name>.+?)(?:\s+WAF)?\.?\s*$")
_NONE_RE = re.compile(r"No WAF detected", re.IGNORECASE)


@dataclass(frozen=True)
class Wafw00fArgs:
    target_url: str


class Wafw00fWrapper:
    name = "wafw00f"

    def build_command(self, args: Wafw00fArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        cmd = ["wafw00f", "-a", url]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        for raw_line in raw_stdout.splitlines():
            line = _ANSI_RE.sub("", raw_line).strip()
            m = _BEHIND_RE.search(line)
            if m:
                return [Finding(kind="waf", data={"detected": True, "name": m.group("name").strip()})]
            if _NONE_RE.search(line):
                return [Finding(kind="waf", data={"detected": False, "name": None})]
        return [Finding(kind="waf", data={"detected": False, "name": None})]
```

- [ ] **Step 2: Register in scans.py**

Add import: `from pentk_runner.tools.wafw00f import Wafw00fArgs, Wafw00fWrapper`
Add to `WRAPPERS`: `"wafw00f": Wafw00fWrapper(),`
Add to `_ARGS_BUILDERS`: `"wafw00f": Wafw00fArgs,`

- [ ] **Step 3: Add to ScanIn.tool Literal**

Append `, "wafw00f"` inside the `ScanIn.tool` Literal list in `src/pentk_api/schemas.py`.

- [ ] **Step 4: Write the wrapper test**

Create `tests/test_wafw00f_wrapper.py`:

```python
import pytest

from pentk_runner.tools.wafw00f import Wafw00fArgs, Wafw00fWrapper


def test_build_command_basic():
    cmd = Wafw00fWrapper().build_command(
        Wafw00fArgs(target_url="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd == ["wafw00f", "-a", "http://10.0.0.5"]


def test_build_command_rejects_bad_url():
    with pytest.raises(ValueError):
        Wafw00fWrapper().build_command(
            Wafw00fArgs(target_url="ftp://x"), egress="direct", proxy=None)


def test_parse_output_detects_waf():
    raw = "[+] The site http://x is behind Cloudflare (Cloudflare Inc.) WAF.\n"
    findings = Wafw00fWrapper().parse_output(raw, "")
    assert len(findings) == 1
    assert findings[0].kind == "waf"
    assert findings[0].data["detected"] is True
    assert "Cloudflare" in findings[0].data["name"]


def test_parse_output_no_waf():
    raw = "[-] No WAF detected by the generic detection\n"
    findings = Wafw00fWrapper().parse_output(raw, "")
    assert findings[0].data["detected"] is False


def test_parse_output_empty_means_no_waf():
    assert Wafw00fWrapper().parse_output("", "") == []
```

- [ ] **Step 5: nav + section in index.html**

After the whatweb nav button (`data-tab="whatweb"`), add:
```html
    <button data-tab="wafw00f" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">wafw00f</button>
```
Insert this section immediately before `<!-- Run subfinder -->`:
```html
    <!-- wafw00f -->
    <section data-pane="wafw00f" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">wafw00f</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does wafw00f do?</summary>
        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Sends a few crafted requests to a web app and fingerprints whether a Web Application Firewall (Cloudflare, AWS WAF, ModSecurity, etc.) sits in front of it.</p>
        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Before fuzzing (ffuf/gobuster) or vuln scanning. If a WAF is present, blocked or odd results make sense — and you know to slow down or change approach.</p>
        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li><strong>WAF: &lt;name&gt;</strong> — that product was detected in front of the site.</li>
          <li><strong>no WAF detected</strong> — none of wafw00f's signatures matched (doesn't prove there's none).</li>
        </ul>
        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> <code>http://dvwa</code> (the lab) → expect "no WAF detected".</p>
          <p><span class="font-medium">Public:</span> <code>https://www.cloudflare.com</code> → expect Cloudflare.</p>
        </div>
      </details>
      <form id="wafw00f-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Target URL</span>
          <input name="target_url" required placeholder="http://10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Full URL of the site to fingerprint.</span>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Tor / SOCKS5</option>
            <option value="direct">Direct</option>
          </select>
        </label>
        <div id="wafw00f-cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run wafw00f</button>
      </form>
      <div id="wafw00f-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="wafw00f-findings" class="hidden"></div>
      <details class="hidden" id="wafw00f-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw wafw00f output (advanced)</summary>
        <pre id="wafw00f-output" class="term mt-2"></pre>
      </details>
    </section>
```

- [ ] **Step 6: Wire in app.js** (after the searchsploit wireToolForm call):

```javascript
wireToolForm("wafw00f", "wafw00f-form", "wafw00f-status", "wafw00f-output", "wafw00f-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "wafw00f",
  egress: f.egress.value,
  args: { target_url: f.target_url.value.trim() },
}), {
  findingsContainerId: "wafw00f-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "wafw00f-output-details",
});
```

- [ ] **Step 7: Verify** — `python -m py_compile` the new wrapper + scans.py + schemas.py + test; `node --check app.js`. Both exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/pentk_runner/tools/wafw00f.py src/pentk_api/routers/scans.py src/pentk_api/schemas.py tests/test_wafw00f_wrapper.py src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(tools): wafw00f wrapper + tab (WAF detection)"
```

---

## Task 5: httpx (HTTP prober)

**Files:** create `src/pentk_runner/tools/httpx_tool.py`; modify scans.py, schemas.py; create `tests/test_httpx_wrapper.py`; modify index.html, app.js.

> Note: module named `httpx_tool.py` (NOT `httpx.py`) to avoid shadowing the `httpx` PyPI library the app imports elsewhere.

- [ ] **Step 1: Create the wrapper**

Create `src/pentk_runner/tools/httpx_tool.py`:

```python
"""httpx (ProjectDiscovery) wrapper - probe a URL/host for liveness + metadata."""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding


@dataclass(frozen=True)
class HttpxArgs:
    target: str


class HttpxWrapper:
    name = "httpx"

    def build_command(self, args: HttpxArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.target, str) or not args.target.strip():
            raise ValueError("httpx target must be a non-empty string")
        # Accept a bare host or a URL; validate the host part.
        host = urlparse(args.target).hostname or args.target
        validate_target_address(host)
        cmd = [
            "httpx", "-u", args.target, "-json", "-silent", "-no-color",
            "-status-code", "-title", "-tech-detect", "-web-server",
        ]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(o, dict):
                continue
            tech = o.get("tech")
            findings.append(Finding(
                kind="http_probe",
                data={
                    "url": o.get("url"),
                    "status": o.get("status_code"),
                    "title": o.get("title"),
                    "webserver": o.get("webserver"),
                    "tech": ",".join(tech) if isinstance(tech, list) else None,
                },
            ))
        return findings
```

- [ ] **Step 2: Register** — in scans.py: `from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper`; `"httpx": HttpxWrapper(),` in WRAPPERS; `"httpx": HttpxArgs,` in _ARGS_BUILDERS.

- [ ] **Step 3: ScanIn Literal** — append `, "httpx"`.

- [ ] **Step 4: Test** — create `tests/test_httpx_wrapper.py`:

```python
import pytest

from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper


def test_build_command_basic():
    cmd = HttpxWrapper().build_command(
        HttpxArgs(target="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd[0] == "httpx"
    assert "-u" in cmd and "http://10.0.0.5" in cmd
    assert "-json" in cmd


def test_build_command_rejects_empty():
    with pytest.raises(ValueError):
        HttpxWrapper().build_command(HttpxArgs(target="  "), egress="direct", proxy=None)


def test_parse_output_jsonl():
    raw = (
        '{"url": "http://10.0.0.5", "status_code": 200, "title": "Home", '
        '"webserver": "nginx", "tech": ["PHP", "nginx"]}\n'
        'garbage line\n'
        '{"url": "http://10.0.0.5/admin", "status_code": 403}\n'
    )
    findings = HttpxWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert findings[0].kind == "http_probe"
    assert findings[0].data["status"] == 200
    assert findings[0].data["tech"] == "PHP,nginx"
    assert findings[1].data["url"] == "http://10.0.0.5/admin"


def test_parse_output_empty():
    assert HttpxWrapper().parse_output("", "") == []
```

- [ ] **Step 5: nav + section** — after the subfinder nav button add `<button data-tab="httpx" …>httpx</button>`; insert an `httpx` section before `<!-- Generate revshell -->` mirroring the wafw00f section but with: title "httpx", teaching panel (what: probes a URL/host for status/title/tech/server; when: triage which hosts/subdomains are alive after subfinder; reading: one row per live URL with status + title; try: `http://dvwa`), form id `httpx-form` with a `target` text input (placeholder `http://10.0.0.5` or `example.com`) + origin select, plus `httpx-status`/`httpx-findings`/`httpx-output`/`httpx-output-details`/`httpx-cmd-preview` ids.

Concretely insert:

```html
    <!-- httpx -->
    <section data-pane="httpx" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">httpx</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does httpx do?</summary>
        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Probes a URL or host over HTTP/HTTPS and reports whether it's alive plus its status code, page title, web server, and detected technologies.</p>
        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Right after subfinder, to triage which of many discovered hosts actually serve a web app worth looking at.</p>
        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>One row per probed URL: status code, title, and any fingerprinted tech.</li>
          <li>No rows = nothing answered on HTTP/HTTPS at that target.</li>
        </ul>
        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2"><p><span class="font-medium">Local:</span> <code>http://dvwa</code> → 200/302 with a title.</p></div>
      </details>
      <form id="httpx-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Target (URL or host)</span>
          <input name="target" required placeholder="http://10.0.0.5  or  example.com" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">A single URL or hostname to probe.</span>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Tor / SOCKS5</option>
            <option value="direct">Direct</option>
          </select>
        </label>
        <div id="httpx-cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run httpx</button>
      </form>
      <div id="httpx-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="httpx-findings" class="hidden"></div>
      <details class="hidden" id="httpx-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw httpx JSON (advanced)</summary>
        <pre id="httpx-output" class="term mt-2"></pre>
      </details>
    </section>
```

- [ ] **Step 6: Wire in app.js** (after wafw00f call):

```javascript
wireToolForm("httpx", "httpx-form", "httpx-status", "httpx-output", "httpx-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "httpx",
  egress: f.egress.value,
  args: { target: f.target.value.trim() },
}), {
  findingsContainerId: "httpx-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "httpx-output-details",
});
```

- [ ] **Step 7: Verify** — py_compile (httpx_tool.py, scans.py, schemas.py, test) + node --check app.js. Exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/pentk_runner/tools/httpx_tool.py src/pentk_api/routers/scans.py src/pentk_api/schemas.py tests/test_httpx_wrapper.py src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(tools): httpx wrapper + tab (HTTP probe/triage)"
```

---

## Task 6: nikto (web server scanner)

**Files:** create `src/pentk_runner/tools/nikto.py`; modify scans.py, schemas.py; create `tests/test_nikto_wrapper.py`; modify index.html, app.js.

- [ ] **Step 1: Create the wrapper**

Create `src/pentk_runner/tools/nikto.py`:

```python
"""nikto wrapper - web server misconfiguration / dangerous-file scanner."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


@dataclass(frozen=True)
class NiktoArgs:
    target_url: str


class NiktoWrapper:
    name = "nikto"

    def build_command(self, args: NiktoArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        cmd = ["nikto", "-h", url, "-nointeractive", "-ask", "no"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for raw_line in raw_stdout.splitlines():
            line = _ANSI_RE.sub("", raw_line).strip()
            if line.startswith("+ ") and len(line) > 2:
                msg = line[2:].strip()
                # Skip nikto's housekeeping lines.
                if msg.lower().startswith(("target ip", "target hostname", "target port",
                                           "start time", "end time", "server:", "0 host")):
                    continue
                findings.append(Finding(kind="web_finding", data={"message": msg}))
        return findings
```

- [ ] **Step 2: Register** — import `from pentk_runner.tools.nikto import NiktoArgs, NiktoWrapper`; `"nikto": NiktoWrapper(),`; `"nikto": NiktoArgs,`.

- [ ] **Step 3: ScanIn Literal** — append `, "nikto"`.

- [ ] **Step 4: Test** — create `tests/test_nikto_wrapper.py`:

```python
import pytest

from pentk_runner.tools.nikto import NiktoArgs, NiktoWrapper


def test_build_command_basic():
    cmd = NiktoWrapper().build_command(
        NiktoArgs(target_url="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd[:3] == ["nikto", "-h", "http://10.0.0.5"]
    assert "-nointeractive" in cmd


def test_build_command_privado_wraps_proxychains():
    from pentk_core.proxy import ProxyConfig
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = NiktoWrapper().build_command(
        NiktoArgs(target_url="http://10.0.0.5"), egress="privado", proxy=p)
    assert cmd[0] == "proxychains4"


def test_parse_output_extracts_plus_lines():
    raw = (
        "- Nikto v2.5.0\n"
        "+ Target IP: 10.0.0.5\n"
        "+ Server: Apache/2.4.49\n"
        "+ /admin/: Admin login page identified.\n"
        "+ OSVDB-3268: /icons/: Directory indexing found.\n"
    )
    findings = NiktoWrapper().parse_output(raw, "")
    msgs = [f.data["message"] for f in findings]
    assert "/admin/: Admin login page identified." in msgs
    assert any("Directory indexing" in m for m in msgs)
    # Housekeeping lines filtered:
    assert all("Target IP" not in m for m in msgs)
    assert all(f.kind == "web_finding" for f in findings)


def test_parse_output_empty():
    assert NiktoWrapper().parse_output("", "") == []
```

- [ ] **Step 5: nav + section** — after the httpx nav button add `<button data-tab="nikto" …>nikto</button>`; insert a `nikto` section before `<!-- Generate revshell -->` (after the httpx section), title "nikto", teaching panel (what: scans a web server for known dangerous files, outdated software, and misconfigurations; when: after nmap/whatweb confirm a web port — deeper than whatweb; reading: each "+" line is one finding, OSVDB/CVE refs included; try: `http://dvwa` Direct — expect several findings; note: loud + slow, not stealthy), form id `nikto-form` with `target_url` + origin select, ids `nikto-status/findings/output/output-details/cmd-preview`:

```html
    <!-- nikto -->
    <section data-pane="nikto" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">nikto</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does nikto do?</summary>
        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Scans a web server for thousands of known issues: dangerous files, outdated software, default pages, and risky configuration.</p>
        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>After nmap/whatweb confirm an HTTP port. It's a deeper, noisier pass than whatweb. Loud — not stealthy; expect the target's logs to light up.</p>
        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Each row is one finding nikto flagged, often with an OSVDB/CVE reference.</li>
          <li>Triage by severity yourself — nikto reports lots, not all of it critical.</li>
        </ul>
        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2"><p><span class="font-medium">Local:</span> <code>http://dvwa</code>, Origin Direct → several findings about headers + files.</p></div>
      </details>
      <form id="nikto-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Target URL</span>
          <input name="target_url" required placeholder="http://10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Full URL. Loud scan — own/authorized targets only.</span>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Tor / SOCKS5 (slow)</option>
            <option value="direct">Direct</option>
          </select>
        </label>
        <div id="nikto-cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run nikto</button>
      </form>
      <div id="nikto-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="nikto-findings" class="hidden"></div>
      <details class="hidden" id="nikto-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw nikto output (advanced)</summary>
        <pre id="nikto-output" class="term mt-2"></pre>
      </details>
    </section>
```

- [ ] **Step 6: Wire in app.js** (after httpx call):

```javascript
wireToolForm("nikto", "nikto-form", "nikto-status", "nikto-output", "nikto-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "nikto",
  egress: f.egress.value,
  args: { target_url: f.target_url.value.trim() },
}), {
  findingsContainerId: "nikto-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "nikto-output-details",
});
```

- [ ] **Step 7: Verify** — py_compile + node --check. Exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/pentk_runner/tools/nikto.py src/pentk_api/routers/scans.py src/pentk_api/schemas.py tests/test_nikto_wrapper.py src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(tools): nikto wrapper + tab (web server scan)"
```

---

## Task 7: nuclei (template vuln scanner)

**Files:** create `src/pentk_runner/tools/nuclei.py`; modify scans.py, schemas.py; create `tests/test_nuclei_wrapper.py`; modify index.html, app.js.

- [ ] **Step 1: Create the wrapper**

Create `src/pentk_runner/tools/nuclei.py`:

```python
"""nuclei wrapper - template-based vulnerability scanner."""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


@dataclass(frozen=True)
class NucleiArgs:
    target: str
    severity: str = "medium,high,critical"


class NucleiWrapper:
    name = "nuclei"

    def build_command(self, args: NucleiArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        parts = [s.strip() for s in args.severity.split(",") if s.strip()]
        if not parts or any(p not in _VALID_SEVERITIES for p in parts):
            raise ValueError(f"invalid severity {args.severity!r}; allowed: {sorted(_VALID_SEVERITIES)}")
        severity = ",".join(parts)
        cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-no-color", "-severity", severity]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(o, dict):
                continue
            info = o.get("info") or {}
            findings.append(Finding(
                kind="vulnerability",
                data={
                    "template_id": o.get("template-id"),
                    "severity": info.get("severity") if isinstance(info, dict) else None,
                    "name": info.get("name") if isinstance(info, dict) else None,
                    "matched_at": o.get("matched-at") or o.get("host"),
                },
            ))
        return findings
```

- [ ] **Step 2: Register** — import `from pentk_runner.tools.nuclei import NucleiArgs, NucleiWrapper`; `"nuclei": NucleiWrapper(),`; `"nuclei": NucleiArgs,`.

- [ ] **Step 3: ScanIn Literal** — append `, "nuclei"`.

- [ ] **Step 4: Test** — create `tests/test_nuclei_wrapper.py`:

```python
import pytest

from pentk_runner.tools.nuclei import NucleiArgs, NucleiWrapper


def test_build_command_default_severity():
    cmd = NucleiWrapper().build_command(
        NucleiArgs(target="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd[0] == "nuclei"
    assert "-jsonl" in cmd
    idx = cmd.index("-severity")
    assert cmd[idx + 1] == "medium,high,critical"


def test_build_command_rejects_bad_severity():
    with pytest.raises(ValueError):
        NucleiWrapper().build_command(
            NucleiArgs(target="http://10.0.0.5", severity="spicy"), egress="direct", proxy=None)


def test_build_command_custom_severity():
    cmd = NucleiWrapper().build_command(
        NucleiArgs(target="http://10.0.0.5", severity="high,critical"), egress="direct", proxy=None)
    assert cmd[cmd.index("-severity") + 1] == "high,critical"


def test_parse_output_jsonl():
    raw = (
        '{"template-id": "tech-detect", "info": {"severity": "info", "name": "Tech"}, "matched-at": "http://10.0.0.5"}\n'
        'noise\n'
        '{"template-id": "CVE-2021-1234", "info": {"severity": "high", "name": "Bad RCE"}, "host": "10.0.0.5"}\n'
    )
    findings = NucleiWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert findings[1].kind == "vulnerability"
    assert findings[1].data["template_id"] == "CVE-2021-1234"
    assert findings[1].data["severity"] == "high"
    assert findings[1].data["matched_at"] == "10.0.0.5"


def test_parse_output_empty():
    assert NucleiWrapper().parse_output("", "") == []
```

- [ ] **Step 5: nav + section** — after the nikto nav button add `<button data-tab="nuclei" …>nuclei</button>`; insert a `nuclei` section before `<!-- Generate revshell -->` (after nikto), with a **severity select** plus origin select:

```html
    <!-- nuclei -->
    <section data-pane="nuclei" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">nuclei</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does nuclei do?</summary>
        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Runs a large community library of vulnerability "templates" against a target and reports which ones match — CVEs, misconfigurations, exposed panels, default creds, and more.</p>
        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>After you know a web app is up (whatweb/httpx). It's the closest thing here to an automated vuln scanner. Loud + slow; tune severity to keep the noise down.</p>
        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Each row: <code>[severity] template-name — where it matched</code>.</li>
          <li>Start with high/critical. Lots of info/low findings are normal and mostly harmless.</li>
        </ul>
        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2"><p><span class="font-medium">Local:</span> <code>http://dvwa</code>, severity "Medium+", Direct.</p></div>
      </details>
      <form id="nuclei-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Target URL</span>
          <input name="target" required placeholder="http://10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Full URL. Loud scan — own/authorized targets only.</span>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Severity</span>
          <select name="severity" class="block border rounded px-2 py-1 w-full">
            <option value="medium,high,critical" selected>Medium+ (recommended)</option>
            <option value="high,critical">High + Critical only</option>
            <option value="info,low,medium,high,critical">All severities (noisy)</option>
          </select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Tor / SOCKS5 (slow)</option>
            <option value="direct">Direct</option>
          </select>
        </label>
        <div id="nuclei-cmd-preview" class="hidden bg-slate-900 text-slate-100 font-mono text-xs p-2 rounded"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run nuclei</button>
      </form>
      <div id="nuclei-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="nuclei-findings" class="hidden"></div>
      <details class="hidden" id="nuclei-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw nuclei JSONL (advanced)</summary>
        <pre id="nuclei-output" class="term mt-2"></pre>
      </details>
    </section>
```

- [ ] **Step 6: Wire in app.js** (after nikto call):

```javascript
wireToolForm("nuclei", "nuclei-form", "nuclei-status", "nuclei-output", "nuclei-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "nuclei",
  egress: f.egress.value,
  args: { target: f.target.value.trim(), severity: f.severity.value },
}), {
  findingsContainerId: "nuclei-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "nuclei-output-details",
});
```

- [ ] **Step 7: Verify** — py_compile + node --check. Exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/pentk_runner/tools/nuclei.py src/pentk_api/routers/scans.py src/pentk_api/schemas.py tests/test_nuclei_wrapper.py src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(tools): nuclei wrapper + tab (template vuln scan)"
```

---

## Task 8: Configurable auto-recon pipeline

**Files:**
- Modify: `src/pentk_web/static/index.html` (recon form — add stage checklist)
- Modify: `src/pentk_web/static/app.js` (`runReconChain` + submit handler)

- [ ] **Step 1: Add the stage checklist to the recon form**

In `src/pentk_web/static/index.html`, find the recon form's Origin `<label>` (inside `#recon-form`, the `select name="egress"` block). Immediately AFTER that `</label>` and BEFORE `<div id="recon-warning"`, insert:

```html
        <fieldset class="block text-sm border rounded p-2">
          <legend class="font-medium px-1">Stages to run</legend>
          <div class="grid grid-cols-2 gap-1">
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="subfinder" checked> subfinder (domains)</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="searchsploit" checked> searchsploit</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="wafw00f" checked> wafw00f</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="whatweb" checked> whatweb</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="httpx"> httpx</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="ffuf" checked> ffuf</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="gobuster" checked> gobuster</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="nikto"> nikto (slow)</label>
            <label class="flex items-center gap-2"><input type="checkbox" data-stage="nuclei"> nuclei (slow)</label>
          </div>
          <span class="text-xs text-slate-500 block mt-1">nmap always runs. Stages run in a fixed logical order regardless of checks.</span>
        </fieldset>
```

- [ ] **Step 2: Replace `runReconChain` to honor the stage set**

In `src/pentk_web/static/app.js`, replace the entire `async function runReconChain({ target, ports, timing, egress, eid }) { … }` with this version (adds a `stages` Set param + the new stages):

```javascript
async function runReconChain({ target, ports, timing, egress, eid, stages }) {
  $("#recon-plan").innerHTML = "";
  $("#recon-summary").textContent = "";
  const on = (s) => stages.has(s);
  let totalPorts = 0, totalTechs = 0, totalPaths = 0, totalVulns = 0, totalExploits = 0;

  // 1. subfinder — domains only, always direct.
  if (on("subfinder") && reconIsDomain(target)) {
    const row = addReconStageRow(`subfinder · ${target}`);
    row.start();
    const res = await runScanAsync({ engagement_id: eid, tool: "subfinder", egress: "direct", args: { domain: target } });
    row.done(res.status, res.findings, "subfinder");
  }

  // 2. nmap (always).
  const nmapRow = addReconStageRow(`nmap · ${ports || "top 1000"}`);
  nmapRow.start();
  const nmap = await runScanAsync({ engagement_id: eid, tool: "nmap", egress, args: { target, ports: ports || null, timing } });
  nmapRow.done(nmap.status, nmap.findings, "nmap");
  totalPorts = nmap.findings.filter(f => f.kind === "open_port").length;

  // 3. searchsploit — per unique service+version from nmap (offline, direct).
  if (on("searchsploit")) {
    const queries = [];
    const seen = new Set();
    for (const f of nmap.findings) {
      if (f.kind !== "open_port") continue;
      const d = f.data || {};
      const q = [d.product, d.version].filter(Boolean).join(" ").trim() || (d.service_name || "").trim();
      if (q && !seen.has(q)) { seen.add(q); queries.push(q); }
    }
    const capped = queries.slice(0, 8);
    if (queries.length > capped.length) addReconNote(`Found ${queries.length} service versions; searchsploiting the first ${capped.length}.`);
    for (const q of capped) {
      const row = addReconStageRow(`searchsploit · ${q}`);
      row.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "searchsploit", egress: "direct", args: { query: q } });
      row.done(res.status, res.findings, "searchsploit");
      totalExploits += res.findings.filter(f => f.kind === "exploit_ref").length;
    }
  }

  // 4. web ports → per-URL stages in fixed order.
  let urls = reconBuildWebUrls(target, nmap.findings);
  if (urls.length > RECON_MAX_WEB_URLS) {
    addReconNote(`Found ${urls.length} web ports; running the first ${RECON_MAX_WEB_URLS}.`);
    urls = urls.slice(0, RECON_MAX_WEB_URLS);
  }
  if (urls.length === 0) {
    $("#recon-summary").textContent = `Recon complete · ${totalPorts} open ports · ${totalExploits} exploit refs · no web services found`;
    return;
  }

  for (const url of urls) {
    if (on("wafw00f")) {
      const r = addReconStageRow(`wafw00f · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "wafw00f", egress, args: { target_url: url } });
      r.done(res.status, res.findings, "wafw00f");
    }
    if (on("whatweb")) {
      const r = addReconStageRow(`whatweb · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "whatweb", egress, args: { target_url: url, aggression: 1 } });
      r.done(res.status, res.findings, "whatweb");
      totalTechs += res.findings.filter(f => f.kind === "web_technology").length;
    }
    if (on("httpx")) {
      const r = addReconStageRow(`httpx · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "httpx", egress, args: { target: url } });
      r.done(res.status, res.findings, "httpx");
    }
    if (on("ffuf")) {
      const r = addReconStageRow(`ffuf · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "ffuf", egress, args: { target_url: `${url}/FUZZ`, wordlist: RECON_DEFAULT_WORDLIST, extensions: "php" } });
      r.done(res.status, res.findings, "ffuf");
      totalPaths += res.findings.filter(f => f.kind === "http_endpoint").length;
    }
    if (on("gobuster")) {
      const r = addReconStageRow(`gobuster · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "gobuster", egress, args: { mode: "dir", target: `${url}/`, wordlist: RECON_DEFAULT_WORDLIST, extensions: "php" } });
      r.done(res.status, res.findings, "gobuster");
      totalPaths += res.findings.filter(f => f.kind === "http_endpoint").length;
    }
    if (on("nikto")) {
      const r = addReconStageRow(`nikto · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "nikto", egress, args: { target_url: url } });
      r.done(res.status, res.findings, "nikto");
    }
    if (on("nuclei")) {
      const r = addReconStageRow(`nuclei · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "nuclei", egress, args: { target: url, severity: "medium,high,critical" } });
      r.done(res.status, res.findings, "nuclei");
      totalVulns += res.findings.filter(f => f.kind === "vulnerability").length;
    }
  }

  $("#recon-summary").textContent =
    `Recon complete · ${totalPorts} ports · ${totalExploits} exploit refs · ${totalTechs} web techs · ${totalPaths} paths · ${totalVulns} vulns`;
}
```

- [ ] **Step 3: Pass the checked stages from the submit handler**

In `src/pentk_web/static/app.js`, inside the `wireRecon` IIFE's `form.addEventListener("submit", …)`, find the line `await runReconChain({ target, ports, timing, egress, eid });` and replace it with:

```javascript
      const stages = new Set(
        $$("#recon-stages input[type=checkbox]:checked").map(cb => cb.dataset.stage)
      );
      await runReconChain({ target, ports, timing, egress, eid, stages });
```

Then give the fieldset an id so the selector works: in the HTML from Step 1, the `<fieldset …>` — add `id="recon-stages"` to it:

```html
        <fieldset id="recon-stages" class="block text-sm border rounded p-2">
```

- [ ] **Step 4: Verify**

Run: `node --check src/pentk_web/static/app.js`
Then confirm the checklist + new finding-count summary exist:
`grep -c 'data-stage=' src/pentk_web/static/index.html` → expect `9`.
Expected: node exit 0.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(web): configurable auto-recon — stage checklist + searchsploit/wafw00f/httpx/nikto/nuclei in chain"
```

---

## Task 9: Deploy + full verification

**Files:** none.

- [ ] **Step 1: Push**

```bash
git push -u origin feat/kali-tools
```

- [ ] **Step 2: Rebuild on the server** (long — exploitdb ~1.7 GB + nuclei templates)

```bash
cd ~/projects/pentk
git fetch origin && git checkout feat/kali-tools && git pull
docker compose -f docker-compose.yml -f docker-compose.lab.yml --env-file .env.compose up -d --build
```

- [ ] **Step 3: Backend suite green in-container**

```bash
docker compose exec pentk pentk test 2>&1 | tail -8
```
Expected: `0 failed` (≈440+ passed). Fix any red before proceeding.

- [ ] **Step 4: doctor sees the new tools**

```bash
docker compose exec pentk pentk doctor 2>&1 | grep -E 'searchsploit|wafw00f|httpx|nikto|nuclei'
```
Expected: all five `[OK ]`.

- [ ] **Step 5: Browser checks at `http://192.168.0.216:8000`** (DVWA lab running)

- [ ] searchsploit tab → query `Apache 2.4.49` → exploit rows appear.
- [ ] wafw00f tab → `http://dvwa`, Direct → "no WAF detected".
- [ ] httpx tab → `http://dvwa`, Direct → one row, status + title.
- [ ] nikto tab → `http://dvwa`, Direct → several `web_finding` rows.
- [ ] nuclei tab → `http://dvwa`, Medium+, Direct → runs; 0+ vulns (templates present).
- [ ] Auto-recon tab → target `dvwa`, Direct, default stages → plan shows subfinder(skipped) → nmap → searchsploit·<service> → per-URL wafw00f/whatweb/ffuf/gobuster. Tick **nuclei + nikto**, re-run → those rows now appear too. Summary line shows ports/exploit refs/techs/paths/vulns.

- [ ] **Step 6: Done** — all green → ready to finish the branch.

---

## Self-review notes

- **Spec coverage:** Dockerfile+doctor (T1); renderer kinds (T2); searchsploit/wafw00f/httpx/nikto/nuclei wrappers+tabs+tests+registration (T3–T7); configurable pipeline w/ stage checklist, fixed order, searchsploit-from-nmap, nuclei medium+ in chain (T8); deploy+verify+pentk test (T9). All spec sections mapped.
- **Name consistency:** tools registered identically in WRAPPERS / _ARGS_BUILDERS / ScanIn Literal / wireToolForm; finding kinds `exploit_ref/waf/http_probe/web_finding/vulnerability` match between wrappers (T3–T7) and renderer (T2) and chain counters (T8). httpx module is `httpx_tool.py` to avoid shadowing the `httpx` lib.
- **Reused symbols confirmed in app.js:** `wireToolForm`, `reconRenderFindings`, `activeEngagementId`, `runScanAsync`, `addReconStageRow`, `addReconNote`, `reconIsDomain`, `reconBuildWebUrls`, `RECON_DEFAULT_WORDLIST`, `RECON_MAX_WEB_URLS`, `$$`.
- **No placeholders:** every code step has complete content. (httpx/nikto/nuclei sections are given in full HTML; only narrative summaries precede the literal blocks.)
