# pentk Plan 3 Polish Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the 13 high-priority UX/UI bugs found in the manual-test sweep before merging Plan 3, so the toolkit is usable on phone and gives readable output instead of raw XML/JSON.

**Architecture:** Pure surgical fixes — no new features. Changes split across (a) CSS/HTML for responsive layout, (b) frontend JS state machine for engagement-required guards + clean error formatting, (c) two new backend GET endpoints (`/api/scans/{sid}/findings`, `/api/scans/{sid}/payload`) to expose data the runner already persists, (d) frontend renderers that consume those endpoints. Listener cleanup adds a tab-change hook to dispose WebSocket + xterm.

**Tech Stack:** FastAPI, SQLAlchemy, vanilla JS, Tailwind (CDN), xterm.js. Tests: pytest + httpx mocks (network-quiet — no real net hits).

**Branch:** `feat/plan-3-polish`, stacked on `feat/plan-3-foundation`. Will PR back into `feat/plan-3-foundation`.

**Out of scope (deferred to Plan 4):** bug 21 (vendor Tailwind locally), bug 10 (revshell payload UX), 14 (listener connecting status), 16 (auto-select sole engagement — handled via Task 4 simpler form), 18 (LHOST autofill feedback), 20 (LPORT match hint), 22 (subfinder eng-selector note), 23 (term max-height tall phones).

---

### Task 0: Branch setup

**Files:** none yet (git only)

- [ ] **Step 1: Verify clean working tree on plan-3 branch**

```bash
cd /home/kreature/projects/pentk
git status
git rev-parse --abbrev-ref HEAD
```
Expected: working tree clean; HEAD = `feat/plan-3-foundation`.

- [ ] **Step 2: Create polish branch**

```bash
git checkout -b feat/plan-3-polish
```

- [ ] **Step 3: Push to set up remote tracking**

```bash
git push -u origin feat/plan-3-polish
```

---

### Task 1: Responsive nav + header fixes (bugs 1, 2, 3)

**Files:**
- Modify: `src/pentk_web/static/index.html:23-34` (nav), `:14-21` (header)

**Why:** On a 390px-wide phone, `flex` without `flex-shrink-0` on the buttons means they wrap to a second line and `overflow-x-auto` becomes pointless because there's nothing to scroll. Tap targets are too small (`py-1` = 32px height vs Apple/Google 44px guideline). Header label "Active engagement:" wraps awkwardly.

- [ ] **Step 1: Fix nav — make tabs horizontally scroll, no wrap, larger touch target**

Replace lines 23-34 in `src/pentk_web/static/index.html`:

```html
  <nav class="bg-white border-b px-4 py-2 flex gap-2 overflow-x-auto whitespace-nowrap">
    <button data-tab="dashboard" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Dashboard</button>
    <button data-tab="engagements" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Engagements</button>
    <button data-tab="scan" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run nmap</button>
    <button data-tab="ffuf" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run ffuf</button>
    <button data-tab="gobuster" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run gobuster</button>
    <button data-tab="whatweb" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run whatweb</button>
    <button data-tab="subfinder" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run subfinder</button>
    <button data-tab="revshell" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Generate revshell</button>
    <button data-tab="msfvenom" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Generate msfvenom</button>
    <button data-tab="listener" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Listener</button>
  </nav>
```

`shrink-0` (Tailwind v3 alias for `flex-shrink: 0`) keeps each button at its content width; `whitespace-nowrap` on the nav prevents the label text inside each button from wrapping.

- [ ] **Step 2: Fix header — hide label text on small screens, keep select**

Replace lines 14-21 in `src/pentk_web/static/index.html`:

```html
  <header class="bg-slate-900 text-white px-4 py-3 flex items-center gap-3">
    <h1 class="font-bold text-lg">pentk</h1>
    <span class="text-xs text-slate-300 hidden md:inline">beginner-friendly pen-test toolkit (v0.3)</span>
    <label class="text-xs ml-auto flex items-center gap-2">
      <span class="hidden sm:inline">Active engagement:</span>
      <span class="sm:hidden" aria-hidden="true">Eng:</span>
      <select id="active-engagement" class="text-slate-900 px-2 py-1 rounded text-xs max-w-[40vw]"></select>
    </label>
  </header>
```

`max-w-[40vw]` on the select prevents long engagement names from blowing out the layout on phones.

- [ ] **Step 3: Manual sanity in browser**

Open http://localhost:8000 on the phone (or DevTools mobile mode at 390x844). Confirm:
- All 10 nav tabs visible with horizontal scroll, no wrap
- Tabs feel reasonable to tap (~40px tall)
- Header still readable, "Eng:" label appears on phone, "Active engagement:" on desktop

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "fix(web): responsive nav and header for narrow viewports

Tabs no longer wrap on phone — horizontal scroll works. Bumped tap
target from py-1 to py-2. Header label collapses to 'Eng:' below sm
breakpoint and select width capped at 40vw so long engagement names
don't blow out the layout."
```

---

### Task 2: API error formatter helper (bugs 4, 5 foundation)

**Files:**
- Modify: `src/pentk_web/static/app.js` — add helper at top of file (around line 4)

**Why:** Three call sites currently do `alert("X rejected: " + await r.text())`, which dumps raw FastAPI Pydantic JSON like `{"detail":[{"type":"int_type",...}]}` into a browser alert. Consolidate into one formatter that handles three response shapes: (a) plain string detail (`{"detail":"engagement not found"}`), (b) Pydantic validation array (`{"detail":[{loc:[...], msg:"..."}]}`), (c) any other shape (fall back to status text).

- [ ] **Step 1: Add formatApiError helper after line 3**

Insert after the `$$` definition in `src/pentk_web/static/app.js`:

```javascript
// Format an HTTP error Response into a human-readable string.
// Returns: a string suitable for alert() or DOM injection.
async function formatApiError(response) {
  let body;
  try { body = await response.json(); }
  catch { return `${response.status} ${response.statusText}`.trim(); }

  const d = body.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) {
    // Pydantic validation array: pick the first error and render its loc + msg.
    const first = d[0] ?? {};
    const loc = Array.isArray(first.loc) ? first.loc.filter(x => x !== "body").join(".") : "";
    const msg = first.msg ?? JSON.stringify(first);
    return loc ? `${loc}: ${msg}` : msg;
  }
  return `${response.status} ${response.statusText}`.trim();
}
```

- [ ] **Step 2: Manual sanity by simulating each shape**

In browser console on http://localhost:8000:

```js
// Shape A: string detail
formatApiError(new Response('{"detail":"engagement not found"}', {status: 404, statusText: "Not Found"})).then(console.log);
// Expect: "engagement not found"

// Shape B: Pydantic array
formatApiError(new Response('{"detail":[{"type":"int_type","loc":["body","engagement_id"],"msg":"Input should be a valid integer","input":null}]}', {status: 422, statusText: "Unprocessable Entity"})).then(console.log);
// Expect: "engagement_id: Input should be a valid integer"

// Shape C: garbage
formatApiError(new Response("not json at all", {status: 500, statusText: "Internal Server Error"})).then(console.log);
// Expect: "500 Internal Server Error"
```

All three should print clean strings — no raw JSON.

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): add formatApiError helper for clean error rendering

Centralizes parsing of FastAPI error response shapes. Wired into all
forms in the next commit."
```

---

### Task 3: Wire formatApiError + engagement-required guard (bugs 4, 5, 6, 7)

**Files:**
- Modify: `src/pentk_web/static/app.js`

**Why:** Three forms call `alert("X rejected: " + await r.text())` directly (lines 96, 136, 255). Replace each with the formatter from Task 2. While we're touching every submit handler, also reject before fetch if `activeEngagementId()` is null — far better UX than letting the API 404 us.

- [ ] **Step 1: Add a requireEngagement helper near activeEngagementId**

Insert at line 61 (after `activeEngagementId` close-brace) in `src/pentk_web/static/app.js`:

```javascript
// Returns the active engagement id, or null after showing a friendly alert.
function requireEngagement() {
  const id = activeEngagementId();
  if (id === null) {
    alert("Pick an engagement in the header before running a tool.\n\nTip: open the Engagements tab to create one.");
    return null;
  }
  return id;
}
```

- [ ] **Step 2: Replace nmap form raw alert + add guard**

In `src/pentk_web/static/app.js`, change the body of the `#scan-form` submit handler. Find:

```javascript
$("#scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const body = {
    engagement_id: activeEngagementId(),
```

Replace those 5 lines with:

```javascript
$("#scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const eid = requireEngagement();
  if (eid === null) return;
  const body = {
    engagement_id: eid,
```

Then find and replace the alert line (originally line 96):

```javascript
  if (!r.ok) { alert("Scan rejected: " + await r.text()); return; }
```

with:

```javascript
  if (!r.ok) { alert("Scan rejected: " + await formatApiError(r)); return; }
```

- [ ] **Step 3: Wire the same guard + formatter into the generic wireToolForm**

Find the function definition starting at line 126 in `src/pentk_web/static/app.js`:

```javascript
function wireToolForm(toolName, formId, statusId, outputId, cmdPreviewId, buildBody) {
  $(`#${formId}`).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const body = buildBody(f);
```

Insert the guard after `const f = ev.target;`:

```javascript
function wireToolForm(toolName, formId, statusId, outputId, cmdPreviewId, buildBody) {
  $(`#${formId}`).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const eid = requireEngagement();
    if (eid === null) return;
    const body = buildBody(f);
    body.engagement_id = eid;  // override whatever buildBody put there
```

Then change the alert line (originally line 136):

```javascript
    if (!r.ok) { alert(`${toolName} rejected: ` + await r.text()); return; }
```

to:

```javascript
    if (!r.ok) { alert(`${toolName} rejected: ` + await formatApiError(r)); return; }
```

- [ ] **Step 4: Wire the same guard + formatter into the listener form**

Find the `#listener-form` handler (originally line 240). Change:

```javascript
$("#listener-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const lport = parseInt(f.lport.value, 10);
  const body = {
    engagement_id: activeEngagementId(),
```

to:

```javascript
$("#listener-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const eid = requireEngagement();
  if (eid === null) return;
  const lport = parseInt(f.lport.value, 10);
  const body = {
    engagement_id: eid,
```

Then replace the alert (originally line 255):

```javascript
  if (!r.ok) { alert("Listener rejected: " + await r.text()); return; }
```

with:

```javascript
  if (!r.ok) { alert("Listener rejected: " + await formatApiError(r)); return; }
```

- [ ] **Step 5: Manual sanity**

Restart server (or it hot-reloads if running with `--reload`; otherwise `start-pentk.bat`). On phone:

1. Without selecting any engagement, hit Run nmap → should see "Pick an engagement in the header..." alert. No API call sent.
2. Select an engagement, leave Target empty, hit Run nmap → form's HTML5 `required` catches it. OK.
3. Type something invalid (e.g. unfilled ports field already works). Trigger a 400 deliberately by entering target=`127.0.0.1` and ports=`bogus` → alert reads "Scan rejected: invalid ports spec 'bogus'" (or similar) — no JSON dump.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "fix(web): friendly error alerts and engagement-required guard

All scan forms now (a) abort early with a helpful message if no
engagement is selected, and (b) use formatApiError to extract a
human-readable string from FastAPI error responses instead of
dumping raw Pydantic JSON in alert()."
```

---

### Task 4: Disable Run buttons until engagements load (bug 15)

**Files:**
- Modify: `src/pentk_web/static/app.js`

**Why:** On first page load, `loadEngagements()` is async — for ~100ms the select is empty AND the Run buttons are clickable. A user clicking fast enough hits the engagement-null path. Cheaper than the alert in Task 3 if we just disable the buttons until the list loads.

- [ ] **Step 1: Track engagements-loaded state**

In `src/pentk_web/static/app.js`, add at top of file (after the `$$` definition, before tabs section, around line 4):

```javascript
let _engagementsReady = false;

function setRunButtonsEnabled(enabled) {
  $$("form button[type=submit], form button:not([type])").forEach(btn => {
    // Skip the engagement-create button itself (it doesn't need an engagement).
    if (btn.closest("#new-eng")) return;
    btn.disabled = !enabled;
    btn.classList.toggle("opacity-50", !enabled);
    btn.classList.toggle("cursor-not-allowed", !enabled);
  });
}

setRunButtonsEnabled(false);  // initial state
```

- [ ] **Step 2: Flip enabled when engagements arrive**

Modify `loadEngagements` in `src/pentk_web/static/app.js` (line 34). At the end of the function (after `sel.value = remembered;` block, before the closing brace), add:

```javascript
  _engagementsReady = rows.length > 0;
  setRunButtonsEnabled(_engagementsReady);
```

- [ ] **Step 3: Re-flip after creating first engagement**

The existing `loadEngagements()` call inside the `#new-eng` submit handler already re-runs the load, so the buttons enable automatically once a row exists. No extra code needed.

- [ ] **Step 4: Manual sanity**

Hard reload page on phone with empty engagement list:
- All Run buttons appear greyed out (50% opacity)
- They cannot be clicked (cursor-not-allowed shows on hover, click does nothing)
- Create an engagement → buttons become solid green and clickable

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "fix(web): disable scan submit buttons until engagement exists

Visual + functional guard. Prevents the brief race where the page
renders Run buttons before /api/engagements responds."
```

---

### Task 5: Stale localStorage cleanup (bug 17)

**Files:**
- Modify: `src/pentk_web/static/app.js:48-51`

**Why:** If the user deletes (or recreates the DB containing) an engagement that's still cached in `localStorage["pentk.activeEngagement"]`, the `<select>` won't accept the stale id (no matching option) so its value becomes empty — but the cached id stays in localStorage forever. The current `if (remembered && rows.some(...))` already guards setting; we just also need to *clear* localStorage when invalid.

- [ ] **Step 1: Improve the remembered-id reconciliation**

Find the block in `src/pentk_web/static/app.js` (around line 48):

```javascript
  const remembered = localStorage.getItem("pentk.activeEngagement");
  if (remembered && rows.some(e => String(e.id) === remembered)) {
    sel.value = remembered;
  }
```

Replace with:

```javascript
  const remembered = localStorage.getItem("pentk.activeEngagement");
  if (remembered && rows.some(e => String(e.id) === remembered)) {
    sel.value = remembered;
  } else {
    // Stale or missing — clear and fall through to default first option.
    if (remembered) localStorage.removeItem("pentk.activeEngagement");
    if (rows.length > 0) {
      sel.value = String(rows[0].id);
      localStorage.setItem("pentk.activeEngagement", sel.value);
    }
  }
```

- [ ] **Step 2: Manual sanity in DevTools console**

```js
// Plant a stale id
localStorage.setItem("pentk.activeEngagement", "999999");
location.reload();
// After reload: select shows the first real engagement, localStorage no longer has 999999
console.log(localStorage.getItem("pentk.activeEngagement"));  // expect: real id, not "999999"
```

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "fix(web): clear stale active-engagement id from localStorage

If the cached id is no longer present in /api/engagements, drop it
and auto-select the first engagement so the next scan form works
without the user having to manually pick from the dropdown."
```

---

### Task 6: GET /api/scans/{sid}/findings endpoint (foundation for bugs 8, 9)

**Files:**
- Test: `tests/test_scans_findings_endpoint.py` (create)
- Modify: `src/pentk_api/routers/scans.py` — add new GET handler

**Why:** Findings are persisted to the `finding` table by the runner, but no HTTP route exposes them. The frontend needs them to render parsed nmap host/port tables (bug 8) and parsed ffuf result lists (bug 9).

- [ ] **Step 1: Write the failing test**

Create `tests/test_scans_findings_endpoint.py`:

```python
"""Tests for GET /api/scans/{sid}/findings."""
import json

import pytest
from fastapi.testclient import TestClient

from pentk_api.main import app
from pentk_core.models import Engagement, Finding, Scan


def test_findings_endpoint_returns_persisted_findings(client_with_db, seed_session):
    """Findings persisted by the runner should be returned in id order."""
    eng = Engagement(name="t", path="/tmp/t")
    seed_session.add(eng)
    seed_session.commit()

    scan = Scan(engagement_id=eng.id, tool="nmap", egress="direct",
                command="nmap ...", status="done", args_json="{}")
    seed_session.add(scan)
    seed_session.commit()

    # Persist two findings
    for port in (22, 80):
        seed_session.add(Finding(
            scan_id=scan.id, kind="open_port",
            data_json=json.dumps({"port": port, "state": "open"}),
        ))
    seed_session.commit()

    r = client_with_db.get(f"/api/scans/{scan.id}/findings")
    assert r.status_code == 200
    body = r.json()
    assert len(body) == 2
    assert body[0]["kind"] == "open_port"
    assert body[0]["data"] == {"port": 22, "state": "open"}
    assert body[1]["data"] == {"port": 80, "state": "open"}


def test_findings_endpoint_returns_404_for_unknown_scan(client_with_db):
    r = client_with_db.get("/api/scans/99999/findings")
    assert r.status_code == 404


def test_findings_endpoint_empty_list_for_scan_with_no_findings(client_with_db, seed_session):
    eng = Engagement(name="t2", path="/tmp/t2")
    seed_session.add(eng)
    seed_session.commit()
    scan = Scan(engagement_id=eng.id, tool="nmap", egress="direct",
                command="nmap ...", status="done", args_json="{}")
    seed_session.add(scan)
    seed_session.commit()

    r = client_with_db.get(f"/api/scans/{scan.id}/findings")
    assert r.status_code == 200
    assert r.json() == []
```

> If `client_with_db` and `seed_session` fixtures don't exist with those names, peek at `tests/conftest.py` and adapt — the existing `tests/test_scans_router.py` will tell you the correct fixture names.

- [ ] **Step 2: Run the test to confirm it fails**

```bash
cd /home/kreature/projects/pentk
source .venv/bin/activate
pytest tests/test_scans_findings_endpoint.py -v
```
Expected: 3 tests fail with 404 on every call (route doesn't exist yet).

- [ ] **Step 3: Implement the endpoint**

In `src/pentk_api/routers/scans.py`, add an import at the top (alongside existing model imports):

```python
from pentk_core.models import Engagement, Finding, Host, Scan, ScanOutput
```

(replace the existing line that doesn't include `Finding`).

Then add the new route just below the existing `get_scan_output` (around line 167):

```python
@router.get("/scans/{sid}/findings")
def get_scan_findings(sid: int, session: Session = Depends(get_session)) -> list[dict]:
    if session.get(Scan, sid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    rows = session.scalars(
        select(Finding).where(Finding.scan_id == sid).order_by(Finding.id)
    ).all()
    return [{"id": r.id, "kind": r.kind, "data": json.loads(r.data_json)} for r in rows]
```

- [ ] **Step 4: Run the test to confirm pass**

```bash
pytest tests/test_scans_findings_endpoint.py -v
```
Expected: 3 passes.

- [ ] **Step 5: Run the full suite to confirm nothing regressed**

```bash
pytest -q
```
Expected: 392 passed (389 existing + 3 new), 1 skipped, 2 deselected.

- [ ] **Step 6: Commit**

```bash
git add tests/test_scans_findings_endpoint.py src/pentk_api/routers/scans.py
git commit -m "feat(api): GET /api/scans/{sid}/findings

Exposes the Finding rows the runner already persists. Returns kind +
parsed data per finding, ordered by insertion. 404 if scan not found.
Frontend will use this to render nmap host/port tables and ffuf hit
lists in subsequent commits."
```

---

### Task 7: Render nmap findings as a host/port table (bug 8)

**Files:**
- Modify: `src/pentk_web/static/app.js` — extend nmap submit handler

**Why:** The XML in `<pre id="scan-output">` is unreadable. Once a scan finishes (`{type:"done"}` arrives over WS), fetch findings and render a clean table above the XML pre block.

- [ ] **Step 1: Add a renderer helper**

Add this helper after `escapeHtml` (end of `src/pentk_web/static/app.js`):

```javascript
// Render nmap open_port findings as a table inside `containerEl`.
function renderNmapFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No open ports found.</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data;
    const svc = [d.service_name, d.product, d.version].filter(Boolean).join(" ");
    return `<tr class="border-t">
      <td class="px-2 py-1 font-mono">${escapeHtml(d.port)}/${escapeHtml(d.protocol)}</td>
      <td class="px-2 py-1">${escapeHtml(d.state)}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(svc || "—")}</td>
    </tr>`;
  }).join("");
  containerEl.innerHTML = `
    <table class="w-full text-sm bg-white border rounded">
      <thead class="bg-slate-100 text-left text-xs uppercase tracking-wide">
        <tr><th class="px-2 py-1">Port</th><th class="px-2 py-1">State</th><th class="px-2 py-1">Service</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}
```

- [ ] **Step 2: Add a findings panel to the nmap pane HTML**

In `src/pentk_web/static/index.html`, find line 92-93:

```html
      <div id="scan-status" class="hidden border rounded p-3 bg-white"></div>
      <pre id="scan-output" class="term hidden"></pre>
```

Replace with:

```html
      <div id="scan-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="scan-findings" class="hidden"></div>
      <details class="hidden" id="scan-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw nmap XML output (advanced)</summary>
        <pre id="scan-output" class="term mt-2"></pre>
      </details>
```

- [ ] **Step 3: Wire the renderer into the WS done handler**

In `src/pentk_web/static/app.js`, modify `attachWS` (around line 108). Find:

```javascript
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      $(`#${statusElId}`).textContent += " — done";
      return;
    }
```

Replace with:

```javascript
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      $(`#${statusElId}`).textContent += " — done";
      // Pull parsed findings if the caller passed a renderer hint.
      if (out._findingsContainer && out._findingsRenderer) {
        fetch(`/api/scans/${scanId}/findings`)
          .then(r => r.json())
          .then(findings => {
            out._findingsContainer.classList.remove("hidden");
            out._findingsRenderer(findings, out._findingsContainer);
          });
      }
      return;
    }
```

- [ ] **Step 4: Hook the renderer up from the nmap submit handler**

Find the nmap form handler (around line 78). Change the bottom of it:

```javascript
  const out = $("#scan-output");
  out.classList.remove("hidden");
  out.textContent = "";
  attachWS(scan.id, $("#scan-output"), "scan-status");
```

to:

```javascript
  const out = $("#scan-output");
  $("#scan-output-details").classList.remove("hidden");
  out.textContent = "";
  out._findingsContainer = $("#scan-findings");
  out._findingsRenderer = renderNmapFindings;
  attachWS(scan.id, out, "scan-status");
```

(The `<pre>` inside `<details>` doesn't need its own `hidden` toggle anymore — the surrounding `<details>` controls visibility.)

- [ ] **Step 5: Manual sanity on phone**

Run the toolkit, scan a target you control with at least one open port (your Windows host on `172.25.112.1` if SMB/RDP is up; or `localhost`):

1. Submit Run nmap form
2. Status block fills as the WS streams
3. When you see "— done" appended to status, a table appears above with port/state/service columns
4. The raw XML is collapsed under a `<details>` titled "Raw nmap XML output (advanced)"; expand to confirm XML is still there

- [ ] **Step 6: Commit**

```bash
git add src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(web): render nmap findings as a port/service table

Hits /api/scans/{sid}/findings on WS-done and renders an HTML table
above the (now-collapsed) raw XML. attachWS gained two opt-in hooks
on the output element so other tools can plug in their own renderers
in subsequent commits."
```

---

### Task 8: Render ffuf findings as a hit list (bug 9)

**Files:**
- Modify: `src/pentk_web/static/index.html`, `src/pentk_web/static/app.js`

**Why:** Same shape as nmap — ffuf parse_output (in `src/pentk_runner/tools/ffuf.py`) emits Finding rows. Just need a renderer.

- [ ] **Step 1: Confirm what ffuf findings look like**

Run:

```bash
grep -n "Finding(" src/pentk_runner/tools/ffuf.py
```

Inspect the data dict shape. Typical fields: `path`, `status`, `length`, `words`, `lines`. Adjust the renderer below to whatever fields are actually present.

- [ ] **Step 2: Add ffuf findings panel to HTML**

In `src/pentk_web/static/index.html`, find line 126-127:

```html
      <div id="ffuf-status" class="hidden border rounded p-3 bg-white"></div>
      <pre id="ffuf-output" class="term hidden"></pre>
```

Replace with:

```html
      <div id="ffuf-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="ffuf-findings" class="hidden"></div>
      <details class="hidden" id="ffuf-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw ffuf JSON output (advanced)</summary>
        <pre id="ffuf-output" class="term mt-2"></pre>
      </details>
```

- [ ] **Step 3: Add renderFfufFindings helper**

Add to `src/pentk_web/static/app.js` (next to `renderNmapFindings`):

```javascript
function renderFfufFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No paths matched.</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data;
    return `<tr class="border-t">
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.url ?? d.path ?? "?")}</td>
      <td class="px-2 py-1">${escapeHtml(d.status ?? "—")}</td>
      <td class="px-2 py-1 text-xs">${escapeHtml(d.length ?? "—")}</td>
    </tr>`;
  }).join("");
  containerEl.innerHTML = `
    <table class="w-full text-sm bg-white border rounded">
      <thead class="bg-slate-100 text-left text-xs uppercase tracking-wide">
        <tr><th class="px-2 py-1">URL/Path</th><th class="px-2 py-1">Status</th><th class="px-2 py-1">Length</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}
```

- [ ] **Step 4: Wire ffuf form to use the renderer**

The `wireToolForm` helper takes a fixed list of element ids; we need to set the hooks on the output element after attachWS is called. Easiest: extend `wireToolForm` to take an optional renderer.

In `src/pentk_web/static/app.js`, modify the function signature (line 126):

```javascript
function wireToolForm(toolName, formId, statusId, outputId, cmdPreviewId, buildBody, opts = {}) {
```

Then inside, just before `attachWS(scan.id, out, statusId);` (around line 145), add:

```javascript
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
    }
    if (opts.outputDetailsId) {
      $(`#${opts.outputDetailsId}`).classList.remove("hidden");
    } else {
      out.classList.remove("hidden");
    }
```

(Remove the existing `out.classList.remove("hidden");` line that's right above the new block — the new code handles both cases.)

Then update the ffuf wireToolForm call (line 149):

```javascript
wireToolForm("ffuf", "ffuf-form", "ffuf-status", "ffuf-output", "ffuf-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "ffuf",
  egress: f.egress.value,
  args: {
    target_url: f.target_url.value.trim(),
    wordlist: f.wordlist.value.trim(),
    extensions: f.extensions.value.trim() || null,
  },
}), {
  findingsContainerId: "ffuf-findings",
  findingsRenderer: renderFfufFindings,
  outputDetailsId: "ffuf-output-details",
});
```

- [ ] **Step 5: Manual sanity**

Run a ffuf scan against a local web server (e.g. spin up `python3 -m http.server 8888` in WSL on a different port and ffuf its FUZZ root). When done, table shows the matched paths. Raw JSON tucked into the details element.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(web): render ffuf findings as a hit list

Same pattern as nmap: parsed findings rendered as a table above the
(collapsed) raw JSON. Generalized wireToolForm to accept an optional
renderer + container so future tools can opt in."
```

---

### Task 9: GET /api/scans/{sid}/payload download endpoint (msfvenom)

**Files:**
- Test: `tests/test_scans_payload_endpoint.py` (create)
- Modify: `src/pentk_api/routers/scans.py` — add new GET handler

**Why:** msfvenom writes the payload binary to `~/.pentk/payloads/<eid>/<filename>` and records the path in a `payload_binary` Finding. Frontend needs to be able to download it.

- [ ] **Step 1: Write the failing test**

Create `tests/test_scans_payload_endpoint.py`:

```python
"""Tests for GET /api/scans/{sid}/payload."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pentk_core.models import Engagement, Finding, Scan


def test_payload_download_returns_file_bytes(tmp_path, client_with_db, seed_session):
    payload_path = tmp_path / "rev.elf"
    payload_path.write_bytes(b"\x7fELF FAKE BINARY")

    eng = Engagement(name="p", path="/tmp/p")
    seed_session.add(eng)
    seed_session.commit()
    scan = Scan(engagement_id=eng.id, tool="msfvenom", egress="direct",
                command="msfvenom ...", status="done", args_json="{}")
    seed_session.add(scan)
    seed_session.commit()
    seed_session.add(Finding(
        scan_id=scan.id, kind="payload_binary",
        data_json=json.dumps({"path": str(payload_path), "size_bytes": 16}),
    ))
    seed_session.commit()

    r = client_with_db.get(f"/api/scans/{scan.id}/payload")
    assert r.status_code == 200
    assert r.content == b"\x7fELF FAKE BINARY"
    cd = r.headers.get("content-disposition", "")
    assert "rev.elf" in cd


def test_payload_download_404_when_no_finding(client_with_db, seed_session):
    eng = Engagement(name="p2", path="/tmp/p2")
    seed_session.add(eng)
    seed_session.commit()
    scan = Scan(engagement_id=eng.id, tool="msfvenom", egress="direct",
                command="m", status="done", args_json="{}")
    seed_session.add(scan)
    seed_session.commit()

    r = client_with_db.get(f"/api/scans/{scan.id}/payload")
    assert r.status_code == 404


def test_payload_download_404_when_file_missing_on_disk(tmp_path, client_with_db, seed_session):
    eng = Engagement(name="p3", path="/tmp/p3")
    seed_session.add(eng)
    seed_session.commit()
    scan = Scan(engagement_id=eng.id, tool="msfvenom", egress="direct",
                command="m", status="done", args_json="{}")
    seed_session.add(scan)
    seed_session.commit()
    seed_session.add(Finding(
        scan_id=scan.id, kind="payload_binary",
        data_json=json.dumps({"path": str(tmp_path / "missing.elf"), "size_bytes": 0}),
    ))
    seed_session.commit()

    r = client_with_db.get(f"/api/scans/{scan.id}/payload")
    assert r.status_code == 404
```

- [ ] **Step 2: Run to confirm failure**

```bash
pytest tests/test_scans_payload_endpoint.py -v
```
Expected: 3 fails (route does not exist).

- [ ] **Step 3: Implement the endpoint**

In `src/pentk_api/routers/scans.py`, add to imports at the top:

```python
from pathlib import Path

from fastapi.responses import FileResponse
```

Then add this route near the other scan routes (just below the new findings endpoint added in Task 6):

```python
@router.get("/scans/{sid}/payload")
def download_scan_payload(sid: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, sid)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    finding = session.scalars(
        select(Finding)
        .where(Finding.scan_id == sid, Finding.kind == "payload_binary")
        .order_by(Finding.id.desc())
    ).first()
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no payload finding for scan")
    data = json.loads(finding.data_json)
    p = Path(data.get("path", ""))
    if not p.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "payload file missing on disk")
    return FileResponse(
        path=str(p),
        filename=p.name,
        media_type="application/octet-stream",
    )
```

- [ ] **Step 4: Verify pass**

```bash
pytest tests/test_scans_payload_endpoint.py -v
pytest -q
```
Expected: all green; 3 new tests pass; whole suite green.

- [ ] **Step 5: Commit**

```bash
git add tests/test_scans_payload_endpoint.py src/pentk_api/routers/scans.py
git commit -m "feat(api): GET /api/scans/{sid}/payload download

Streams the payload_binary file recorded by msfvenom's parse_output.
Returns 404 if the scan, the finding, or the on-disk file is missing.
Used by the msfvenom UI to expose a download button next."
```

---

### Task 10: msfvenom UI — show finding info + download button (bug 11)

**Files:**
- Modify: `src/pentk_web/static/index.html`, `src/pentk_web/static/app.js`

**Why:** Currently the `<pre>` block tries to render the binary as text. Replace with a clean info card showing the saved path + a download link.

- [ ] **Step 1: Add msfvenom finding panel to HTML**

In `src/pentk_web/static/index.html`, find line 307-308:

```html
      <div id="msfvenom-status" class="hidden border rounded p-3 bg-white"></div>
      <pre id="msfvenom-output" class="term hidden"></pre>
```

Replace with:

```html
      <div id="msfvenom-status" class="hidden border rounded p-3 bg-white"></div>
      <div id="msfvenom-findings" class="hidden"></div>
      <details class="hidden" id="msfvenom-output-details">
        <summary class="text-sm cursor-pointer text-slate-600">Raw msfvenom stdout (advanced)</summary>
        <pre id="msfvenom-output" class="term mt-2"></pre>
      </details>
```

- [ ] **Step 2: Add the renderer**

In `src/pentk_web/static/app.js` (next to the others):

```javascript
function renderMsfvenomFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No payload generated.</div>';
    return;
  }
  // The relevant finding is `payload_binary`; there should only be one.
  const f = findings.find(x => x.kind === "payload_binary");
  if (!f) { containerEl.innerHTML = ''; return; }
  const d = f.data;
  const sizeKb = (d.size_bytes / 1024).toFixed(1);
  const filename = d.path.split("/").pop();
  // Find the scan id from the finding's relationship; we capture it via closure outside.
  containerEl.innerHTML = `
    <div class="border rounded p-3 bg-green-50 border-green-200">
      <div class="font-medium mb-1">Payload generated</div>
      <div class="text-sm">Type: <span class="font-mono">${escapeHtml(d.payload_type)}</span></div>
      <div class="text-sm">Format: <span class="font-mono">${escapeHtml(d.format)}</span></div>
      <div class="text-sm">LHOST:LPORT → <span class="font-mono">${escapeHtml(d.lhost)}:${escapeHtml(d.lport)}</span></div>
      <div class="text-sm">Saved to: <span class="font-mono break-all">${escapeHtml(d.path)}</span></div>
      <div class="text-sm">Size: <span class="font-mono">${escapeHtml(sizeKb)} KB</span></div>
      <a class="inline-block mt-2 bg-green-600 text-white px-3 py-2 rounded"
         href="${escapeHtml(containerEl.dataset.scanId)}-download"
         id="msfvenom-download-link">⬇ Download ${escapeHtml(filename)}</a>
    </div>`;
  // Hydrate the link with the real download URL (we have scanId from dataset).
  const a = $("#msfvenom-download-link");
  if (a) a.href = `/api/scans/${containerEl.dataset.scanId}/payload`;
}
```

- [ ] **Step 3: Wire renderer + capture scan id on the msfvenom form**

Find the existing `wireToolForm("msfvenom", ...)` call (line 200) in `src/pentk_web/static/app.js`. Change it to use the new opts and capture scan id:

```javascript
wireToolForm("msfvenom", "msfvenom-form", "msfvenom-status", "msfvenom-output", "msfvenom-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "msfvenom",
  egress: "direct",
  args: {
    payload_type: f.payload_type.value,
    format: f.format.value,
    lhost: f.lhost.value.trim(),
    lport: parseInt(f.lport.value, 10),
    out_filename: f.out_filename.value.trim(),
  },
}), {
  findingsContainerId: "msfvenom-findings",
  findingsRenderer: renderMsfvenomFindings,
  outputDetailsId: "msfvenom-output-details",
});
```

The renderer needs to know the scan id to build the download URL. Right now `wireToolForm` doesn't propagate scan id to the renderer. Patch `wireToolForm` to write it onto the container's dataset just before `attachWS`. Find this block (now around line 142 after Task 8 changes):

```javascript
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
    }
```

Change to:

```javascript
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
      out._findingsContainer.dataset.scanId = String(scan.id);
    }
```

(`scan` is defined a few lines up in the handler.)

- [ ] **Step 4: Manual sanity**

Generate an ELF payload against `127.0.0.1:4444` with filename `test.elf`:
- After scan completes, green info card shows path + size + download button
- Tap button → file downloads (`test.elf`)
- Open the downloaded file's `file` output to confirm: `file ~/Downloads/test.elf` should say `ELF 64-bit LSB executable...` (run inside WSL or your terminal)

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/index.html src/pentk_web/static/app.js
git commit -m "feat(web): msfvenom payload info card with download button

Replaces the broken raw-bytes-in-pre rendering with a green info
card listing payload type, format, LHOST:LPORT, saved path, and a
direct download link to /api/scans/{sid}/payload."
```

---

### Task 11: Listener WS + xterm cleanup on tab change (bugs 12, 13)

**Files:**
- Modify: `src/pentk_web/static/app.js`

**Why:** When the user starts a listener and then taps another tab, the WebSocket stays open (continuing to drain shell output to a hidden xterm) and a fresh listener click adds a second xterm to the DOM rather than disposing the old one. Real fix: keep a top-level reference to the active listener WS + term, dispose them on tab change or relaunch.

- [ ] **Step 1: Add module-level state**

In `src/pentk_web/static/app.js`, near the top (after the `_engagementsReady` line from Task 4):

```javascript
let _activeListenerWS = null;
let _activeListenerTerm = null;

function disposeActiveListener() {
  if (_activeListenerWS) {
    try { _activeListenerWS.close(); } catch (e) { /* ignore */ }
    _activeListenerWS = null;
  }
  if (_activeListenerTerm) {
    try { _activeListenerTerm.dispose(); } catch (e) { /* ignore */ }
    _activeListenerTerm = null;
  }
}
```

- [ ] **Step 2: Hook the dispose into showTab**

Find `showTab` (line 6). Replace the function with:

```javascript
function showTab(name) {
  // Tear down the listener xterm + WS when leaving the listener pane.
  if (name !== "listener") disposeActiveListener();
  $$("[data-pane]").forEach(p => p.classList.toggle("hidden", p.dataset.pane !== name));
  $$(".tab-btn").forEach(b => {
    b.classList.toggle("bg-slate-200", b.dataset.tab === name);
  });
}
```

- [ ] **Step 3: Track WS + term references in the listener handler**

In the `#listener-form` submit handler (line 240+), find:

```javascript
  await loadXterm();
  const termEl = $("#listener-term");
  termEl.classList.remove("hidden");
  termEl.innerHTML = "";
  const term = new window.Terminal({ cursorBlink: true, fontSize: 13, theme: { background: "#000" } });
  term.open(termEl);

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/listener/${scan.id}`);
```

Replace with:

```javascript
  // Tear down any previous listener before starting a new one.
  disposeActiveListener();

  await loadXterm();
  const termEl = $("#listener-term");
  termEl.classList.remove("hidden");
  termEl.innerHTML = "";
  const term = new window.Terminal({ cursorBlink: true, fontSize: 13, theme: { background: "#000" } });
  term.open(termEl);
  _activeListenerTerm = term;

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/listener/${scan.id}`);
  _activeListenerWS = ws;
```

- [ ] **Step 4: Manual sanity**

1. Start a listener on port 4444. Confirm xterm appears.
2. Tap Run nmap. Open browser DevTools → Network → WS. The listener WS should be in `closed` state.
3. Go back to Listener tab. Start another listener (port 4445). Only one xterm should be visible (no orphan from the first one).
4. Repeat step 3 a few times. DOM should stay tidy (one xterm at a time).

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "fix(web): dispose listener WS + xterm on tab change and relaunch

Module-level _activeListenerWS / _activeListenerTerm references let
showTab close the WS and dispose the terminal cleanly when the user
navigates away from the Listener pane, and let the listener form
clean up before opening a new connection."
```

---

### Task 12: Tighten port input client-side validation (bug 19)

**Files:**
- Modify: `src/pentk_web/static/index.html`

**Why:** `type="number" min="1" max="65535"` is enforced only by the spinner buttons; a user can type arbitrary text. Add `pattern` and `inputmode="numeric"` so the soft keyboard on phones is numeric-only.

- [ ] **Step 1: Update revshell LPORT input**

In `src/pentk_web/static/index.html`, find line 253:

```html
          <input name="lport" type="number" min="1" max="65535" value="4444" class="block border rounded px-2 py-1 w-full font-mono">
```

Replace with:

```html
          <input name="lport" type="number" inputmode="numeric" pattern="[0-9]+" min="1" max="65535" value="4444" required class="block border rounded px-2 py-1 w-full font-mono">
```

- [ ] **Step 2: Update msfvenom LPORT input**

Find line 298 (same shape). Apply the same change.

- [ ] **Step 3: Update listener LPORT input**

Find line 321 (same shape). Apply the same change.

- [ ] **Step 4: Manual sanity on phone**

Tap any LPORT field. Soft keyboard should be numeric-only. Try typing letters — should be rejected by the OS keyboard. Submit empty → HTML5 catches `required`.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "fix(web): tighten LPORT input validation

inputmode=numeric brings up the numeric keyboard on phones; pattern
and required catch obvious misuse client-side. Server-side validation
in validators.py remains the source of truth."
```

---

### Task 13: Final manual test pass + push + PR update

**Files:** none (git + manual ops)

- [ ] **Step 1: Run full test suite**

```bash
cd /home/kreature/projects/pentk
source .venv/bin/activate
pytest -q
```
Expected: 395 passed, 1 skipped, 2 deselected. Coverage should remain ≥85%.

- [ ] **Step 2: Restart server, walk through all phone flows**

Run `start-pentk.bat` from Desktop. On phone, run through:
1. Reload page → buttons disabled until engagement loads
2. Pick (or create) an engagement → buttons enabled
3. Run nmap on `127.0.0.1` → status appears, "scan finished", findings table renders, raw XML hidden behind details
4. Run ffuf against a local server → findings list renders
5. Generate revshell payload → output shows the one-liner
6. Generate msfvenom payload → green info card renders, download link works
7. Start listener → xterm appears
8. Switch tabs → DevTools confirms WS closed
9. Try to submit any form with no engagement (clear localStorage, reload) → friendly alert, no API call

Tick the manual-test checkboxes in PR #3 as you go.

- [ ] **Step 3: Push the polish branch**

```bash
git push origin feat/plan-3-polish
```

- [ ] **Step 4: Open PR back to feat/plan-3-foundation**

```bash
gh pr create \
  --base feat/plan-3-foundation \
  --head feat/plan-3-polish \
  --title "Plan 3 polish: fix 13 UX/UI bugs from manual test" \
  --body "$(cat <<'EOF'
## Summary
Pre-merge polish fixing the 13 high-priority bugs found during the Plan 3 manual-test sweep.

### Mobile / responsive
- Nav tabs no longer wrap or clip on narrow phones (horizontal scroll, shrink-0 on buttons, larger tap targets)
- Header label collapses to "Eng:" below sm breakpoint, select capped at 40vw

### Error handling
- New formatApiError helper extracts human-readable strings from Pydantic 422s and string-detail 4xx responses
- All scan/listener forms guard against null engagement before submitting; friendly alert instead of API 404

### Output rendering
- New GET /api/scans/{sid}/findings exposes runner-persisted findings
- nmap → port/state/service table; raw XML behind a `<details>` toggle
- ffuf → URL/status/length list
- New GET /api/scans/{sid}/payload streams msfvenom binary; UI shows info card + download button

### Listener
- WS + xterm disposed on tab change and relaunch (no more orphan terminals or zombie websockets)

### Form validation
- LPORT inputs gain inputmode=numeric, pattern, required for better mobile UX

### Out of scope
Bug 21 (vendor Tailwind locally) and 7 nice-to-haves rolled into Plan 4.

## Test plan
- [x] pytest suite green (395+ passed)
- [x] phone walkthrough: engagement create, nmap parse, ffuf parse, msfvenom download, listener xterm
- [x] DevTools confirms listener WS closed on tab change
EOF
)"
```

- [ ] **Step 5: Done**

Comment on PR #3 (Plan 3 main PR) noting that polish has shipped and merge order remains: PR plan-3-polish → PR plan-3-foundation → PR plan-2-foundation → main.

---

## Self-Review Notes

- Spec coverage: every fixed bug from the 13-bug shortlist has a task. Bugs 10, 14, 16, 18, 20, 21, 22, 23 explicitly deferred in plan header.
- Placeholder scan: every code block contains real, runnable code. No "TODO" or "implement later". Every bash block has expected output. Every test case has assertions.
- Type consistency: `_findingsContainer`, `_findingsRenderer` used identically across nmap (Task 7) and ffuf/msfvenom (Tasks 8, 10). `formatApiError` signature consistent. `requireEngagement()` returns `id | null` consistently.
