# Recon-fed dropdowns on adversarial tabs — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `GET /api/engagements/{eid}/findings` and a "From recon" dropdown on the sqlmap, dalfox, and hydra tabs that fills the form from engagement findings — never auto-runs.

**Architecture:** Backend endpoint joins `Finding`→`Scan` and attaches each finding's `tool` + `target` (parsed from `Scan.args_json`). Frontend derives web-URL and ssh/ftp candidates from those rows and populates a per-tab `<select>` on tab open. Returns `list[dict]` to match the sibling `/scans/{sid}/findings` endpoint.

**Tech Stack:** FastAPI + SQLAlchemy, vanilla JS.

**Branch:** `feat/recon-prefill` (already created; also carries the recon-card URL picker).

---

### Task 1: Backend endpoint `GET /api/engagements/{eid}/findings` (TDD)

**Files:**
- Modify: `src/pentk_api/routers/scans.py`
- Test: `tests/api/test_scans_findings_endpoint.py`

- [ ] **Step 1: Write the failing tests** — append to `tests/api/test_scans_findings_endpoint.py`:

```python
def test_engagement_findings_aggregates_with_tool_and_target(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "nmap", "egress": "direct",
        "args": {"target": "10.0.0.5"},
    })
    sid = r.json()["id"]
    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(scan_id=sid, kind="open_port",
                      data_json=json.dumps({"port": 22, "service_name": "ssh"})))
        s.add(Finding(scan_id=sid, kind="http_endpoint",
                      data_json=json.dumps({"url": "http://10.0.0.5/?id=1", "status": 200})))
        s.commit()

    r = client.get(f"/api/engagements/{e['id']}/findings")
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body) == 2
    assert {row["kind"] for row in body} == {"open_port", "http_endpoint"}
    for row in body:
        assert row["tool"] == "nmap"
        assert row["target"] == "10.0.0.5"
    ep = next(row for row in body if row["kind"] == "http_endpoint")
    assert ep["data"]["url"] == "http://10.0.0.5/?id=1"


def test_engagement_findings_parses_target_url_hostname(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)
    client = TestClient(create_app())
    e = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "nikto", "egress": "direct",
        "args": {"target_url": "http://shop.example/login"},
    })
    sid = r.json()["id"]
    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(scan_id=sid, kind="web_finding", data_json=json.dumps({"message": "x"})))
        s.commit()
    body = client.get(f"/api/engagements/{e['id']}/findings").json()
    assert body[0]["target"] == "shop.example"


def test_engagement_findings_404_for_unknown_engagement(tmp_home):
    client = TestClient(create_app())
    assert client.get("/api/engagements/99999/findings").status_code == 404


def test_engagement_findings_empty_for_engagement_with_no_scans(tmp_home):
    client = TestClient(create_app())
    e = _setup(client)
    r = client.get(f"/api/engagements/{e['id']}/findings")
    assert r.status_code == 200 and r.json() == []
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/api/test_scans_findings_endpoint.py -q`
Expected: the 4 new tests FAIL (404 on the new route → the aggregation ones fail; the 404-test may pass coincidentally).

- [ ] **Step 3: Add the import**

In `src/pentk_api/routers/scans.py`, add near the top imports (after `from pathlib import Path`):
```python
from urllib.parse import urlparse
```

- [ ] **Step 4: Add the endpoint** — insert immediately AFTER the `get_scan_findings` function (after its `return [...]` line, before `@router.get("/scans/{sid}/payload")`):

```python
def _scan_target(scan: Scan):
    try:
        a = json.loads(scan.args_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(a, dict):
        return None
    for k in ("target", "ip", "domain"):
        if a.get(k):
            return a[k]
    u = a.get("target_url")
    if u:
        return urlparse(u).hostname or u
    return None


@router.get("/engagements/{eid}/findings")
def get_engagement_findings(eid: int, session: Session = Depends(get_session)) -> list[dict]:
    """All findings across an engagement's scans, each tagged with the owning
    scan's tool + target. Powers the adversarial-tab 'from recon' dropdowns and
    (later) the PDF report."""
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    rows = session.execute(
        select(Finding, Scan)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Scan.engagement_id == eid)
        .order_by(Finding.id)
    ).all()
    out: list[dict] = []
    for finding, scan in rows:
        try:
            data = json.loads(finding.data_json)
        except (ValueError, TypeError):
            data = {}
        out.append({
            "kind": finding.kind,
            "data": data,
            "tool": scan.tool,
            "target": _scan_target(scan),
        })
    return out
```

- [ ] **Step 5: Run to verify they pass**

Run: `python -m pytest tests/api/test_scans_findings_endpoint.py -q`
Expected: PASS (all, incl. the 4 new).

- [ ] **Step 6: Commit**

```bash
git add src/pentk_api/routers/scans.py tests/api/test_scans_findings_endpoint.py
git commit -m "feat(api): GET /engagements/{eid}/findings (aggregate + tool/target)"
```

---

### Task 2: "From recon" dropdowns in the three adversarial forms (index.html)

**Files:** Modify `src/pentk_web/static/index.html`

- [ ] **Step 1: sqlmap** — in `#sqlmap-form`, immediately after the opening `<form id="sqlmap-form" class="space-y-2">` tag, insert:

```html
        <label class="block text-sm">
          <span class="font-medium">From recon</span>
          <select id="sqlmap-recon-pick" class="block border rounded px-2 py-1 w-full text-xs font-mono"><option value="">— from recon —</option></select>
          <span class="text-xs text-slate-500 block mt-0.5">Pick a URL discovered by Auto-recon (fills the field below).</span>
        </label>
```

- [ ] **Step 2: dalfox** — in `#dalfox-form`, immediately after `<form id="dalfox-form" class="space-y-2">`, insert the same block but with `id="dalfox-recon-pick"`:

```html
        <label class="block text-sm">
          <span class="font-medium">From recon</span>
          <select id="dalfox-recon-pick" class="block border rounded px-2 py-1 w-full text-xs font-mono"><option value="">— from recon —</option></select>
          <span class="text-xs text-slate-500 block mt-0.5">Pick a URL discovered by Auto-recon (fills the field below).</span>
        </label>
```

- [ ] **Step 3: hydra** — in `#hydra-form`, immediately after `<form id="hydra-form" class="space-y-2">`, insert:

```html
        <label class="block text-sm">
          <span class="font-medium">From recon</span>
          <select id="hydra-recon-pick" class="block border rounded px-2 py-1 w-full text-xs font-mono"><option value="">— from recon (ssh/ftp) —</option></select>
          <span class="text-xs text-slate-500 block mt-0.5">Pick an ssh/ftp service discovered by Auto-recon (fills service/host/port).</span>
        </label>
```

> These `<select>`s have no `name` attribute, so they are NOT part of form submission — they only drive prefill.

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(ui): from-recon dropdown on sqlmap/dalfox/hydra forms"
```

---

### Task 3: Wire the pickers (app.js)

**Files:** Modify `src/pentk_web/static/app.js`

- [ ] **Step 1: Add `reconCandidates` + `populateReconPicker` + `wireReconPickers`** — insert just above `function handOffToAdversary(` (which already exists from the nav-groups branch):

```javascript
// Derive sqlmap/dalfox URL candidates + hydra ssh/ftp candidates from
// engagement-findings rows ([{kind,data,tool,target}]).
function reconCandidates(rows) {
  const WEB = new Set([80, 443, 8000, 8080, 8443, 8888]);
  const hasParam = (u) => /[?&][^=&]+=/.test(u);
  const webset = new Set();
  const shells = [];
  const seen = new Set();
  for (const r of rows || []) {
    const d = r.data || {};
    if (r.kind === "archived_url" || r.kind === "http_endpoint" || r.kind === "http_probe") {
      if (d.url && /^https?:\/\//.test(d.url)) webset.add(d.url);
    } else if (r.kind === "open_port") {
      const port = Number(d.port);
      const svc = String(d.service_name || "").toLowerCase();
      const host = r.target;
      if (host && (svc.includes("http") || WEB.has(port))) {
        const https = port === 443 || port === 8443;
        const scheme = https ? "https" : "http";
        const defPort = https ? 443 : 80;
        webset.add(`${scheme}://${port === defPort ? host : host + ":" + port}`);
      }
      if (host && (svc.includes("ssh") || svc.includes("ftp"))) {
        const service = svc.includes("ftp") ? "ftp" : "ssh";
        const key = `${service}|${host}|${port}`;
        if (!seen.has(key)) { seen.add(key); shells.push({ service, host, port }); }
      }
    }
  }
  const webUrls = [...webset].sort((a, b) => (hasParam(b) ? 1 : 0) - (hasParam(a) ? 1 : 0)).slice(0, 50);
  return { webUrls, shellTargets: shells };
}

// Fetch engagement findings and fill a tab's "from recon" <select>.
async function populateReconPicker(tool) {
  const sel = document.getElementById(`${tool}-recon-pick`);
  if (!sel) return;
  const placeholder = tool === "hydra" ? "— from recon (ssh/ftp) —" : "— from recon —";
  sel.innerHTML = `<option value="">${placeholder}</option>`;
  const eid = activeEngagementId();
  if (eid === null) return;
  let rows;
  try {
    const r = await fetch(`/api/engagements/${eid}/findings`);
    if (!r.ok) return;
    rows = await r.json();
  } catch (e) { console.warn("recon picker fetch failed", e); return; }
  const { webUrls, shellTargets } = reconCandidates(rows);
  if (tool === "hydra") {
    for (const s of shellTargets) {
      const o = document.createElement("option");
      o.value = JSON.stringify(s);
      o.textContent = `${s.service} · ${s.host}:${s.port}`;
      sel.appendChild(o);
    }
  } else {
    for (const u of webUrls) {
      const o = document.createElement("option");
      o.value = u; o.textContent = u;
      sel.appendChild(o);
    }
  }
}

// On change, a picker fills its tab's manual fields (never submits).
function wireReconPickers() {
  const fill = (formId, name, val) => {
    const el = document.querySelector(`#${formId} [name="${name}"]`);
    if (el) el.value = val;
  };
  ["sqlmap", "dalfox"].forEach(tool => {
    const sel = document.getElementById(`${tool}-recon-pick`);
    if (sel) sel.addEventListener("change", () => {
      if (sel.value) fill(`${tool}-form`, "target_url", sel.value);
    });
  });
  const h = document.getElementById("hydra-recon-pick");
  if (h) h.addEventListener("change", () => {
    if (!h.value) return;
    let s; try { s = JSON.parse(h.value); } catch (e) { return; }
    fill("hydra-form", "service", s.service);
    fill("hydra-form", "host", s.host);
    fill("hydra-form", "port", String(s.port));
  });
}
wireReconPickers();
```

- [ ] **Step 2: Repopulate on tab open** — in `showTab(name)`, immediately before its closing `}` (after the `.tab-btn` forEach), add:

```javascript
  if (name === "sqlmap" || name === "dalfox" || name === "hydra") populateReconPicker(name);
```

- [ ] **Step 3: Repopulate on engagement change** — after the existing `wireReconPickers();` call (Step 1), add:

```javascript
$("#active-engagement").addEventListener("change", () => {
  ["sqlmap", "dalfox", "hydra"].forEach(t => {
    const pane = document.querySelector(`[data-pane="${t}"]`);
    if (pane && !pane.classList.contains("hidden")) populateReconPicker(t);
  });
});
```

- [ ] **Step 4: Syntax-check**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(ui): populate adversarial 'from recon' dropdowns + fill on select"
```

---

### Task 4: Push + deploy + verify

- [ ] **Step 1: Push**

```bash
git push -u origin feat/recon-prefill
```

- [ ] **Step 2: Build + test (server)**

```bash
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/recon-prefill && git pull --ff-only
docker compose up -d --build
docker compose exec pentk pentk test 2>&1 | tail -3
```
Expected: **506 passed** (502 + 4 new endpoint tests).

- [ ] **Step 3: GUI smoke**

- Run **Auto-recon** against the DVWA target (Direct) so findings exist.
- Open **sqlmap** tab → "From recon" dropdown lists discovered web URLs (e.g. `http://dvwa…`); pick one → the Target URL field fills. Same on **dalfox**.
- If the target had an ssh/ftp port (e.g. a real host), **hydra**'s dropdown lists `ssh · host:22`; pick → service/host/port fill.
- Empty engagement / no recon → dropdown shows only the placeholder (no error).

- [ ] **Step 4: Finish** — mark task complete, then finishing-a-development-branch (ff-merge `feat/recon-prefill` → main — brings the recon-card picker too — push, prune).

---

## Self-review notes

- **Spec coverage:** endpoint ✓ (Task 1, returns `{kind,data,tool,target}`, target from `args_json`); candidate derivation ✓ (Task 3 `reconCandidates`, param-first web URLs, ssh/ftp shells); per-tab dropdowns + showTab repopulate + engagement-change ✓ (Tasks 2–3); never auto-runs ✓ (only fills). Endpoint reused by PDF report ✓ (noted).
- **Deviation from spec:** returns `list[dict]` (no `EngagementFindingOut` Pydantic model) to match the sibling `/scans/{sid}/findings` endpoint's style — simpler, same JSON shape.
- **Type consistency:** field names filled (`target_url` for sqlmap/dalfox; `service`/`host`/`port` for hydra) match those forms' input `name=` attributes. `*-recon-pick` select ids match `populateReconPicker`/`wireReconPickers`. Endpoint row shape `{kind,data,tool,target}` matches `reconCandidates` reads.
