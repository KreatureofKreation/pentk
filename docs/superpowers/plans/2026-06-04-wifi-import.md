# WiFi scan import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ingest an airodump-ng CSV (passive AX200 capture, run on the host) into pentk — parse to `wifi_ap`/`wifi_client` findings under a synthetic `wifi-import` scan, view + teach in a WiFi tab, and include in the PDF report.

**Architecture:** Pure `parse_airodump_csv` (testable). A `POST /engagements/{eid}/wifi-import` endpoint creates a normal `Scan(tool="wifi-import")` + the Finding rows, so the data flows into the existing findings endpoint + PDF report for free. Frontend adds a WiFi tab (paste box → tables + WPA2/WPA3 teaching).

**Tech Stack:** Python stdlib, FastAPI, SQLAlchemy, vanilla JS.

**Branch:** `feat/wifi-import` off `main`.

---

### Task 1: `parse_airodump_csv` (TDD)

**Files:** Create `src/pentk_runner/wifi.py`; Test `tests/test_wifi.py`

- [ ] **Step 1: Failing tests** — `tests/test_wifi.py`:

```python
from pentk_runner.wifi import parse_airodump_csv

SAMPLE = """\

BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2024-01-01 10:00:00, 2024-01-01 10:05:00,  6,  130, WPA2, CCMP, PSK, -42,  500,   10,   0.  0.  0.  0,   7, HomeNet,
11:22:33:44:55:66, 2024-01-01 10:00:00, 2024-01-01 10:05:00, 36,  866, WPA3, CCMP, SAE, -55,  200,    0,   0.  0.  0.  0,   8, Office5G,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:88:77:66:55:44, 2024-01-01 10:01:00, 2024-01-01 10:05:00, -60,  120, AA:BB:CC:DD:EE:FF,
DE:AD:BE:EF:00:01, 2024-01-01 10:02:00, 2024-01-01 10:05:00, -70,   30, (not associated), HomeNet,FreeWiFi
"""


def test_parse_aps():
    findings = parse_airodump_csv(SAMPLE)
    aps = [f for f in findings if f.kind == "wifi_ap"]
    assert len(aps) == 2
    by_ssid = {a.data["ssid"]: a.data for a in aps}
    assert by_ssid["HomeNet"]["security"] == "WPA2"
    assert by_ssid["HomeNet"]["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert by_ssid["HomeNet"]["channel"] == "6"
    assert by_ssid["Office5G"]["security"] == "WPA3"
    assert by_ssid["Office5G"]["auth"] == "SAE"


def test_parse_clients():
    findings = parse_airodump_csv(SAMPLE)
    clients = [f for f in findings if f.kind == "wifi_client"]
    assert len(clients) == 2
    assoc = next(c for c in clients if c.data["mac"] == "99:88:77:66:55:44")
    assert assoc.data["bssid"] == "AA:BB:CC:DD:EE:FF"
    free = next(c for c in clients if c.data["mac"] == "DE:AD:BE:EF:00:01")
    assert free.data["bssid"] == "(not associated)"
    assert "HomeNet" in free.data["probes"] and "FreeWiFi" in free.data["probes"]


def test_parse_empty():
    assert parse_airodump_csv("") == []
    assert parse_airodump_csv("   \n  ") == []
```

- [ ] **Step 2: Run → fail** — `python -m pytest tests/test_wifi.py -q`.

- [ ] **Step 3: Implement** — `src/pentk_runner/wifi.py`:

```python
"""Parse an airodump-ng CSV (passive WiFi capture) into findings.

airodump CSV has two sections: APs, then a 'Station MAC,' header and the
stations. pentk only ingests this file — it never drives the radio.
"""
from __future__ import annotations

from pentk_runner.tools.base import Finding


def parse_airodump_csv(text: str) -> list[Finding]:
    if not text or not text.strip():
        return []
    lines = text.splitlines()
    sta_idx = None
    for i, ln in enumerate(lines):
        if ln.strip().lower().startswith("station mac"):
            sta_idx = i
            break
    ap_lines = lines[:sta_idx] if sta_idx is not None else lines
    sta_lines = lines[sta_idx + 1:] if sta_idx is not None else []

    findings: list[Finding] = []
    for ln in ap_lines:
        s = ln.strip()
        if not s or s.lower().startswith("bssid"):
            continue
        cols = [c.strip() for c in s.split(",")]
        if len(cols) < 14 or not cols[0]:
            continue
        findings.append(Finding(kind="wifi_ap", data={
            "bssid": cols[0],
            "channel": cols[3],
            "security": cols[5],
            "cipher": cols[6],
            "auth": cols[7],
            "signal": cols[8],
            "ssid": cols[13] or "(hidden)",
        }, host_address=cols[0]))

    for ln in sta_lines:
        s = ln.strip()
        if not s or s.lower().startswith("station mac"):
            continue
        cols = [c.strip() for c in s.split(",")]
        if len(cols) < 6 or not cols[0]:
            continue
        probes = ", ".join(c for c in (x.strip() for x in cols[6:]) if c)
        findings.append(Finding(kind="wifi_client", data={
            "mac": cols[0],
            "bssid": cols[5],
            "signal": cols[3],
            "probes": probes,
        }, host_address=cols[0]))
    return findings
```

- [ ] **Step 4: Run → pass** — `python -m pytest tests/test_wifi.py -q` → 3 passed.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(wifi): parse_airodump_csv -> wifi_ap/wifi_client findings"`

---

### Task 2: import endpoint (synthetic scan)

**Files:** Modify `src/pentk_api/schemas.py`, `src/pentk_api/main.py`; Create `src/pentk_api/routers/wifi.py`; Test `tests/api/test_wifi_import_endpoint.py`

- [ ] **Step 1: Failing tests** — `tests/api/test_wifi_import_endpoint.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app

CSV = """\

BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, t, t, 6, 130, WPA2, CCMP, PSK, -42, 500, 10, 0.0.0.0, 7, HomeNet,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:88:77:66:55:44, t, t, -60, 120, AA:BB:CC:DD:EE:FF,
"""


def _eid(client):
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_wifi_import_creates_findings(tmp_home):
    client = TestClient(create_app())
    eid = _eid(client)
    r = client.post(f"/api/engagements/{eid}/wifi-import", json={"csv": CSV})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ap_count"] == 1 and body["client_count"] == 1
    # findings flow into the engagement endpoint
    rows = client.get(f"/api/engagements/{eid}/findings").json()
    kinds = sorted(row["kind"] for row in rows)
    assert kinds == ["wifi_ap", "wifi_client"]
    ap = next(row for row in rows if row["kind"] == "wifi_ap")
    assert ap["tool"] == "wifi-import" and ap["data"]["ssid"] == "HomeNet"


def test_wifi_import_404(tmp_home):
    client = TestClient(create_app())
    assert client.post("/api/engagements/99999/wifi-import", json={"csv": CSV}).status_code == 404
```

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Schemas** — in `src/pentk_api/schemas.py`, after `LoginOut`, add:

```python
class WifiImportIn(BaseModel):
    csv: str


class WifiImportOut(BaseModel):
    scan_id: int
    ap_count: int
    client_count: int
```

- [ ] **Step 4: Router** — `src/pentk_api/routers/wifi.py`:

```python
"""WiFi scan import: ingest an airodump-ng CSV as findings."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import WifiImportIn, WifiImportOut
from pentk_core.db import utcnow
from pentk_core.models import Engagement, Finding, Scan
from pentk_runner.wifi import parse_airodump_csv

router = APIRouter()


@router.post("/engagements/{eid}/wifi-import", response_model=WifiImportOut)
def wifi_import(eid: int, body: WifiImportIn,
                session: Session = Depends(get_session)) -> WifiImportOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    findings = parse_airodump_csv(body.csv)
    now = utcnow()
    scan = Scan(
        engagement_id=eid, host_id=None, tool="wifi-import",
        args_json="{}", command="(imported airodump CSV)", egress="direct",
        status="done", started_at=now, finished_at=now,
    )
    session.add(scan)
    session.flush()  # assign scan.id
    ap = cl = 0
    for f in findings:
        session.add(Finding(scan_id=scan.id, kind=f.kind, data_json=json.dumps(f.data)))
        if f.kind == "wifi_ap":
            ap += 1
        elif f.kind == "wifi_client":
            cl += 1
    session.commit()
    return WifiImportOut(scan_id=scan.id, ap_count=ap, client_count=cl)
```

- [ ] **Step 5: Register** — in `src/pentk_api/main.py`: add `wifi` to the `from pentk_api.routers import (...)` tuple (after `screenshots,`), and after the screenshots include line add:
```python
    app.include_router(wifi.router, prefix="/api")
```

- [ ] **Step 6: Run → pass** — `python -m pytest tests/api/test_wifi_import_endpoint.py -q` → 2 passed.

- [ ] **Step 7: Commit** — `git add -A && git commit -m "feat(api): POST /engagements/{eid}/wifi-import (airodump CSV -> findings)"`

---

### Task 3: PDF report — wireless detail + counts

**Files:** Modify `src/pentk_api/report.py`; Test `tests/test_report.py`

- [ ] **Step 1: Failing test** — append to `tests/test_report.py`:

```python
def test_report_includes_wifi():
    rows = [
        {"kind": "wifi_ap", "data": {"ssid": "HomeNet", "bssid": "AA:BB", "channel": "6", "security": "WPA2", "signal": "-42"}, "tool": "wifi-import", "target": None},
        {"kind": "wifi_client", "data": {"mac": "99:88", "bssid": "AA:BB", "probes": "HomeNet"}, "tool": "wifi-import", "target": None},
    ]
    html = build_report_html("E", rows, Path("/nonexistent"))
    assert "Wireless APs" in html
    assert "HomeNet" in html and "WPA2" in html
    assert "wifi-import" in html
```
(`build_report_html` and `Path` are already imported at the top of `tests/test_report.py`.)

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Implement** — in `src/pentk_api/report.py`:
  - In `build_report_html`, in the `summary_rows` list, add two entries before `("Screenshots", ...)`:
    ```python
        ("Wireless APs", str(n("wifi_ap"))),
        ("WiFi clients", str(n("wifi_client"))),
    ```
  - In the `_detail` function, before the final `return _html.escape(repr(d))`, add:
    ```python
        if k == "wifi_ap":
            return f"{d.get('ssid')} [{d.get('security')}] ch{d.get('channel')} {d.get('bssid')} ({d.get('signal')})"
        if k == "wifi_client":
            return f"{d.get('mac')} -> {d.get('bssid')} probes: {d.get('probes', '')}".strip()
    ```

- [ ] **Step 4: Run → pass** — `python -m pytest tests/test_report.py -q`.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(report): wireless AP/client detail + counts"`

---

### Task 4: Frontend — WiFi tab

**Files:** Modify `src/pentk_web/static/index.html`, `src/pentk_web/static/app.js`

- [ ] **Step 1: Nav button** — in `index.html`, after the `data-tab="gau"` button (recon-passive group), add:
```html
    <button data-tab="wifi" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">WiFi</button>
```

- [ ] **Step 2: Tab pane** — add a new `<section>` near the other panes (e.g. right after the gau section's closing `</section>`, or anywhere among the `data-pane` sections):
```html
    <!-- wifi -->
    <section data-pane="wifi" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">WiFi import <span class="text-sm font-normal text-slate-500">(airodump CSV)</span></h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">How to capture (on the server host)</summary>
        <p class="mt-2">pentk can't use the radio itself — capture on the host, paste the CSV here. The Intel AX200 does <em>passive monitor</em> (APs + clients; no injection/attacks).</p>
        <pre class="term mt-2">sudo apt install -y aircrack-ng iw
sudo airmon-ng check kill
sudo airmon-ng start wlp3s0
sudo timeout 30 airodump-ng -w /tmp/wifi --output-format csv --write-interval 5 wlp3s0mon
# then: cat /tmp/wifi-01.csv   (copy it, paste below)
sudo airmon-ng stop wlp3s0mon</pre>
        <h4 class="font-semibold mt-3 mb-1">WPA2 vs WPA3 (what you're seeing)</h4>
        <ul class="list-disc list-inside space-y-1">
          <li><b>Open / WEP</b> — no/weak crypto. WEP is broken.</li>
          <li><b>WPA2 (PSK)</b> — 4-way handshake; capturable, offline-crackable with a weak passphrase.</li>
          <li><b>WPA3 (SAE / Dragonfly)</b> — no crackable handshake, forward secrecy, mandatory PMF. Resists the WPA2 attack.</li>
          <li><b>WPA2/WPA3 transition</b> — speaks both → downgrade-attack surface.</li>
        </ul>
      </details>
      <form id="wifi-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Paste airodump-ng CSV</span>
          <textarea name="csv" rows="6" required placeholder="BSSID, First time seen, ... ESSID, Key&#10;..." class="block border rounded px-2 py-1 w-full font-mono text-xs"></textarea>
        </label>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Import</button>
      </form>
      <div id="wifi-status" class="text-sm"></div>
      <div id="wifi-aps"></div>
      <div id="wifi-clients"></div>
    </section>
```

- [ ] **Step 3: JS** — in `app.js`, add near the other wiring (top level, after `wireReconPickers();` or anywhere a sibling form-wiring lives):
```javascript
(function wireWifiImport() {
  const form = document.getElementById("wifi-form");
  if (!form) return;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const eid = requireEngagement();
    if (eid === null) return;
    const csv = form.csv.value;
    const status = document.getElementById("wifi-status");
    status.textContent = "Importing…";
    let r;
    try {
      r = await fetch(`/api/engagements/${eid}/wifi-import`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ csv }),
      });
    } catch (e) { status.textContent = "✗ request failed"; return; }
    if (!r.ok) { status.textContent = "✗ " + await formatApiError(r); return; }
    const data = await r.json();
    status.textContent = `✓ imported ${data.ap_count} APs, ${data.client_count} clients`;
    const findings = await (await fetch(`/api/scans/${data.scan_id}/findings`)).json();
    renderWifi(findings);
  });
})();

function renderWifi(findings) {
  const aps = findings.filter(f => f.kind === "wifi_ap");
  const clients = findings.filter(f => f.kind === "wifi_client");
  const secClass = (s) => {
    const v = String(s || "").toUpperCase();
    if (v.includes("WPA3")) return "text-green-700";
    if (v.includes("WPA2")) return "text-amber-700";
    return "text-red-700"; // open / WEP / unknown
  };
  const apRows = aps.map(f => {
    const d = f.data || {};
    return `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.ssid || "?")}</td>
      <td class="px-2 py-1 font-mono text-xs ${secClass(d.security)}">${escapeHtml(d.security || "?")}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.channel || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.bssid || "")}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.signal || "")}</td></tr>`;
  }).join("");
  document.getElementById("wifi-aps").innerHTML = aps.length
    ? `<h3 class="font-semibold mt-2">Access points (${aps.length})</h3>
       <table class="w-full text-sm"><tbody>
       <tr class="text-left text-xs text-slate-500"><th class="px-2">SSID</th><th class="px-2">Security</th><th class="px-2">Ch</th><th class="px-2">BSSID</th><th class="px-2">Signal</th></tr>
       ${apRows}</tbody></table>`
    : '<div class="text-sm text-slate-500">No APs parsed — paste an airodump CSV.</div>';
  const clRows = clients.map(f => {
    const d = f.data || {};
    return `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.mac || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.bssid || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.probes || "")}</td></tr>`;
  }).join("");
  document.getElementById("wifi-clients").innerHTML = clients.length
    ? `<h3 class="font-semibold mt-3">Clients (${clients.length})</h3>
       <table class="w-full text-sm"><tbody>
       <tr class="text-left text-xs text-slate-500"><th class="px-2">Device MAC</th><th class="px-2">Associated AP</th><th class="px-2">Probes</th></tr>
       ${clRows}</tbody></table>`
    : "";
}
```

- [ ] **Step 4: Syntax-check** — `node --check src/pentk_web/static/app.js` → exit 0.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(ui): WiFi import tab (paste airodump CSV -> AP/client tables + teaching)"`

---

### Task 5: Push + deploy + verify

- [ ] **Step 1: Push** — `git push -u origin feat/wifi-import`

- [ ] **Step 2: Build + test (server)**

```bash
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/wifi-import && git pull --ff-only
docker compose up -d --build
docker compose exec pentk pentk test 2>&1 | tail -3
```
Expected: **~536 passed** (528 + 8: 3 parser + 2 endpoint + 1 report + the existing ones unaffected; exact count will land around there).

- [ ] **Step 3: Real capture + import (host)**

```bash
sudo apt install -y aircrack-ng iw
sudo airmon-ng check kill
sudo airmon-ng start wlp3s0
sudo timeout 30 airodump-ng -w /tmp/wifi --output-format csv --write-interval 5 wlp3s0mon
sudo airmon-ng stop wlp3s0mon
sed -n '1,40p' /tmp/wifi-01.csv
```
Copy the CSV, open the **WiFi** tab in the GUI, paste, **Import** → AP table (encryption-coloured) + client table render; `✓ imported N APs, M clients`. Then open the PDF report → a Wireless section / wifi entries appear.

> If the parser miscounts (the AX200's airodump build uses a slightly different column order), paste the real CSV head and the parser's column indices get a quick fix.

- [ ] **Step 4: Finish** — mark task #42 complete, then finishing-a-development-branch (ff-merge, push, prune).

---

## Self-review notes

- **Spec coverage:** parser ✓ (Task 1); synthetic-scan persistence → auto-flows to findings endpoint + report ✓ (Task 2); report detail + counts ✓ (Task 3); WiFi tab w/ capture recipe + paste + tables + WPA2/WPA3 teaching ✓ (Task 4). `.cap` handshake parsing explicitly deferred (not in any task).
- **Type consistency:** `parse_airodump_csv` returns `Finding(kind="wifi_ap"|"wifi_client", data={...})`; the endpoint persists `kind`+`data_json`; `report._detail` + `renderWifi` read the same `data` keys (ssid/security/channel/bssid/signal; mac/bssid/probes). `WifiImportIn{csv}` / `WifiImportOut{scan_id,ap_count,client_count}` match the router + frontend.
- **No `ScanIn.tool` change:** the synthetic Scan is created directly (not via `/scans`), so `"wifi-import"` needn't be in the `ScanIn` Literal.
