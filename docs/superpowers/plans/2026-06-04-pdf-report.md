# PDF report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `GET /api/engagements/{eid}/report.pdf` — a downloadable per-engagement PDF (exec summary, severity-ranked vulnerability highlights, per-tool findings, embedded gowitness screenshots), rendered from styled HTML via the chromium already in the image.

**Architecture:** A pure `build_report_html(name, rows, shots_dir)` (testable, no chromium) builds the document from the same finding rows the `/engagements/{eid}/findings` endpoint returns (factor a shared `_collect_engagement_findings`); `render_pdf` shells chromium `--print-to-pdf`. The endpoint test monkeypatches `render_pdf` (no chromium in CI).

**Tech Stack:** Python stdlib (`base64`, `html`, `subprocess`), chromium (already installed), FastAPI `FileResponse`.

**Branch:** `feat/pdf-report` off `main`.

---

### Task 1: `report.py` — HTML builder + chromium argv (TDD)

**Files:** Create `src/pentk_api/report.py`; Test `tests/test_report.py`

- [ ] **Step 1: Write failing tests** — `tests/test_report.py`:

```python
from pathlib import Path

from pentk_api.report import build_report_html, _chromium_argv

ROWS = [
    {"kind": "open_port", "data": {"port": 80, "service_name": "http"}, "tool": "nmap", "target": "dvwa"},
    {"kind": "open_port", "data": {"port": 22, "service_name": "ssh"}, "tool": "nmap", "target": "dvwa"},
    {"kind": "vulnerability", "data": {"name": "Low thing", "severity": "low", "matched_at": "http://dvwa/"}, "tool": "nuclei", "target": "dvwa"},
    {"kind": "vulnerability", "data": {"name": "Critical RCE", "severity": "critical", "matched_at": "http://dvwa/x"}, "tool": "nuclei", "target": "dvwa"},
    {"kind": "sql_injection", "data": {"param": "id", "dbms": "MySQL"}, "tool": "sqlmap", "target": "dvwa"},
    {"kind": "credential", "data": {"service": "http-get-form", "host": "dvwa", "port": 80, "username": "admin", "password": "password"}, "tool": "hydra", "target": "dvwa"},
    {"kind": "http_endpoint", "data": {"url": "http://dvwa/admin", "status": 200}, "tool": "ffuf", "target": "dvwa"},
]


def test_build_report_html_has_sections_and_counts():
    html = build_report_html("Engagement One", ROWS, Path("/nonexistent"))
    assert "Engagement One" in html
    assert "<html" in html.lower()
    # exec summary mentions open ports (2)
    assert "Open ports" in html
    # per-tool sections present
    for tool in ("nmap", "nuclei", "sqlmap", "hydra", "ffuf"):
        assert tool in html


def test_build_report_html_orders_vulns_critical_before_low():
    html = build_report_html("E", ROWS, Path("/nonexistent"))
    assert html.index("Critical RCE") < html.index("Low thing")


def test_build_report_html_includes_sqli_cred_xss_in_highlights():
    html = build_report_html("E", ROWS, Path("/nonexistent"))
    assert "SQLi" in html and "id" in html
    assert "admin" in html and "password" in html  # credential


def test_build_report_html_escapes_data():
    rows = [{"kind": "web_finding", "data": {"message": "<script>alert(1)</script>"}, "tool": "nikto", "target": "x"}]
    html = build_report_html("E", rows, Path("/nonexistent"))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_build_report_html_embeds_screenshot(tmp_path):
    shots = tmp_path / "shots"; shots.mkdir()
    (shots / "a.png").write_bytes(b"\x89PNG\r\n\x1a\nFAKE")
    html = build_report_html("E", [], shots)
    assert "data:image/png;base64," in html


def test_chromium_argv_shape():
    argv = _chromium_argv("/t/report.html", "/t/report.pdf")
    assert argv[0] == "chromium"
    assert "--headless=new" in argv and "--no-sandbox" in argv
    assert "--print-to-pdf=/t/report.pdf" in argv
    assert argv[-1] == "file:///t/report.html"
```

- [ ] **Step 2: Run → fail** — `python -m pytest tests/test_report.py -q`.

- [ ] **Step 3: Implement** — `src/pentk_api/report.py`:

```python
"""Engagement PDF report: build styled HTML from finding rows, render via chromium."""
from __future__ import annotations

import base64
import html as _html
import subprocess
from pathlib import Path

from pentk_core.config import _resolve_home

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_SEV_COLOR = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309",
              "low": "#1d4ed8", "info": "#475569", "unknown": "#475569"}


def _esc(v) -> str:
    return _html.escape("" if v is None else str(v))


def _chromium_argv(html_path: str, pdf_path: str) -> list[str]:
    return [
        "chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
        "--no-pdf-header-footer", "--virtual-time-budget=5000",
        f"--print-to-pdf={pdf_path}", f"file://{html_path}",
    ]


def _screenshot_imgs(shots_dir: Path) -> list[str]:
    cells: list[str] = []
    try:
        files = sorted(p for p in shots_dir.glob("*.png") if p.is_file())
    except OSError:
        files = []
    for p in files[:24]:
        try:
            b64 = base64.b64encode(p.read_bytes()).decode("ascii")
        except OSError:
            continue
        cells.append(
            f'<figure class="shot"><img src="data:image/png;base64,{b64}">'
            f'<figcaption>{_esc(p.name)}</figcaption></figure>'
        )
    return cells


def build_report_html(engagement_name: str, rows: list[dict], shots_dir: Path) -> str:
    by_kind: dict[str, list[dict]] = {}
    for r in rows:
        by_kind.setdefault(r["kind"], []).append(r)

    def n(k: str) -> int:
        return len(by_kind.get(k, []))

    # severity tally from real vulnerabilities
    sev = {k: 0 for k in _SEV_RANK}
    for r in by_kind.get("vulnerability", []):
        s = str((r.get("data") or {}).get("severity", "unknown")).lower()
        sev[s if s in sev else "unknown"] += 1

    # highlights: vulnerabilities + sqli + xss + credentials, severity-ranked
    highlights: list[tuple[str, str, str, str]] = []
    for r in by_kind.get("vulnerability", []):
        d = r.get("data") or {}
        highlights.append((str(d.get("severity", "unknown")).lower(),
                           d.get("name") or d.get("template_id") or "vulnerability",
                           d.get("matched_at") or r.get("target") or "", r.get("tool", "")))
    for r in by_kind.get("sql_injection", []):
        d = r.get("data") or {}
        highlights.append(("high", f"SQLi: param {d.get('param')} ({d.get('dbms')})",
                           r.get("target") or "", "sqlmap"))
    for r in by_kind.get("xss", []):
        d = r.get("data") or {}
        highlights.append((str(d.get("severity", "medium")).lower(),
                           f"XSS: param {d.get('param')}", d.get("url") or "", "dalfox"))
    for r in by_kind.get("credential", []):
        d = r.get("data") or {}
        highlights.append(("high", f"Credential {d.get('username')}:{d.get('password')}",
                           f"{d.get('service')} {d.get('host')}:{d.get('port')}", "hydra"))
    highlights.sort(key=lambda h: _SEV_RANK.get(h[0], 5))

    sev_line = " · ".join(f"{k}:{sev[k]}" for k in _SEV_RANK if sev[k]) or "none"
    summary_rows = [
        ("Targets", ", ".join(sorted({r.get("target") for r in rows if r.get("target")})) or "—"),
        ("Open ports", str(n("open_port"))),
        ("Subdomains", str(n("subdomain"))),
        ("Web tech", str(n("web_technology"))),
        ("Paths", str(n("http_endpoint"))),
        ("Vulnerabilities", sev_line),
        ("SQL injection", str(n("sql_injection"))),
        ("XSS", str(n("xss"))),
        ("Credentials", str(n("credential"))),
        ("Screenshots", str(n("screenshot"))),
    ]
    summary_html = "".join(
        f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in summary_rows
    )

    hl_html = "".join(
        f'<tr><td><span class="sev" style="background:{_SEV_COLOR.get(s, "#475569")}">'
        f'{_esc(s)}</span></td><td>{_esc(name)}</td><td class="mono">{_esc(where)}</td>'
        f'<td>{_esc(tool)}</td></tr>'
        for (s, name, where, tool) in highlights
    ) or '<tr><td colspan="4">No vulnerabilities, SQLi, XSS, or credentials found.</td></tr>'

    # per-tool sections
    def _detail(r: dict) -> str:
        d = r.get("data") or {}
        k = r["kind"]
        if k == "open_port":
            return f"{d.get('port')}/{d.get('protocol', 'tcp')} {d.get('service_name', '')}".strip()
        if k == "subdomain":
            return str(d.get("name", ""))
        if k == "web_technology":
            return str(d.get("plugin", ""))
        if k == "http_endpoint":
            return f"{d.get('url') or d.get('path')} ({d.get('status', '?')})"
        if k == "http_probe":
            return f"{d.get('url')} ({d.get('status', '?')}) {d.get('title', '')}".strip()
        if k == "vulnerability":
            return f"[{d.get('severity', '?')}] {d.get('name', '')} {d.get('matched_at', '')}".strip()
        if k == "web_finding":
            return str(d.get("message", ""))
        if k == "archived_url":
            return str(d.get("url", ""))
        if k == "sql_injection":
            return f"param {d.get('param')} — {d.get('dbms')} — dbs {', '.join(d.get('dbs') or [])}"
        if k == "credential":
            return f"{d.get('service')} {d.get('host')}:{d.get('port')} {d.get('username')}:{d.get('password')}"
        if k == "xss":
            return f"[{d.get('severity')}] param {d.get('param')} {d.get('url', '')}".strip()
        if k == "screenshot":
            return f"{d.get('url')} ({d.get('status', '?')})"
        return _html.escape(repr(d))

    by_tool: dict[str, list[dict]] = {}
    for r in rows:
        by_tool.setdefault(r.get("tool", "?"), []).append(r)
    tool_html = ""
    for tool in sorted(by_tool):
        items = "".join(
            f'<li><span class="kind">{_esc(r["kind"])}</span> '
            f'<span class="mono">{_esc(_detail(r))}</span></li>'
            for r in by_tool[tool]
        )
        tool_html += f'<h3>{_esc(tool)} <small>({len(by_tool[tool])})</small></h3><ul>{items}</ul>'

    shots = _screenshot_imgs(shots_dir)
    shots_html = (
        '<h2>Screenshots</h2><div class="shots">' + "".join(shots) + "</div>"
        if shots else ""
    )

    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
      body {{ font: 12px/1.45 -apple-system, system-ui, sans-serif; color:#0f172a; margin:24px; }}
      h1 {{ font-size:22px; margin:0 0 2px; }} h2 {{ font-size:15px; border-bottom:2px solid #e2e8f0; padding-bottom:3px; margin-top:22px; }}
      h3 {{ font-size:13px; margin:12px 0 4px; }} small {{ color:#64748b; }}
      table {{ border-collapse:collapse; width:100%; }} th,td {{ text-align:left; padding:3px 6px; vertical-align:top; }}
      .summary th {{ width:140px; color:#475569; }} .summary tr {{ border-bottom:1px solid #f1f5f9; }}
      .hl th {{ background:#f8fafc; }} .hl td {{ border-bottom:1px solid #f1f5f9; }}
      .sev {{ color:#fff; padding:1px 6px; border-radius:4px; font-size:10px; text-transform:uppercase; }}
      .kind {{ display:inline-block; min-width:96px; color:#64748b; }}
      .mono {{ font-family:ui-monospace, monospace; font-size:11px; word-break:break-all; }}
      ul {{ margin:2px 0 8px; padding-left:18px; }} li {{ margin:1px 0; }}
      .shots {{ display:grid; grid-template-columns:repeat(3,1fr); gap:8px; }}
      .shot img {{ width:100%; border:1px solid #e2e8f0; border-radius:4px; }} .shot figcaption {{ font-size:9px; word-break:break-all; }}
      @page {{ margin:1.4cm; }}
    </style></head><body>
      <h1>pentk report — {_esc(engagement_name)}</h1>
      <div style="color:#64748b">{len(rows)} findings across {len(by_tool)} tools</div>
      <h2>Executive summary</h2><table class="summary">{summary_html}</table>
      <h2>Vulnerability highlights</h2><table class="hl">
        <tr><th>Severity</th><th>Finding</th><th>Where</th><th>Tool</th></tr>{hl_html}</table>
      <h2>Findings by tool</h2>{tool_html}
      {shots_html}
    </body></html>"""


def render_pdf(html: str, eid: int) -> Path:
    out_dir = _resolve_home() / "reports" / str(eid)
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path = out_dir / "report.html"
    pdf_path = out_dir / "report.pdf"
    html_path.write_text(html, encoding="utf-8")
    proc = subprocess.run(_chromium_argv(str(html_path), str(pdf_path)),
                          capture_output=True, timeout=120)
    if not pdf_path.exists():
        raise RuntimeError("chromium failed to render PDF: "
                           + proc.stderr.decode("utf-8", "replace")[:500])
    return pdf_path
```

- [ ] **Step 4: Run → pass** — `python -m pytest tests/test_report.py -q` → 6 passed.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(report): HTML builder + chromium argv for engagement PDF"`

---

### Task 2: report endpoint (refactor shared finding rows)

**Files:** Modify `src/pentk_api/routers/scans.py`; Test `tests/api/test_report_endpoint.py`

- [ ] **Step 1: Failing tests** — `tests/api/test_report_endpoint.py`:

```python
import json

from fastapi.testclient import TestClient

from pentk_api.deps import _engine_and_factory
from pentk_api.main import create_app
from pentk_core.models import Finding


def test_report_pdf_returns_file(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    eid = client.post("/api/engagements", json={"name": "e1"}).json()["id"]
    sid = client.post("/api/scans", json={
        "engagement_id": eid, "tool": "nmap", "egress": "direct",
        "args": {"target": "10.0.0.5"}}).json()["id"]
    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(scan_id=sid, kind="open_port",
                      data_json=json.dumps({"port": 80, "service_name": "http"})))
        s.commit()

    # Avoid invoking chromium in the test — fake the render.
    def _fake_render(html, e):
        from pathlib import Path
        from pentk_core.config import _resolve_home
        p = _resolve_home() / "reports" / str(e)
        p.mkdir(parents=True, exist_ok=True)
        f = p / "report.pdf"; f.write_bytes(b"%PDF-1.4 fake")
        assert "e1" in html  # the engagement name reached the builder
        return f
    monkeypatch.setattr(scans_router.report, "render_pdf", _fake_render)

    r = client.get(f"/api/engagements/{eid}/report.pdf")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF")


def test_report_pdf_404_for_unknown_engagement(tmp_home):
    client = TestClient(create_app())
    assert client.get("/api/engagements/99999/report.pdf").status_code == 404
```

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Refactor + endpoint** — in `src/pentk_api/routers/scans.py`:
  - add import near the top: `from pentk_api import report`
  - Replace the body of `get_engagement_findings` so the row-building is a reusable helper. Find:
    ```python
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
    and replace with:
    ```python
        return _collect_engagement_findings(session, eid)
    ```
  - add the helper just above `get_engagement_findings`:
    ```python
    def _collect_engagement_findings(session: Session, eid: int) -> list[dict]:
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
            out.append({"kind": finding.kind, "data": data,
                        "tool": scan.tool, "target": _scan_target(scan)})
        return out
    ```
  - add the report endpoint after `get_engagement_findings`:
    ```python
    @router.get("/engagements/{eid}/report.pdf")
    def get_engagement_report(eid: int, session: Session = Depends(get_session)):
        eng = session.get(Engagement, eid)
        if eng is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
        rows = _collect_engagement_findings(session, eid)
        shots_dir = _resolve_home() / "screenshots" / "gowitness" / str(eid)
        html = report.build_report_html(eng.name, rows, shots_dir)
        try:
            pdf_path = report.render_pdf(html, eid)
        except Exception as e:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"PDF render failed: {e}")
        return FileResponse(str(pdf_path), media_type="application/pdf",
                            filename=f"pentk-report-{eid}.pdf")
    ```
    (`FileResponse`, `_resolve_home`, `Engagement`, `status`, `select`, `Finding`, `Scan` are already imported in scans.py.)

- [ ] **Step 4: Run → pass** — `python -m pytest tests/api/test_report_endpoint.py tests/api/test_scans_findings_endpoint.py -q` (the refactor keeps the findings tests green).

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(api): GET /engagements/{eid}/report.pdf (chromium-rendered)"`

---

### Task 3: Frontend — Download PDF button

**Files:** Modify `src/pentk_web/static/app.js`

- [ ] **Step 1: Add the button to the recon Findings card** — in `renderReconReport`, change the final `el.innerHTML = ...` line so the heading carries a download link. Find:
```javascript
  el.innerHTML = `<h3 class="font-semibold text-base mb-1">Findings summary</h3>${lines.join("")}${exploitList}${pathsList}${archivedList}${shotsGrid}${handoffHtml}`;
```
replace with:
```javascript
  const eidNow = activeEngagementId();
  const dl = eidNow != null
    ? `<a href="/api/engagements/${eidNow}/report.pdf" target="_blank" rel="noopener" class="float-right text-xs bg-blue-600 text-white px-2 py-1 rounded">⬇ PDF report</a>`
    : "";
  el.innerHTML = `${dl}<h3 class="font-semibold text-base mb-1">Findings summary</h3>${lines.join("")}${exploitList}${pathsList}${archivedList}${shotsGrid}${handoffHtml}`;
```

- [ ] **Step 2: Syntax-check** — `node --check src/pentk_web/static/app.js` → exit 0.

- [ ] **Step 3: Commit** — `git add -A && git commit -m "feat(ui): Download PDF report button on the recon Findings card"`

---

### Task 4: Push + deploy + verify

- [ ] **Step 1: Push** — `git push -u origin feat/pdf-report`

- [ ] **Step 2: Build + test (server)**

```bash
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/pdf-report && git pull --ff-only
docker compose up -d --build
docker compose exec pentk pentk test 2>&1 | tail -3
docker compose exec pentk chromium --version
```
Expected: **528 passed** (520 + 8: 6 report builder + 2 endpoint); chromium prints a version.

- [ ] **Step 3: Verify a real render in-container** (chromium actually runs):
```bash
docker compose exec pentk python -c "
from pentk_api.report import build_report_html, render_pdf
from pathlib import Path
html = build_report_html('Smoke', [{'kind':'open_port','data':{'port':80},'tool':'nmap','target':'dvwa'}], Path('/nonexistent'))
p = render_pdf(html, 99999)
print('PDF bytes:', p.stat().st_size)
"
```
Expect a non-trivial byte count (a real PDF). If chromium errors on sandbox, note it — may need `--no-sandbox` (already in argv) or a `chromium` vs `chromium-browser` path tweak.

- [ ] **Step 4: GUI smoke** — run Auto-recon on a target, then click **⬇ PDF report** on the Findings card → a PDF downloads with the summary + per-tool + (if any) screenshots.

- [ ] **Step 5: Finish** — mark task #38 complete, then finishing-a-development-branch (ff-merge, push, prune).

---

## Self-review notes

- **Spec coverage (deliverable §6):** endpoint `report.pdf` ✓; chromium `--print-to-pdf` ✓; exec summary + severity-ranked highlights + per-tool sections + base64 screenshots ✓ (Task 1); `build_report_html` pure + unit-tested, `_chromium_argv` tested, `render_pdf` chromium-only (endpoint test monkeypatches it) ✓; Download button ✓ (Task 3); reuses the engagement-findings aggregation ✓ (shared `_collect_engagement_findings`).
- **Type consistency:** endpoint passes `(eng.name, rows, shots_dir)` to `build_report_html`; `render_pdf(html, eid)` matches; rows are the `{kind,data,tool,target}` dicts the findings helper returns; `_detail` handles every finding kind in the codebase.
- **chromium-in-test avoided:** endpoint test monkeypatches `scans_router.report.render_pdf`; the real render is checked manually in Task 4 Step 3.
