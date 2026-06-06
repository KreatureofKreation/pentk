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

    sev = {k: 0 for k in _SEV_RANK}
    for r in by_kind.get("vulnerability", []):
        s = str((r.get("data") or {}).get("severity", "unknown")).lower()
        sev[s if s in sev else "unknown"] += 1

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
        ("Wireless APs", str(n("wifi_ap"))),
        ("WiFi clients", str(n("wifi_client"))),
        ("Live hosts", str(n("live_host"))),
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
        if k == "wifi_ap":
            return f"{d.get('ssid')} [{d.get('security')}] ch{d.get('channel')} {d.get('bssid')} ({d.get('signal')})"
        if k == "wifi_client":
            return f"{d.get('mac')} -> {d.get('bssid')} probes: {d.get('probes', '')}".strip()
        if k == "live_host":
            v = f" ({d.get('vendor')})" if d.get("vendor") else ""
            return f"{d.get('ip')} {d.get('hostname', '')}{v}".strip()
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
