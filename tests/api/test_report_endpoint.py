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

    def _fake_render(html, e):
        from pathlib import Path  # noqa: F401
        from pentk_core.config import _resolve_home
        p = _resolve_home() / "reports" / str(e)
        p.mkdir(parents=True, exist_ok=True)
        f = p / "report.pdf"
        f.write_bytes(b"%PDF-1.4 fake")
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
