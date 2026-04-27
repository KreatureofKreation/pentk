"""Tests for GET /api/scans/{sid}/findings."""
import json

from fastapi.testclient import TestClient

from pentk_api.deps import _engine_and_factory
from pentk_api.main import create_app
from pentk_core.models import Engagement, Finding, Scan


def _setup(client):
    e = client.post("/api/engagements", json={"name": "e1"}).json()
    return e


def test_findings_endpoint_returns_persisted_findings(tmp_home, monkeypatch):
    """Findings persisted by the runner should be returned in id order."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "nmap",
        "egress": "direct",
        "args": {"target": "127.0.0.1"},
    })
    sid = r.json()["id"]

    # Persist two findings directly via the same DB factory the API uses.
    _, Factory = _engine_and_factory()
    with Factory() as s:
        for port in (22, 80):
            s.add(Finding(
                scan_id=sid, kind="open_port",
                data_json=json.dumps({"port": port, "state": "open"}),
            ))
        s.commit()

    r = client.get(f"/api/scans/{sid}/findings")
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body) == 2
    assert body[0]["kind"] == "open_port"
    assert body[0]["data"] == {"port": 22, "state": "open"}
    assert body[1]["data"] == {"port": 80, "state": "open"}


def test_findings_endpoint_returns_404_for_unknown_scan(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/scans/99999/findings")
    assert r.status_code == 404


def test_findings_endpoint_empty_list_for_scan_with_no_findings(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "nmap",
        "egress": "direct",
        "args": {"target": "127.0.0.1"},
    })
    sid = r.json()["id"]

    r = client.get(f"/api/scans/{sid}/findings")
    assert r.status_code == 200
    assert r.json() == []
