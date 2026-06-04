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
    # Insert in reverse port order — port 80 gets the lower id, port 22 the
    # higher — so the endpoint's order_by(Finding.id) is what produces the
    # 80-then-22 sequence we assert. Without order_by the test would still
    # pass on most backends but for the wrong reason.
    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(
            scan_id=sid, kind="open_port",
            data_json=json.dumps({"port": 80, "state": "open"}),
        ))
        s.commit()
        s.add(Finding(
            scan_id=sid, kind="open_port",
            data_json=json.dumps({"port": 22, "state": "open"}),
        ))
        s.commit()

    r = client.get(f"/api/scans/{sid}/findings")
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body) == 2
    assert body[0]["kind"] == "open_port"
    assert body[0]["data"] == {"port": 80, "state": "open"}
    assert body[1]["data"] == {"port": 22, "state": "open"}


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
