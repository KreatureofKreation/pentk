"""Tests for GET /api/scans/{sid}/payload."""
import json
import os
from pathlib import Path

from fastapi.testclient import TestClient

from pentk_api.deps import _engine_and_factory
from pentk_api.main import create_app
from pentk_core.models import Finding


def _setup(client):
    e = client.post("/api/engagements", json={"name": "e1"}).json()
    return e


def _create_msfvenom_scan(client, eid):
    r = client.post("/api/scans", json={
        "engagement_id": eid,
        "tool": "msfvenom",
        "egress": "direct",
        "args": {
            "payload_type": "linux/x64/shell_reverse_tcp",
            "format": "elf",
            "lhost": "127.0.0.1",
            "lport": 4444,
            "out_filename": "rev.elf",
        },
    })
    assert r.status_code == 202, r.text
    return r.json()["id"]


def test_payload_download_returns_file_bytes(tmp_home, monkeypatch, tmp_path):
    """Streams the payload file recorded by the msfvenom payload_binary finding."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    # Must live under <PENTK_HOME>/payloads/ to satisfy the containment check.
    payloads_root = Path(os.environ["PENTK_HOME"]) / "payloads" / "1"
    payloads_root.mkdir(parents=True, exist_ok=True)
    payload_path = payloads_root / "rev.elf"
    payload_path.write_bytes(b"\x7fELF FAKE BINARY")

    client = TestClient(create_app())
    e = _setup(client)
    sid = _create_msfvenom_scan(client, e["id"])

    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(
            scan_id=sid, kind="payload_binary",
            data_json=json.dumps({
                "path": str(payload_path),
                "payload_type": "linux/x64/shell_reverse_tcp",
                "format": "elf",
                "lhost": "127.0.0.1",
                "lport": 4444,
                "size_bytes": 16,
            }),
        ))
        s.commit()

    r = client.get(f"/api/scans/{sid}/payload")
    assert r.status_code == 200, r.text
    assert r.content == b"\x7fELF FAKE BINARY"
    assert "rev.elf" in r.headers.get("content-disposition", "")


def test_payload_download_404_when_no_finding(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e = _setup(client)
    sid = _create_msfvenom_scan(client, e["id"])

    r = client.get(f"/api/scans/{sid}/payload")
    assert r.status_code == 404


def test_payload_download_404_when_path_outside_payloads_root(tmp_home, monkeypatch, tmp_path):
    """Path-traversal guard: a Finding pointing outside <PENTK_HOME>/payloads/ must 404."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    # Real file, but located OUTSIDE the payloads root (tmp_path itself, which
    # is the PENTK_HOME root, not PENTK_HOME/payloads/).
    evil_path = tmp_path / "evil.bin"
    evil_path.write_bytes(b"DO NOT SERVE")

    client = TestClient(create_app())
    e = _setup(client)
    sid = _create_msfvenom_scan(client, e["id"])

    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(
            scan_id=sid, kind="payload_binary",
            data_json=json.dumps({
                "path": str(evil_path),
                "payload_type": "linux/x64/shell_reverse_tcp",
                "format": "elf",
                "lhost": "127.0.0.1",
                "lport": 4444,
                "size_bytes": 12,
            }),
        ))
        s.commit()

    r = client.get(f"/api/scans/{sid}/payload")
    assert r.status_code == 404
    assert r.json()["detail"] == "payload outside payloads root"


def test_payload_download_404_when_file_missing_on_disk(tmp_home, monkeypatch, tmp_path):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e = _setup(client)
    sid = _create_msfvenom_scan(client, e["id"])

    missing_path = tmp_path / "does_not_exist.elf"

    _, Factory = _engine_and_factory()
    with Factory() as s:
        s.add(Finding(
            scan_id=sid, kind="payload_binary",
            data_json=json.dumps({
                "path": str(missing_path),
                "payload_type": "linux/x64/shell_reverse_tcp",
                "format": "elf",
                "lhost": "127.0.0.1",
                "lport": 4444,
                "size_bytes": 16,
            }),
        ))
        s.commit()

    r = client.get(f"/api/scans/{sid}/payload")
    assert r.status_code == 404
