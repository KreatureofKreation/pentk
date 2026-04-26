import time

import pytest
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _setup(client):
    e = client.post("/api/engagements", json={"name": "e1"}).json()
    h = client.post(f"/api/engagements/{e['id']}/hosts", json={"address": "127.0.0.1"}).json()
    return e, h


def test_start_nmap_scan_validates_target(tmp_home):
    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "nmap",
        "args": {"target": "10.0.0.1; rm", "timing": "T2"},
        "egress": "direct",
    })
    assert r.status_code == 400


def test_start_nmap_scan_creates_row_with_redacted_command(tmp_home, monkeypatch):
    # Stub the runner so we don't actually exec nmap during this test.
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "host_id": h["id"],
        "tool": "nmap",
        "args": {"target": "127.0.0.1", "timing": "T2"},
        "egress": "direct",
    })
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    assert r.json()["status"] == "queued"

    r = client.get(f"/api/scans/{sid}")
    assert r.status_code == 200
    assert r.json()["tool"] == "nmap"
    assert "127.0.0.1" in r.json()["command"]


def test_start_scan_unknown_tool_400(tmp_home):
    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "fakecat-9000",
        "args": {"target": "127.0.0.1"},
        "egress": "direct",
    })
    assert r.status_code == 422  # pydantic Literal rejects


def test_get_scan_output(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "host_id": h["id"],
        "tool": "nmap",
        "args": {"target": "127.0.0.1"},
        "egress": "direct",
    })
    sid = r.json()["id"]
    r = client.get(f"/api/scans/{sid}/output")
    assert r.status_code == 200
    assert r.json() == []  # no output yet because runner is stubbed


@pytest.mark.integration
def test_real_nmap_against_localhost_runs(tmp_home):
    """Integration: actually run nmap against 127.0.0.1. Requires nmap binary.

    Skipped by default per the network-quiet workflow. Opt in with
    `pytest -m integration` when you want to verify the runner end-to-end.
    """
    import shutil
    if not shutil.which("nmap"):
        pytest.skip("nmap not installed")
    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "host_id": h["id"],
        "tool": "nmap",
        "args": {"target": "127.0.0.1", "ports": "22", "timing": "T4"},
        "egress": "direct",
    })
    sid = r.json()["id"]

    deadline = time.time() + 30
    while time.time() < deadline:
        r = client.get(f"/api/scans/{sid}")
        if r.json()["status"] in {"done", "error"}:
            break
        time.sleep(0.5)
    assert r.json()["status"] in {"done", "error"}
    out = client.get(f"/api/scans/{sid}/output").json()
    assert any("Nmap" in line["chunk"] or "127.0.0.1" in line["chunk"] for line in out)


def test_websocket_streams_existing_output_then_closes(tmp_home, monkeypatch):
    """We send pre-existing scan_output rows on connect, then close on done."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "host_id": h["id"],
        "tool": "nmap", "args": {"target": "127.0.0.1"}, "egress": "direct",
    })
    sid = r.json()["id"]

    # Manually mark scan done and insert some output rows so the WS has something to replay.
    from datetime import datetime, timezone
    from pentk_api.deps import _engine_and_factory
    from pentk_core.models import Scan, ScanOutput
    _, Factory = _engine_and_factory()
    with Factory() as s:
        scan = s.get(Scan, sid)
        scan.status = "done"
        scan.exit_code = 0
        s.add(ScanOutput(scan_id=sid, stream="stdout", chunk="hello world", ts=datetime.now(timezone.utc)))
        s.commit()

    with client.websocket_connect(f"/ws/scans/{sid}") as ws:
        msg = ws.receive_json()
        assert msg["stream"] == "stdout"
        assert msg["chunk"] == "hello world"
        # Should receive a done frame and then the server closes.
        msg = ws.receive_json()
        assert msg.get("type") == "done"


def test_start_ffuf_scan(tmp_home, monkeypatch, tmp_path):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    (tmp_path / "wordlists").mkdir(exist_ok=True)
    wl_in_home = tmp_path / "wordlists" / "wl.txt"
    wl_in_home.write_text("admin\n")

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "ffuf",
        "egress": "direct",
        "args": {
            "target_url": "http://127.0.0.1/FUZZ",
            "wordlist": str(wl_in_home),
        },
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "ffuf"


def test_start_gobuster_dns_scan(tmp_home, monkeypatch, tmp_path):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    (tmp_path / "wordlists").mkdir(exist_ok=True)
    wl = tmp_path / "wordlists" / "subs.txt"
    wl.write_text("api\n")

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "gobuster",
        "egress": "direct",
        "args": {
            "mode": "dns",
            "target": "example.com",
            "wordlist": str(wl),
        },
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "gobuster"


def test_start_whatweb_scan(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "whatweb",
        "egress": "direct",
        "args": {"target_url": "http://127.0.0.1"},
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "whatweb"


def test_start_subfinder_scan(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "subfinder",
        "egress": "direct",
        "args": {"domain": "example.com"},
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "subfinder"


def test_start_subfinder_with_privado_still_runs_direct(tmp_home, monkeypatch):
    """subfinder hard-overrides egress to direct; the persisted Scan.egress
    column must reflect what actually ran (not the caller's requested value)
    so DB queries filtering by egress return accurate results."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "subfinder",
        "egress": "privado",
        "args": {"domain": "example.com"},
    })
    assert r.status_code == 202, r.text
    # The persisted egress reflects the actual run, not the request body.
    assert r.json()["egress"] == "direct"
    # And the command string proves no proxy was wired in.
    assert "proxychains4" not in r.json()["command"]
    assert "--proxy" not in r.json()["command"]


def test_start_scan_invalid_args_does_not_leak_dataclass_names(tmp_home):
    """Regression for code-review #1: 400 bodies must not expose internal
    dataclass class names like 'FfufArgs' or 'WhatwebArgs'."""
    client = TestClient(create_app())
    e, _ = _setup(client)
    # whatweb requires target_url; omit it to trigger TypeError from the dataclass.
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "whatweb",
        "egress": "direct",
        "args": {},
    })
    assert r.status_code == 400, r.text
    body = r.text
    assert "WhatwebArgs" not in body
    assert "FfufArgs" not in body
    assert "__init__" not in body
    # And it should still describe the actual problem.
    assert "target_url" in body
    assert "whatweb" in body


def test_start_ffuf_invalid_target_url_returns_400(tmp_home, monkeypatch, tmp_path):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    (tmp_path / "wordlists").mkdir(exist_ok=True)
    wl = tmp_path / "wordlists" / "wl.txt"
    wl.write_text("admin\n")

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "ffuf",
        "egress": "direct",
        "args": {
            "target_url": "http://10.0.0.5/no-fuzz-here",
            "wordlist": str(wl),
        },
    })
    assert r.status_code == 400


def test_start_revshell_scan(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "revshell",
        "egress": "direct",
        "args": {"language": "bash", "lhost": "10.0.0.5", "lport": 4444},
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "revshell"


def test_start_msfvenom_scan(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "msfvenom",
        "egress": "direct",
        "args": {
            "payload_type": "linux/x64/shell_reverse_tcp",
            "lhost": "10.0.0.5",
            "lport": 4444,
            "format": "elf",
            "out_filename": "rev.elf",
        },
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "msfvenom"


def test_start_listener_scan(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "listener",
        "egress": "direct",
        "args": {"lport": 4444},
    })
    assert r.status_code == 202, r.text
    assert r.json()["tool"] == "listener"


def test_start_revshell_with_public_lhost_returns_400(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "revshell",
        "egress": "direct",
        "args": {"language": "bash", "lhost": "8.8.8.8", "lport": 4444},
    })
    assert r.status_code == 400


def test_msfvenom_engagement_id_injected_when_missing(tmp_home, monkeypatch):
    """The router auto-injects engagement_id into msfvenom args."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"],
        "tool": "msfvenom",
        "egress": "direct",
        "args": {
            "payload_type": "linux/x64/shell_reverse_tcp",
            "lhost": "10.0.0.5", "lport": 4444, "format": "elf", "out_filename": "rev.elf",
        },
    })
    # No engagement_id in args, should still 202 because router injects it.
    assert r.status_code == 202, r.text


def test_listener_ws_route_exists(tmp_home, monkeypatch):
    """Smoke test that /ws/listener/{id} accepts a connection (sidecar
    file is created by the helper at runtime; for the test we pre-create
    it with a fd pointing at a throwaway pipe so the route doesn't blow
    up trying to read from it)."""
    import os
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "listener", "egress": "direct",
        "args": {"lport": 14444},
    })
    sid = r.json()["id"]

    # Pre-create the sidecar with a benign fd (a pipe we own).
    rfd, wfd = os.pipe()
    sidecar = "/tmp/pentk_listener_14444.fd"
    try:
        with open(sidecar, "w") as f:
            f.write(str(rfd))
        with client.websocket_connect(f"/ws/listener/{sid}") as ws:
            # Send a byte; expect no immediate response, just that the connection holds.
            ws.send_bytes(b"x")
            # Close client-side immediately
    finally:
        try: os.close(rfd)
        except OSError: pass
        try: os.close(wfd)
        except OSError: pass
        try: os.unlink(sidecar)
        except OSError: pass
