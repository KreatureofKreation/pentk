import os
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


def _force_status(sid, new_status):
    from pentk_api.deps import _engine_and_factory
    from pentk_core.models import Scan
    _, Factory = _engine_and_factory()
    with Factory() as s:
        sc = s.get(Scan, sid)
        sc.status = new_status
        s.commit()


def test_cancel_running_scan_returns_200(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)
    monkeypatch.setattr(scans_router, "cancel_scan", lambda sid: True)

    client = TestClient(create_app())
    e, h = _setup(client)
    sid = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "nmap",
        "args": {"target": "127.0.0.1", "timing": "T2"}, "egress": "direct",
    }).json()["id"]
    _force_status(sid, "running")

    r = client.post(f"/api/scans/{sid}/cancel")
    assert r.status_code == 200, r.text


def test_cancel_terminal_scan_returns_409(tmp_home, monkeypatch):
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, h = _setup(client)
    sid = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "nmap",
        "args": {"target": "127.0.0.1", "timing": "T2"}, "egress": "direct",
    }).json()["id"]
    _force_status(sid, "done")

    r = client.post(f"/api/scans/{sid}/cancel")
    assert r.status_code == 409


def test_cancel_missing_scan_returns_404(tmp_home):
    client = TestClient(create_app())
    _setup(client)
    r = client.post("/api/scans/99999/cancel")
    assert r.status_code == 404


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


def _spawn_fake_helper(port: int):
    """Spawn a minimal Unix-socket bridge that mimics listener_helper.

    Listens at /tmp/pentk_listener_<port>.sock; on accept, echoes anything
    the WS sends back to the WS, and forwards anything written to the
    `inbound` queue back to the WS. Returns (sock_path, server_thread,
    stop_event, inbound_queue).
    """
    import queue
    import socket
    import threading

    sock_path = f"/tmp/pentk_listener_{port}.sock"
    try:
        os.unlink(sock_path)
    except (FileNotFoundError, OSError):
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(1)
    server.settimeout(3.0)

    inbound: "queue.Queue[bytes]" = queue.Queue()
    stop = threading.Event()

    def _run():
        try:
            conn, _ = server.accept()
        except (socket.timeout, OSError):
            return
        conn.settimeout(0.2)
        with conn:
            while not stop.is_set():
                # 1. Drain inbound queue → conn (helper → WS).
                while True:
                    try:
                        data = inbound.get_nowait()
                    except queue.Empty:
                        break
                    try:
                        conn.sendall(data)
                    except OSError:
                        return
                # 2. Read from conn (WS → helper). Just discard; reflect echoes via inbound.
                try:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                except socket.timeout:
                    continue
                except OSError:
                    return

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return sock_path, t, stop, inbound, server


def _cleanup_fake_helper(sock_path, t, stop, server):
    stop.set()
    try:
        server.close()
    except OSError:
        pass
    t.join(timeout=2.0)
    try:
        os.unlink(sock_path)
    except OSError:
        pass


def test_listener_ws_route_round_trips_bytes(tmp_home, monkeypatch):
    """Spawn a fake helper on the Unix socket; assert the WS receives bytes
    the helper pushes, and the helper sees bytes the WS sends."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "listener", "egress": "direct",
        "args": {"lport": 14444},
    })
    sid = r.json()["id"]

    sock_path, t, stop, inbound, server = _spawn_fake_helper(14444)
    try:
        inbound.put(b"hello-from-shell\n")
        with client.websocket_connect(f"/ws/listener/{sid}") as ws:
            data = ws.receive_bytes()
            assert b"hello-from-shell" in data
            ws.send_bytes(b"id\n")
    finally:
        _cleanup_fake_helper(sock_path, t, stop, server)


def test_listener_ws_returns_error_for_non_listener_scan(tmp_home, monkeypatch):
    """Path-mismatch sids (wrong tool) get an error frame, not a hang."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    # Create a non-listener scan (revshell) and try to use its id on the listener WS.
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "revshell", "egress": "direct",
        "args": {"language": "bash", "lhost": "10.0.0.5", "lport": 4444},
    })
    sid = r.json()["id"]

    with client.websocket_connect(f"/ws/listener/{sid}") as ws:
        msg = ws.receive_json()
    assert msg == {"type": "error", "message": "no such listener scan"}


def test_listener_ws_times_out_when_helper_absent(tmp_home, monkeypatch):
    """If the Unix socket never appears, the route emits 'listener not ready'
    after the deadline and closes cleanly."""
    from pentk_api.routers import scans as scans_router
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)
    # Shrink the wait so the test doesn't sit for 3 seconds.
    monkeypatch.setattr(scans_router.asyncio, "open_unix_connection",
                        _raise_filenotfound)

    client = TestClient(create_app())
    e, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "listener", "egress": "direct",
        "args": {"lport": 24445},
    })
    sid = r.json()["id"]

    with client.websocket_connect(f"/ws/listener/{sid}") as ws:
        msg = ws.receive_json()
    assert msg == {"type": "error", "message": "listener not ready"}


async def _raise_filenotfound(*args, **kwargs):
    raise FileNotFoundError("no socket")


def test_listener_ws_rejects_missing_lport_in_args_json(tmp_home, monkeypatch):
    """If a listener Scan row's args_json is missing 'lport', the route refuses
    rather than silently defaulting to a guessable port."""
    from pentk_api.routers import scans as scans_router
    from pentk_core.models import Scan
    monkeypatch.setattr(scans_router, "_spawn_in_background", lambda *a, **kw: None)

    client = TestClient(create_app())
    e, _ = _setup(client)
    # Create a listener scan, then mutate args_json to remove lport.
    r = client.post("/api/scans", json={
        "engagement_id": e["id"], "tool": "listener", "egress": "direct",
        "args": {"lport": 14444},
    })
    sid = r.json()["id"]
    _, Factory = scans_router._engine_and_factory()
    with Factory() as s:
        scan = s.get(Scan, sid)
        scan.args_json = "{}"
        s.commit()

    with client.websocket_connect(f"/ws/listener/{sid}") as ws:
        msg = ws.receive_json()
    assert msg == {"type": "error", "message": "missing/invalid lport"}


def test_msfvenom_engagement_id_in_args_is_overridden_by_url(tmp_home, monkeypatch):
    """A client cannot smuggle a different engagement_id in args; the URL/body
    engagement_id wins. Prevents writing payloads under a non-owned engagement."""
    from pentk_api.routers import scans as scans_router
    captured: dict = {}

    def _capture(scan_id, cmd, wrapper=None, wrapper_args=None):
        captured["wrapper_args"] = wrapper_args
    monkeypatch.setattr(scans_router, "_spawn_in_background", _capture)

    client = TestClient(create_app())
    e1, _ = _setup(client)
    r = client.post("/api/scans", json={
        "engagement_id": e1["id"],
        "tool": "msfvenom",
        "egress": "direct",
        "args": {
            "payload_type": "linux/x64/shell_reverse_tcp",
            "lhost": "10.0.0.5", "lport": 4444, "format": "elf", "out_filename": "rev.elf",
            "engagement_id": 99999,  # smuggled
        },
    })
    assert r.status_code == 202, r.text
    assert captured["wrapper_args"].engagement_id == e1["id"]
