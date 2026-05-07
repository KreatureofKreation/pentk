import socket
import subprocess
import sys
import time

import pytest


def _free_port():
    """Get an OS-assigned free port by binding ephemerally and releasing."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.integration
def test_helper_bridges_tcp_and_unix_socket():
    """End-to-end: helper accepts TCP + Unix socket, splices bytes both ways."""
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "pentk_runner.listener_helper", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
    )
    try:
        # Wait for both LISTENING_ON and BRIDGE_READY.
        bridge_path = None
        listening = False
        deadline = time.time() + 5.0
        while time.time() < deadline and (bridge_path is None or not listening):
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            if line.startswith("LISTENING_ON"):
                listening = True
            elif line.startswith("BRIDGE_READY"):
                bridge_path = line.strip().split()[1]
        assert listening and bridge_path is not None

        # Connect "target" to TCP port.
        target = socket.socket()
        target.connect(("127.0.0.1", port))

        # Wait for CLIENT_CONNECTED marker.
        line = proc.stdout.readline()
        assert line.startswith("CLIENT_CONNECTED")

        # Connect "browser WS bridge" to Unix socket.
        ws = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ws.connect(bridge_path)

        # Wait for WS_ATTACHED marker.
        line = proc.stdout.readline()
        assert line.startswith("WS_ATTACHED")

        # Send bytes target → ws (target writes, ws should receive).
        target.sendall(b"hello-from-target\n")
        time.sleep(0.3)
        ws.settimeout(1.0)
        received = b""
        while True:
            try:
                chunk = ws.recv(4096)
                if not chunk:
                    break
                received += chunk
                if b"hello-from-target" in received:
                    break
            except socket.timeout:
                break
        assert b"hello-from-target" in received

        # Send bytes ws → target.
        ws.sendall(b"reply-from-ws\n")
        time.sleep(0.3)
        target.settimeout(1.0)
        received = b""
        while True:
            try:
                chunk = target.recv(4096)
                if not chunk:
                    break
                received += chunk
                if b"reply-from-ws" in received:
                    break
            except socket.timeout:
                break
        assert b"reply-from-ws" in received

        ws.close()
        target.close()
    finally:
        proc.terminate()
        proc.wait(timeout=3)


def test_helper_rejects_bad_port_argv():
    proc = subprocess.run(
        [sys.executable, "-m", "pentk_runner.listener_helper", "999999"],
        capture_output=True, text=True,
    )
    assert proc.returncode != 0
    assert "port" in proc.stderr.lower() or "port" in proc.stdout.lower()


def test_helper_rejects_non_integer_port():
    proc = subprocess.run(
        [sys.executable, "-m", "pentk_runner.listener_helper", "not-a-number"],
        capture_output=True, text=True,
    )
    assert proc.returncode != 0
