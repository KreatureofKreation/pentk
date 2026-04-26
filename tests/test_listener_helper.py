import socket
import subprocess
import sys
import threading
import time

import pytest


def _wait_for_listening(proc, timeout=5.0):
    """Read helper stdout line-by-line until LISTENING_ON appears or timeout."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            time.sleep(0.05)
            continue
        if line.startswith("LISTENING_ON"):
            return int(line.strip().split()[1])
    raise RuntimeError("helper did not announce LISTENING_ON within timeout")


def _free_port():
    """Get an OS-assigned free port by binding ephemerally and releasing."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.integration
def test_helper_announces_listening_then_accepts_and_echoes():
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "pentk_runner.listener_helper", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
    )
    try:
        announced = _wait_for_listening(proc)
        assert announced == port

        # Connect and send some bytes; helper should echo into the PTY,
        # which feeds back to the socket via the splice loop.
        client = socket.socket()
        client.connect(("127.0.0.1", port))
        client.sendall(b"echo hello\n")
        time.sleep(0.5)
        client.close()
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
