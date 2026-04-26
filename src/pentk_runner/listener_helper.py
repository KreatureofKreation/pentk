"""Listener helper: bind a port, allocate a PTY, splice between them.

Run as: python -m pentk_runner.listener_helper <port>

stdout markers (the parent reads these):
- "LISTENING_ON <port>" — emitted once after listen() succeeds
- "CLIENT_CONNECTED <peer-host>:<peer-port>" — emitted once on accept()
- "SESSION_END duration_seconds=<float>" — emitted once when client disconnects

Stays running until SIGTERM or until the client disconnects (whichever first).
The PTY master fd is written to /tmp/pentk_listener_<port>.fd as text so the
WebSocket route can re-acquire it via os.dup() on reattach (Task 7 wires this).
"""
from __future__ import annotations

import os
import pty
import select
import socket
import sys
import time


def _validate_port(raw: str) -> int:
    try:
        n = int(raw)
    except ValueError:
        print(f"invalid port (not an integer): {raw!r}", file=sys.stderr)
        raise SystemExit(2)
    if not 1 <= n <= 65535:
        print(f"invalid port (out of range 1-65535): {n}", file=sys.stderr)
        raise SystemExit(2)
    return n


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: listener_helper <port>", file=sys.stderr)
        return 2
    port = _validate_port(argv[1])

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(1)
    print(f"LISTENING_ON {port}", flush=True)

    conn, addr = server.accept()
    server.close()
    print(f"CLIENT_CONNECTED {addr[0]}:{addr[1]}", flush=True)
    started = time.time()

    master_fd, slave_fd = pty.openpty()
    # Write master_fd reference to a sidecar file so the WS route can pick it up.
    sidecar = f"/tmp/pentk_listener_{port}.fd"
    try:
        with open(sidecar, "w") as f:
            f.write(str(master_fd))
    except OSError:
        # Best-effort; not fatal.
        pass
    os.close(slave_fd)

    try:
        while True:
            r, _, _ = select.select([conn, master_fd], [], [], 1.0)
            if conn in r:
                data = conn.recv(4096)
                if not data:
                    break
                os.write(master_fd, data)
            if master_fd in r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                conn.sendall(data)
    finally:
        try:
            conn.close()
        except OSError:
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            os.unlink(sidecar)
        except OSError:
            pass

    duration = time.time() - started
    print(f"SESSION_END duration_seconds={duration:.2f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
