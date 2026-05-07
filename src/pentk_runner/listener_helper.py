"""Listener helper: bind a TCP port for the inbound reverse shell, bind a
Unix-domain socket for the WS bridge to attach to, splice between them.

Run as: python -m pentk_runner.listener_helper <port>

stdout markers (the parent reads these):
- "LISTENING_ON <port>" — emitted once after listen() succeeds
- "BRIDGE_READY <unix-socket-path>" — emitted once after the Unix socket is bound
- "CLIENT_CONNECTED <peer-host>:<peer-port>" — emitted once on TCP accept()
- "WS_ATTACHED" — emitted when the WebSocket bridge connects
- "SESSION_END duration_seconds=<float>" — emitted once when client disconnects

The Unix socket lives at /tmp/pentk_listener_<port>.sock. The WS route opens
a UNIX-domain client connection to it and splices to xterm.js. The helper
buffers inbound bytes received before the WS attaches (and replays on attach).
"""
from __future__ import annotations

import os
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

    # 1. Inbound TCP listener for the reverse shell.
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(1)
    print(f"LISTENING_ON {port}", flush=True)

    # 2. Unix-domain bridge for the WS route to attach.
    bridge_path = f"/tmp/pentk_listener_{port}.sock"
    try:
        os.unlink(bridge_path)
    except FileNotFoundError:
        pass
    bridge = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bridge.bind(bridge_path)
    os.chmod(bridge_path, 0o600)
    bridge.listen(1)
    print(f"BRIDGE_READY {bridge_path}", flush=True)

    # 3. Accept the inbound reverse shell first.
    conn, addr = server.accept()
    server.close()
    print(f"CLIENT_CONNECTED {addr[0]}:{addr[1]}", flush=True)
    started = time.time()

    # 4. Buffer inbound bytes until the WS bridge attaches.
    inbound_buf: list[bytes] = []
    ws_conn: socket.socket | None = None
    bridge.settimeout(0.0)
    conn.setblocking(False)

    try:
        while True:
            readables = [conn]
            if ws_conn is None:
                readables.append(bridge)
            else:
                readables.append(ws_conn)
            r, _, _ = select.select(readables, [], [], 1.0)

            if bridge in r:
                try:
                    ws_conn, _ = bridge.accept()
                    ws_conn.setblocking(False)
                    print("WS_ATTACHED", flush=True)
                    # Replay buffered inbound bytes to the WS.
                    if inbound_buf:
                        ws_conn.sendall(b"".join(inbound_buf))
                        inbound_buf.clear()
                except BlockingIOError:
                    pass

            if conn in r:
                try:
                    data = conn.recv(4096)
                except BlockingIOError:
                    data = b""
                if data == b"":
                    break  # client disconnected
                if ws_conn is None:
                    inbound_buf.append(data)
                else:
                    try:
                        ws_conn.sendall(data)
                    except OSError:
                        ws_conn = None  # WS dropped; buffer future inbound
                        inbound_buf.append(data)

            if ws_conn is not None and ws_conn in r:
                try:
                    data = ws_conn.recv(4096)
                except BlockingIOError:
                    data = b""
                if data == b"":
                    # WS closed; keep splicing inbound to buffer (in case it reconnects)
                    try:
                        ws_conn.close()
                    except OSError:
                        pass
                    ws_conn = None
                    continue
                try:
                    conn.sendall(data)
                except OSError:
                    break
    finally:
        try:
            conn.close()
        except OSError:
            pass
        if ws_conn is not None:
            try:
                ws_conn.close()
            except OSError:
                pass
        try:
            bridge.close()
        except OSError:
            pass
        try:
            os.unlink(bridge_path)
        except OSError:
            pass

    duration = time.time() - started
    print(f"SESSION_END duration_seconds={duration:.2f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
