"""REST endpoints for scans. WebSocket added in Task 16."""
from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentk_api.deps import _engine_and_factory, get_proxy, get_session
from pentk_api import report
from pentk_api.schemas import ScanIn, ScanOut
from pentk_core.models import Engagement, Finding, Host, Scan, ScanOutput
from pentk_core.config import _resolve_home
from pentk_core.proxy import ProxyConfig, redact_proxy_url
from pentk_core.validators import InvalidInputError, _is_under
from pentk_runner.runner import ScanRunner, SubscriberQueue, cancel_scan
from pentk_runner.tools.ffuf import FfufArgs, FfufWrapper
from pentk_runner.tools.dalfox import DalfoxArgs, DalfoxWrapper
from pentk_runner.tools.gau import GauArgs, GauWrapper
from pentk_runner.tools.gobuster import GobusterArgs, GobusterWrapper
from pentk_runner.tools.gowitness import GowitnessArgs, GowitnessWrapper
from pentk_runner.tools.hydra import HydraArgs, HydraWrapper
from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper
from pentk_runner.tools.internetdb import InternetdbArgs, InternetdbWrapper
from pentk_runner.tools.lansweep import LansweepArgs, LansweepWrapper
from pentk_runner.tools.listener import ListenerArgs, ListenerWrapper
from pentk_runner.tools.msfvenom import MsfvenomArgs, MsfvenomWrapper
from pentk_runner.tools.nikto import NiktoArgs, NiktoWrapper
from pentk_runner.tools.nmap import NmapArgs, NmapWrapper
from pentk_runner.tools.nuclei import NucleiArgs, NucleiWrapper
from pentk_runner.tools.revshell import RevshellArgs, RevshellWrapper
from pentk_runner.tools.searchsploit import SearchsploitArgs, SearchsploitWrapper
from pentk_runner.tools.sqlmap import SqlmapArgs, SqlmapWrapper
from pentk_runner.tools.subfinder import SubfinderArgs, SubfinderWrapper
from pentk_runner.tools.wafw00f import Wafw00fArgs, Wafw00fWrapper
from pentk_runner.tools.whatweb import WhatwebArgs, WhatwebWrapper

router = APIRouter()
ws_router = APIRouter()

WRAPPERS = {
    "nmap": NmapWrapper(),
    "ffuf": FfufWrapper(),
    "gobuster": GobusterWrapper(),
    "whatweb": WhatwebWrapper(),
    "subfinder": SubfinderWrapper(),
    "revshell": RevshellWrapper(),
    "msfvenom": MsfvenomWrapper(),
    "listener": ListenerWrapper(),
    "searchsploit": SearchsploitWrapper(),
    "wafw00f": Wafw00fWrapper(),
    "httpx": HttpxWrapper(),
    "nikto": NiktoWrapper(),
    "nuclei": NucleiWrapper(),
    "gau": GauWrapper(),
    "gowitness": GowitnessWrapper(),
    "internetdb": InternetdbWrapper(),
    "sqlmap": SqlmapWrapper(),
    "lansweep": LansweepWrapper(),
    "hydra": HydraWrapper(),
    "dalfox": DalfoxWrapper(),
}

# In-process registry of subscriber queues, keyed by scan_id.
_SUBSCRIBERS: dict[int, list[SubscriberQueue]] = {}


def _to_out(s: Scan) -> ScanOut:
    return ScanOut(
        id=s.id, engagement_id=s.engagement_id, host_id=s.host_id,
        tool=s.tool, egress=s.egress, status=s.status, exit_code=s.exit_code,
        command=s.command, started_at=s.started_at, finished_at=s.finished_at,
    )


_ARGS_BUILDERS = {
    "nmap": NmapArgs,
    "ffuf": FfufArgs,
    "gobuster": GobusterArgs,
    "whatweb": WhatwebArgs,
    "subfinder": SubfinderArgs,
    "revshell": RevshellArgs,
    "msfvenom": MsfvenomArgs,
    "listener": ListenerArgs,
    "searchsploit": SearchsploitArgs,
    "wafw00f": Wafw00fArgs,
    "httpx": HttpxArgs,
    "nikto": NiktoArgs,
    "nuclei": NucleiArgs,
    "gau": GauArgs,
    "gowitness": GowitnessArgs,
    "internetdb": InternetdbArgs,
    "sqlmap": SqlmapArgs,
    "lansweep": LansweepArgs,
    "hydra": HydraArgs,
    "dalfox": DalfoxArgs,
}


def _build_args(tool: str, raw: dict):
    # ScanIn.tool is a strict Literal of the 5 keys above; pydantic returns 422
    # for anything else, so KeyError here would only happen if the Literal drifts
    # out of sync with this dispatch table (a caller bug, not user input).
    cls = _ARGS_BUILDERS[tool]
    try:
        return cls(**raw)
    except (TypeError, ValueError) as e:
        msg = str(e)
        # Strip "ClassName.__init__() " prefix so we don't leak internal dataclass
        # names in the 400 response body.
        if "__init__()" in msg:
            msg = msg.split("__init__() ", 1)[-1]
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"invalid args for {tool!r}: {msg}",
        )


def _spawn_in_background(scan_id: int, cmd: list[str], wrapper=None, wrapper_args=None) -> None:
    """Run the scan in a background asyncio loop on a dedicated thread.
    Tests patch this with a no-op."""
    _, Factory = _engine_and_factory()
    sub = SubscriberQueue()
    _SUBSCRIBERS.setdefault(scan_id, []).append(sub)
    runner = ScanRunner(session_factory=Factory)

    def _target():
        asyncio.run(runner.run(
            scan_id=scan_id, cmd=cmd, subscriber=sub,
            wrapper=wrapper, wrapper_args=wrapper_args,
        ))

    threading.Thread(target=_target, daemon=True).start()


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def start_scan(
    body: ScanIn,
    session: Session = Depends(get_session),
    proxy: ProxyConfig | None = Depends(get_proxy),
) -> ScanOut:
    if session.get(Engagement, body.engagement_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    if body.host_id is not None and session.get(Host, body.host_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "host not found")

    wrapper = WRAPPERS[body.tool]
    raw_args = dict(body.args)
    if body.tool in ("msfvenom", "gowitness"):
        # Always pin to the URL/body engagement_id. setdefault would let the
        # client smuggle a different engagement_id in args and have the wrapper
        # write artifacts (payloads / screenshots) to one engagement while the
        # Scan row points at another.
        raw_args["engagement_id"] = body.engagement_id
    args = _build_args(body.tool, raw_args)
    try:
        cmd = wrapper.build_command(args, egress=body.egress, proxy=proxy)
    except (InvalidInputError, ValueError) as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))

    redacted = redact_proxy_url(" ".join(cmd))

    # subfinder hard-overrides egress to direct (passive OSINT — see
    # SubfinderWrapper docstring). Persist what actually ran so DB queries
    # filtering by egress return accurate results.
    effective_egress = "direct" if body.tool == "subfinder" else body.egress

    scan = Scan(
        engagement_id=body.engagement_id,
        host_id=body.host_id,
        tool=body.tool,
        args_json=json.dumps(body.args),
        command=redacted,
        egress=effective_egress,
        status="queued",
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)

    _spawn_in_background(scan.id, cmd, wrapper=wrapper, wrapper_args=args)
    return _to_out(scan)


@router.get("/scans/{sid}", response_model=ScanOut)
def get_scan(sid: int, session: Session = Depends(get_session)) -> ScanOut:
    s = session.get(Scan, sid)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return _to_out(s)


@router.post("/scans/{sid}/cancel", response_model=ScanOut)
def cancel_scan_endpoint(sid: int, session: Session = Depends(get_session)) -> ScanOut:
    s = session.get(Scan, sid)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    if s.status not in ("queued", "running"):
        raise HTTPException(status.HTTP_409_CONFLICT, f"scan is {s.status}, cannot cancel")
    # Signal the process group; the runner writes status 'cancelled' once the
    # process dies. The WS 'done' frame is the authoritative stop signal.
    cancel_scan(sid)
    session.refresh(s)
    return _to_out(s)


@router.get("/scans/{sid}/output")
def get_scan_output(sid: int, session: Session = Depends(get_session)) -> list[dict]:
    s = session.get(Scan, sid)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    rows = session.scalars(
        select(ScanOutput).where(ScanOutput.scan_id == sid).order_by(ScanOutput.id)
    ).all()
    return [{"stream": r.stream, "chunk": r.chunk, "ts": r.ts.isoformat()} for r in rows]


@router.get("/scans/{sid}/findings")
def get_scan_findings(sid: int, session: Session = Depends(get_session)) -> list[dict]:
    if session.get(Scan, sid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    rows = session.scalars(
        select(Finding).where(Finding.scan_id == sid).order_by(Finding.id)
    ).all()
    return [{"id": r.id, "kind": r.kind, "data": json.loads(r.data_json)} for r in rows]


def _scan_target(scan: Scan):
    try:
        a = json.loads(scan.args_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(a, dict):
        return None
    for k in ("target", "ip", "domain"):
        if a.get(k):
            return a[k]
    u = a.get("target_url")
    if u:
        return urlparse(u).hostname or u
    return None


def _collect_engagement_findings(session: Session, eid: int) -> list[dict]:
    rows = session.execute(
        select(Finding, Scan)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Scan.engagement_id == eid)
        .order_by(Finding.id)
    ).all()
    out: list[dict] = []
    for finding, scan in rows:
        try:
            data = json.loads(finding.data_json)
        except (ValueError, TypeError):
            data = {}
        out.append({"kind": finding.kind, "data": data,
                    "tool": scan.tool, "target": _scan_target(scan)})
    return out


@router.get("/engagements/{eid}/findings")
def get_engagement_findings(eid: int, session: Session = Depends(get_session)) -> list[dict]:
    """All findings across an engagement's scans, each tagged with the owning
    scan's tool + target. Powers the adversarial-tab 'from recon' dropdowns and
    the PDF report."""
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    return _collect_engagement_findings(session, eid)


@router.get("/engagements/{eid}/report.pdf")
def get_engagement_report(eid: int, session: Session = Depends(get_session)):
    """Render a downloadable per-engagement PDF (chromium --print-to-pdf)."""
    eng = session.get(Engagement, eid)
    if eng is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    rows = _collect_engagement_findings(session, eid)
    shots_dir = _resolve_home() / "screenshots" / "gowitness" / str(eid)
    html = report.build_report_html(eng.name, rows, shots_dir)
    try:
        pdf_path = report.render_pdf(html, eid)
    except Exception as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"PDF render failed: {e}")
    return FileResponse(str(pdf_path), media_type="application/pdf",
                        filename=f"pentk-report-{eid}.pdf")


@router.get("/scans/{sid}/payload")
def download_scan_payload(sid: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, sid)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    finding = session.scalars(
        select(Finding)
        .where(Finding.scan_id == sid, Finding.kind == "payload_binary")
        # Finding has no created_at; id is monotonic, so id.desc() == most recent.
        .order_by(Finding.id.desc())
    ).first()
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no payload finding for scan")
    data = json.loads(finding.data_json)
    p = Path(data.get("path", ""))
    if not p.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "payload file missing on disk")
    # Defense in depth: the path comes from a Finding's JSON blob, so a buggy
    # or malicious writer could otherwise make us stream arbitrary files.
    # 404 (not 403) so callers can't probe directory boundaries.
    payloads_root = (_resolve_home() / "payloads").resolve()
    if not _is_under(p, payloads_root):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "payload outside payloads root")
    return FileResponse(
        path=str(p),
        filename=p.name,
        media_type="application/octet-stream",
    )


@router.get("/engagements/{eid}/gowitness/{name}")
def get_gowitness_screenshot(eid: int, name: str):
    """Serve a gowitness PNG for an engagement. Path-guarded: name must be a
    bare filename resolving under the engagement's gowitness dir."""
    if "/" in name or "\\" in name or ".." in name:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "invalid name")
    root = (_resolve_home() / "screenshots" / "gowitness" / str(eid)).resolve()
    p = (root / name).resolve()
    if not _is_under(p, root) or not p.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "screenshot not found")
    return FileResponse(path=str(p), media_type="image/png")


@ws_router.websocket("/ws/scans/{sid}")
async def scan_ws(websocket: WebSocket, sid: int) -> None:
    await websocket.accept()
    _, Factory = _engine_and_factory()

    # 1. Replay any existing output to the client.
    with Factory() as s:
        scan = s.get(Scan, sid)
        if scan is None:
            await websocket.close(code=4404)
            return
        rows = s.scalars(
            select(ScanOutput).where(ScanOutput.scan_id == sid).order_by(ScanOutput.id)
        ).all()
        for r in rows:
            await websocket.send_json({"stream": r.stream, "chunk": r.chunk, "ts": r.ts.isoformat()})
        terminal = scan.status in {"done", "error", "cancelled"}

    # 2. If scan already finished, send done frame and close.
    if terminal:
        await websocket.send_json({"type": "done"})
        return

    # 3. Otherwise, drain new output via subscriber queue until terminal.
    subs = _SUBSCRIBERS.get(sid, [])
    if not subs:
        # Race: scan ended before we attached a sub. Re-check status.
        with Factory() as s:
            scan = s.get(Scan, sid)
            if scan and scan.status in {"done", "error", "cancelled"}:
                await websocket.send_json({"type": "done"})
                return
        await websocket.send_json({"type": "done"})
        await websocket.close()
        return

    sub = subs[0]
    try:
        while True:
            line = await sub.get()
            await websocket.send_json({"stream": line.stream, "chunk": line.chunk})
            if line.is_done:
                await websocket.send_json({"type": "done"})
                return
    except WebSocketDisconnect:
        return


@ws_router.websocket("/ws/listener/{sid}")
async def listener_ws(websocket: WebSocket, sid: int) -> None:
    """Bridge a browser xterm.js to the listener_helper subprocess.

    The helper (pentk_runner.listener_helper) binds a Unix-domain socket at
    /tmp/pentk_listener_<port>.sock and splices reverse-shell bytes ↔ that
    socket. This route opens a UNIX-stream client to the same path and pipes
    bytes to/from the WebSocket. Linux-only because of AF_UNIX.
    """
    await websocket.accept()
    _, Factory = _engine_and_factory()
    with Factory() as s:
        scan = s.get(Scan, sid)
        if scan is None or scan.tool != "listener":
            await websocket.send_json({"type": "error", "message": "no such listener scan"})
            return
        # Resolve the lport from args_json. If args_json is malformed, refuse
        # rather than silently defaulting to a guessable port.
        try:
            args_dict = json.loads(scan.args_json)
            lport = int(args_dict["lport"])
        except (ValueError, TypeError, KeyError):
            await websocket.send_json({"type": "error", "message": "missing/invalid lport"})
            return

    bridge_path = f"/tmp/pentk_listener_{lport}.sock"
    # Wait up to 3 seconds for the helper to bind the Unix socket.
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 3.0
    reader = writer = None
    while loop.time() < deadline:
        try:
            reader, writer = await asyncio.open_unix_connection(bridge_path)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            await asyncio.sleep(0.1)
    if reader is None or writer is None:
        await websocket.send_json({"type": "error", "message": "listener not ready"})
        return

    async def helper_to_ws() -> None:
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    return
                await websocket.send_bytes(data)
        except (OSError, WebSocketDisconnect):
            return

    async def ws_to_helper() -> None:
        try:
            while True:
                msg = await websocket.receive_bytes()
                writer.write(msg)
                await writer.drain()
        except (WebSocketDisconnect, OSError):
            return

    tasks = [asyncio.create_task(helper_to_ws()), asyncio.create_task(ws_to_helper())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
