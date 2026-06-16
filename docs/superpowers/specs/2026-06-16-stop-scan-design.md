# Stop-scan — Design

**Date:** 2026-06-16
**Status:** approved (brainstorm)
**Branch:** `feat/stop-scan`

## Goal

Let the user cancel a running scan from the GUI: kill the tool subprocess, mark the
scan `cancelled`, keep any partial findings. During an Auto-recon run, one Stop click
halts the **whole** remaining pipeline.

## Background (current behaviour)

- `src/pentk_runner/runner.py` `ScanRunner.run()` spawns the tool with
  `asyncio.create_subprocess_exec` (runner.py:64), streams stdout/stderr to DB +
  a subscriber queue, then `rc = await proc.wait()` (runner.py:96) and sets status
  `done`/`error` (runner.py:101).
- The `proc` handle lives **only** in that coroutine — it is never tracked, so nothing
  can signal it. There is **no** cancel endpoint or kill path today.
- `Scan.status` already permits `'cancelled'` in the model CHECK constraint
  (`models.py`), so **no DB migration** is needed.
- WebSocket `/ws/scans/{sid}` (scans.py) replays output then pumps live lines from an
  in-process `_SUBSCRIBERS` list, and closes when the scan is terminal
  (`status in {done, error, cancelled}`) by sending `{"type":"done"}`.
- Auto-recon is **frontend-orchestrated**: `runReconChain` (app.js) fires tools in
  sequence via `runScanAsync`, each awaiting its own WS `done`.

Decision (brainstorm): **Stop = halt everything.** No per-stage "skip"; that is
explicitly out of scope.

## Architecture

Three units, each independently testable.

### 1. Running-process registry + cancel (runner.py)

Module-level, mirroring the existing in-process `_SUBSCRIBERS` pattern (single uvicorn
process — in-memory state is fine; nothing persisted):

```python
_RUNNING: dict[int, asyncio.subprocess.Process] = {}   # scan_id -> live proc
_CANCELLED: set[int] = set()                            # scan_ids asked to cancel
```

**Spawn changes** (runner.py:64): add `start_new_session=True` so the child becomes its
own process-group leader (pgid == pid). This lets us kill `proxychains4` + any children
in one signal. Immediately after a successful spawn, register `_RUNNING[scan_id] = proc`;
if `scan_id` is already in `_CANCELLED` (cancel beat the spawn), kill at once.

**Completion path** (runner.py:96–103): after `proc.wait()`, branch on cancellation:

```python
if scan_id in _CANCELLED:
    scan.status = "cancelled"
else:
    scan.status = "done" if rc in ok_codes else "error"
```

The existing best-effort `parse_output` block (runner.py:106–126) runs unchanged — when a
process is killed its stdout reader hits EOF, `pump` returns, and `stdout_buf` holds
whatever was captured, so **partial findings are persisted**.

Wrap the body in `try/finally` so the registry never leaks:
`finally: _RUNNING.pop(scan_id, None); _CANCELLED.discard(scan_id)`.

**Cancel function:**

```python
async def cancel_scan(scan_id: int) -> bool:
    """Signal a running scan's process group. Returns True if a live proc was signalled."""
    proc = _RUNNING.get(scan_id)
    _CANCELLED.add(scan_id)                 # honoured at spawn if proc not up yet
    if proc is None or proc.returncode is not None:
        return False
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except ProcessLookupError:
        return False                        # already gone
    asyncio.create_task(_escalate(scan_id, proc))
    return True

async def _escalate(scan_id, proc, grace=3.0):
    try:
        await asyncio.wait_for(proc.wait(), grace)
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
```

The runner owns the final status write; `cancel_scan` only signals + flags.

### 2. Cancel endpoint (scans.py)

```
POST /api/scans/{sid}/cancel  ->  ScanOut
```

- Load scan. If `status not in {"queued","running"}` → `409` (already terminal).
- Call `await runner.cancel_scan(sid)`.
- Re-read and return the scan as `ScanOut`. (Status may still read `running` for a beat
  until the runner writes `cancelled` after the process dies; the WS `done` event is the
  authoritative "it stopped" signal — same as normal completion.)

Reuses the existing `"cancelled"` terminal status, so the WS endpoint already closes the
socket with `{"type":"done"}` — no WS changes needed.

### 3. Frontend (app.js / index.html)

**Single-tool run.** The run/progress card (driven by `getScanProgress`/`attachWS`)
gains a **Stop** button while the scan is running, bound to the known `scanId`:
`POST /api/scans/{scanId}/cancel`. On WS `done`, fetch final status; render a neutral
**"■ stopped"** state for `cancelled` (not error-red).

**Auto-recon.** Add module state:
```js
let reconAbort = false;
let currentReconScanId = null;
```
`runScanAsync` already learns `scanId` from the POST response before awaiting WS — have
the auto-recon path record it in `currentReconScanId`. A **Stop** button on the
Auto-recon card: sets `reconAbort = true` and `POST …/{currentReconScanId}/cancel`.
`runReconChain` checks `if (reconAbort) return;` before launching each stage, so the
current tool dies and no further stage starts. Reset `reconAbort=false` at chain start.

## Data flow

```
Stop click → POST /api/scans/{sid}/cancel
          → runner.cancel_scan: _CANCELLED.add(sid); killpg(SIGTERM); escalate→SIGKILL
          → tool dies → pumps EOF → proc.wait() returns
          → runner: status=cancelled, best-effort parse partial stdout → Findings
          → runner: WS subscribers get {"type":"done"}
          → client: WS done → fetch status → render "■ stopped"
(auto-recon also: reconAbort=true → chain loop returns before next stage)
```

## Error handling

- Cancel a terminal scan → `409`.
- `proc` exits between lookup and signal → `ProcessLookupError` caught → treated as
  already-done (`cancel_scan` returns `False`; endpoint still returns current `ScanOut`).
- Cancel before the runner spawns (pure `queued`, no task yet) → `_CANCELLED` flag is
  honoured when the runner starts (kills right after spawn). Acceptable edge: if the
  runner never starts, the scan stays `queued` — no worse than today.
- Partial/truncated stdout → existing `parse_output` is already wrapped in `try/except`
  → empty findings on parse failure.

## Status / migration

None. `'cancelled'` is already an allowed `Scan.status` value. `ScanOut.status` is a free
`str`. No schema change.

## Testing (TDD)

`tests/test_runner_cancel.py` (new):
- **kills a running scan:** spawn a real long command (`["sleep","30"]`) via `ScanRunner`
  in a background task with a sqlite session; `await cancel_scan(sid)`; assert the scan
  row ends `status=="cancelled"`, `finished_at` set, and the proc is gone
  (`proc.returncode is not None`).
- **queued-race:** add `sid` to `_CANCELLED` *before* run; assert it ends `cancelled`
  and the command did not run to completion.
- **partial findings:** a fake wrapper whose `parse_output` returns one Finding from
  partial stdout; assert the Finding persists even though the scan was cancelled.
- **registry hygiene:** `_RUNNING`/`_CANCELLED` empty after completion.

Cancel-endpoint test (extend the scans-router tests): `POST …/cancel` on a `running`
scan (monkeypatch `runner.cancel_scan`) → `200` + status path; on a `done` scan → `409`.

Frontend: `node --check app.js` + manual GUI smoke (no JS test harness in pentk).

## Files

- Modify: `src/pentk_runner/runner.py` — registry, `start_new_session`, cancelled-status
  branch, `cancel_scan`/`_escalate`, `try/finally` cleanup.
- Modify: `src/pentk_api/routers/scans.py` — `POST /api/scans/{sid}/cancel`.
- Modify: `src/pentk_web/static/index.html` — Stop buttons (run card + Auto-recon card).
- Modify: `src/pentk_web/static/app.js` — Stop wiring, `reconAbort`, `currentReconScanId`,
  cancelled render state.
- Create: `tests/test_runner_cancel.py`.

## Out of scope

- Per-stage "skip this tool, continue chain" (rejected in brainstorm).
- The recon-enrichment batch (nmap NSE, ffuf modes, gobuster dns/vhost surfacing,
  nuclei tags, httpx/gau/searchsploit extras) — separate specs/plans, sequenced after.
- PID persistence / multi-worker support (single uvicorn process; in-memory registry
  suffices).
