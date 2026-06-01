# pentk — Scan progress indicator design

**Date:** 2026-06-02
**Status:** Approved (brainstorming)
**Branch:** `feat/scan-progress` (base = `feat/beginner-polish-2`)

## Problem

When a scan runs, the GUI shows only a static `Scan #N queued (egress: …)` line. There is no feedback that work is happening. Slow scans — notably nmap over Tor, which can take minutes — look frozen. Worse, the findings table from the *previous* scan stays on screen during the new run, so the user sees stale results (e.g. a localhost `8000/tcp` table while a `scanme.nmap.org` scan is still in flight) and reasonably concludes nothing refreshed.

Two defects, one fix:
1. **No progress feedback** during a scan.
2. **Stale findings/output not cleared** on a new submit.

## Goal

A thin, indeterminate progress bar plus a live elapsed timer under each tool's status line, shown from submit until the scan reaches a terminal state. Uniform across all WebSocket-backed tools, no per-tool output parsing, honest about not knowing a percentage.

Non-goals: determinate percentages, per-tool progress parsing, any backend/API/DB change.

## How it works today (context)

- `POST /api/scans` returns `{id, status:"queued", command, egress}` (HTTP 202).
- The frontend shows the status line, opens `ws://…/ws/scans/{id}`.
- The WebSocket streams `{stream, chunk}` frames for each output line, then a single `{type:"done"}` frame when the scan reaches a terminal status (`done` / `error` / `cancelled`). There is no per-frame error type; success vs failure is distinguished by the `Scan.status` column, readable via `GET /api/scans/{id}`.
- On `done`, the frontend fetches `GET /api/scans/{id}/findings` and renders them via a per-tool renderer.
- Two submit paths exist: the bespoke `#scan-form` handler (nmap) and the generic `wireToolForm(...)` used by ffuf, gobuster, whatweb, subfinder, msfvenom. Both funnel into `attachWS(scanId, outEl, statusElId)`.
- The Listener tab does **not** use `attachWS`; it has its own xterm.js WebSocket handler.

Because submit and done are both observable on the client, and elapsed time is just wall-clock in the browser, this feature is **frontend-only**.

## Design

### UI

A progress element is injected by JavaScript immediately after each tool's status `<div>` (no HTML duplication across 6 tabs). It contains:
- a track (`div`) with an inner bar (`div`) that animates via a CSS keyframe while running;
- a text label to the right: `⏱ M:SS` while running, `✓ done in M:SS` or `✗ failed in M:SS` when finished.

States (driven by a CSS class on the wrapper):
- **running** — striped/indeterminate animation, blue bar, ticking timer.
- **success** — animation stops, bar solid green and full width, label `✓ done in M:SS`.
- **error** — animation stops, bar solid red and full width, label `✗ failed in M:SS`.

The CSS keyframe (an indeterminate sliding stripe) lives in the existing `<style>` block in `index.html`. No new dependencies; Tailwind utility classes for layout, one custom keyframe for the animation.

### Behavior / data flow

1. **On submit** (both paths, before `attachWS`):
   - Clear the tool's findings container (`innerHTML = ""`) and add `hidden`.
   - Clear raw output (`out.textContent = ""`), as today.
   - Call `progress.start()` → render the running bar, record start time, begin a 1-second `setInterval` updating the timer label.
2. **On `{type:"done"}`** (inside `attachWS`):
   - Stop the interval.
   - `fetch(GET /api/scans/{id})` → read `status`.
   - `status === "done"` → `progress.finish(true)` (green, `✓ done in M:SS`). Render findings as today.
   - otherwise (`error`/`cancelled`) → `progress.finish(false)` (red, `✗ failed in M:SS`) and auto-open the raw-output `<details>` so the user sees what the tool printed. (The existing "no findings → auto-open" logic stays; failure simply also opens it.)
3. **On WS error** (`ws.onerror`) → `progress.finish(false)` with label `✗ connection lost`.

### Component: `ScanProgress`

A small factory in `app.js`:

```
function createScanProgress(anchorEl) -> {
  start(),            // inject/show bar in running state, start timer
  finish(success),    // stop timer, set success/error visual + final elapsed
  fail(reason),       // convenience: finish(false) with a custom label
}
```

- `anchorEl` is the status `<div>` for the tool; the progress element is created once and reused (idempotent: re-`start()` resets it).
- Elapsed time uses `Date.now()` in the browser (no backend timestamp needed; the small clock skew between client submit and server start is irrelevant for a human-readable "how long did this take").
- One instance per tool, created lazily and cached on the status element (`statusEl._progress`).

### Wiring

- `attachWS(scanId, outEl, statusElId)` gains awareness of the progress instance for `statusElId` (looked up via the cached `_progress`), so the single `done`/`error` handling covers every tool.
- The nmap `#scan-form` handler and `wireToolForm` each call `progress.start()` right after clearing findings/output.

## What does NOT change

- No change to `scans.py`, the runner, the WS protocol, schemas, models, or any Python.
- No new npm/pip dependency.
- The existing findings renderers (`renderNmapFindings`, `renderFfufFindings`, `renderMsfvenomFindings`) are unchanged.
- Listener tab is untouched.

## Testing

Backend test suite is unaffected (no backend change) and must still pass: `pytest -q`.

Manual verification (documented in the implementation plan):
1. nmap `127.0.0.1` port `8000`, Direct → bar appears, finishes green within ~1–2 s, port table renders.
2. nmap `scanme.nmap.org`, Tor → bar animates for the duration (minutes), timer ticks, finishes green, table renders. Confirms the "not frozen" goal.
3. A deliberately invalid target or unreachable host → bar finishes red, raw-output `<details>` auto-opens.
4. Switching tabs mid-scan and back does not duplicate bars (idempotent `start`).
5. ffuf / gobuster / whatweb / subfinder / msfvenom each show the bar (smoke check that `wireToolForm` path is wired).

## Risks / edge cases

- **Fast scans** (revshell/msfvenom generators, localhost nmap) finish almost instantly — the bar flashes briefly to green. Acceptable; honest.
- **Page reload mid-scan** loses the in-browser start time. The WS replays buffered output and may send `done` immediately for an already-finished scan; in that case the bar starts and finishes in the same tick (elapsed shows `0:00`). Acceptable — reconnect-time accuracy is out of scope.
- **Multiple rapid submits** on the same tab: each `start()` resets the single cached instance; the latest scan's WS owns the bar. Prior WS for that tool, if any, is effectively abandoned (same as today's behavior for output).
