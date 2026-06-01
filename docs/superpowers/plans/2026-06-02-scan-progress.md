# Scan Progress Indicator Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a frontend-only indeterminate progress bar + live elapsed timer under each tool's status line, shown from scan submit until the scan reaches a terminal state, and clear stale findings/output on every new submit.

**Architecture:** Pure client-side change in `src/pentk_web/static/`. A `getScanProgress(statusEl)` factory creates/caches one progress widget per tool, anchored after that tool's status `<div>`. Both submit paths (the bespoke `#scan-form` nmap handler and the generic `wireToolForm`) call `start()` after clearing prior results; `attachWS` calls `finish(success)` on the WebSocket `done` frame (resolving real success/error via `GET /api/scans/{id}`) or `fail()` on a socket error. No backend, API, schema, or DB change.

**Tech Stack:** Vanilla JS, Tailwind (CDN) utility classes, one custom CSS keyframe. No new dependencies.

**Reference spec:** [`docs/superpowers/specs/2026-06-02-scan-progress-design.md`](../specs/2026-06-02-scan-progress-design.md).

**Branch:** `feat/scan-progress` (already created; base = `feat/beginner-polish-2`).

**Note on tests:** This repo has no JavaScript test framework — the pytest suite is backend-only and is unaffected by this change. The automated gate for each JS/HTML task is `node --check` for syntax (skip if `node` is unavailable in your environment) plus a final in-browser manual verification task. Do NOT add a JS test framework (YAGNI).

---

## Task 1: Progress-bar CSS

**Files:**
- Modify: `src/pentk_web/static/index.html:8-11` (the `<style>` block)

- [ ] **Step 1: Add the progress styles + keyframe**

In `src/pentk_web/static/index.html`, find the `<style>` block (lines 8-11):

```html
  <style>
    [x-cloak]{display:none!important;}
    pre.term{background:#0b0f14;color:#cde;border-radius:.5rem;padding:.75rem;font:12px/1.4 ui-monospace,monospace;white-space:pre-wrap;word-break:break-all;max-height:60vh;overflow:auto;}
  </style>
```

Replace it with:

```html
  <style>
    [x-cloak]{display:none!important;}
    pre.term{background:#0b0f14;color:#cde;border-radius:.5rem;padding:.75rem;font:12px/1.4 ui-monospace,monospace;white-space:pre-wrap;word-break:break-all;max-height:60vh;overflow:auto;}
    .scan-progress{margin-top:.5rem;display:flex;align-items:center;gap:.5rem;}
    .scan-progress .track{flex:1;height:6px;border-radius:9999px;background:#e2e8f0;overflow:hidden;}
    .scan-progress .bar{height:100%;width:40%;border-radius:9999px;background:#2563eb;}
    .scan-progress.running .bar{animation:pentk-indeterminate 1.1s ease-in-out infinite;}
    .scan-progress.success .bar{width:100%;background:#16a34a;animation:none;}
    .scan-progress.error .bar{width:100%;background:#dc2626;animation:none;}
    .scan-progress .label{font-size:.75rem;color:#475569;font-variant-numeric:tabular-nums;white-space:nowrap;}
    @keyframes pentk-indeterminate{0%{margin-left:-40%;}100%{margin-left:100%;}}
  </style>
```

- [ ] **Step 2: Verify the styles are present**

Run: `grep -c "pentk-indeterminate" src/pentk_web/static/index.html`
Expected: `2` (one in the `.running .bar` rule, one in the `@keyframes` definition).

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): progress-bar CSS (indeterminate stripe + states)"
```

---

## Task 2: `getScanProgress` factory + elapsed formatter

**Files:**
- Modify: `src/pentk_web/static/app.js` (insert immediately before the `// --- scan run` section at line 149)

- [ ] **Step 1: Add the helper functions**

In `src/pentk_web/static/app.js`, find this line (currently line 149):

```javascript
// --- scan run ------------------------------------------------------------
```

Insert the following block IMMEDIATELY BEFORE that line:

```javascript
// --- scan progress -------------------------------------------------------
// Format a millisecond duration as "M:SS".
function fmtElapsed(ms) {
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  return `${m}:${String(s % 60).padStart(2, "0")}`;
}

// Create (or reuse) a progress widget anchored right after `statusEl`.
// Cached on statusEl._progress so each tool has exactly one widget.
function getScanProgress(statusEl) {
  if (statusEl._progress) return statusEl._progress;
  const wrap = document.createElement("div");
  wrap.className = "scan-progress hidden";
  wrap.innerHTML = '<div class="track"><div class="bar"></div></div><div class="label"></div>';
  statusEl.insertAdjacentElement("afterend", wrap);
  const label = wrap.querySelector(".label");
  let timer = null;
  let startedAt = 0;

  const stopTimer = () => { if (timer) { clearInterval(timer); timer = null; } };

  const api = {
    start() {
      stopTimer();
      wrap.classList.remove("hidden", "success", "error");
      wrap.classList.add("running");
      startedAt = Date.now();
      label.textContent = "⏱ 0:00";
      timer = setInterval(() => {
        label.textContent = "⏱ " + fmtElapsed(Date.now() - startedAt);
      }, 1000);
    },
    finish(success) {
      stopTimer();
      const elapsed = fmtElapsed(Date.now() - startedAt);
      wrap.classList.remove("running");
      wrap.classList.add(success ? "success" : "error");
      label.textContent = (success ? "✓ done in " : "✗ failed in ") + elapsed;
    },
    fail(reason) {
      stopTimer();
      wrap.classList.remove("running");
      wrap.classList.add("error");
      label.textContent = "✗ " + reason;
    },
  };
  statusEl._progress = api;
  return api;
}

```

- [ ] **Step 2: Verify syntax**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0, no output. (If `node` is not installed, skip — Task 6's browser load will surface any syntax error.)

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): add getScanProgress widget factory + elapsed formatter"
```

---

## Task 3: Wire progress finish/fail into `attachWS`

**Files:**
- Modify: `src/pentk_web/static/app.js:186-216` (the `attachWS` function)

**Why:** `attachWS` is the single place every tool's WebSocket `done` frame is handled. Driving `finish()`/`fail()` here covers all tools at once. The current code appends `" — done"` unconditionally; this task instead resolves the real terminal status via `GET /api/scans/{id}` so the bar can show success (green) vs error (red), and auto-opens the raw-output `<details>` on failure.

- [ ] **Step 1: Replace the `attachWS` function**

Find the current `attachWS` (lines 186-216):

```javascript
function attachWS(scanId, outEl = null, statusElId = "scan-status") {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  const out = outEl ?? $("#scan-output");
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      $(`#${statusElId}`).textContent += " — done";
      // Pull parsed findings if the caller passed a renderer hint.
      if (out._findingsContainer && out._findingsRenderer) {
        fetch(`/api/scans/${scanId}/findings`)
          .then(r => r.json())
          .then(findings => {
            out._findingsContainer.classList.remove("hidden");
            out._findingsRenderer(findings, out._findingsContainer);
            // If no findings, auto-expand the raw-output <details> so the
            // user can see what the tool actually printed (likely an error).
            if (!findings.length && out._findingsDetailsId) {
              const det = document.getElementById(out._findingsDetailsId);
              if (det) det.setAttribute("open", "");
            }
          });
      }
      return;
    }
    out.textContent += msg.chunk + "\n";
    out.scrollTop = out.scrollHeight;
  };
  ws.onerror = () => out.textContent += "\n[ws error]\n";
}
```

Replace it with:

```javascript
function attachWS(scanId, outEl = null, statusElId = "scan-status") {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  const out = outEl ?? $("#scan-output");
  const statusEl = $(`#${statusElId}`);
  const progress = statusEl ? statusEl._progress : null;
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      // Resolve the real terminal status so we can color the bar and decide
      // whether to auto-expand the raw output. The WS 'done' frame fires for
      // done/error/cancelled alike; only the Scan row distinguishes them.
      fetch(`/api/scans/${scanId}`)
        .then(r => r.json())
        .then(scan => {
          const ok = scan.status === "done";
          if (statusEl) statusEl.textContent += ok ? " — done" : ` — ${scan.status}`;
          if (progress) progress.finish(ok);
          if (out._findingsContainer && out._findingsRenderer) {
            return fetch(`/api/scans/${scanId}/findings`)
              .then(r => r.json())
              .then(findings => {
                out._findingsContainer.classList.remove("hidden");
                out._findingsRenderer(findings, out._findingsContainer);
                // Auto-expand raw output when there's nothing to show or the
                // scan failed, so the user can see what the tool printed.
                if ((!findings.length || !ok) && out._findingsDetailsId) {
                  const det = document.getElementById(out._findingsDetailsId);
                  if (det) det.setAttribute("open", "");
                }
              });
          }
        })
        .catch(() => { if (progress) progress.finish(false); });
      return;
    }
    out.textContent += msg.chunk + "\n";
    out.scrollTop = out.scrollHeight;
  };
  ws.onerror = () => {
    out.textContent += "\n[ws error]\n";
    if (progress) progress.fail("connection lost");
  };
}
```

- [ ] **Step 2: Verify syntax**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0. (Skip if `node` unavailable.)

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): attachWS resolves terminal status, drives progress finish/fail"
```

---

## Task 4: Start progress + clear stale results in the nmap submit handler

**Files:**
- Modify: `src/pentk_web/static/app.js:174-183` (tail of the `#scan-form` submit handler)

**Why:** This is the bespoke nmap path. It must clear the previous findings table (the stale-results bug) and call `start()` before `attachWS`.

- [ ] **Step 1: Replace the post-POST block**

Find this block inside the `#scan-form` submit handler (currently lines 172-183):

```javascript
  $("#cmd-preview").classList.remove("hidden");
  $("#cmd-preview").textContent = "$ " + scan.command;
  $("#scan-status").classList.remove("hidden");
  $("#scan-status").textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
  const out = $("#scan-output");
  $("#scan-output-details").classList.remove("hidden");
  out.textContent = "";
  out._findingsContainer = $("#scan-findings");
  out._findingsRenderer = renderNmapFindings;
  out._findingsContainer.dataset.scanId = String(scan.id);
  out._findingsDetailsId = "scan-output-details";
  attachWS(scan.id, out, "scan-status");
```

Replace it with:

```javascript
  $("#cmd-preview").classList.remove("hidden");
  $("#cmd-preview").textContent = "$ " + scan.command;
  const statusEl = $("#scan-status");
  statusEl.classList.remove("hidden");
  statusEl.textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
  const out = $("#scan-output");
  $("#scan-output-details").classList.remove("hidden");
  out.textContent = "";
  out._findingsContainer = $("#scan-findings");
  out._findingsRenderer = renderNmapFindings;
  out._findingsContainer.dataset.scanId = String(scan.id);
  // Clear the previous run's table so stale findings don't linger.
  out._findingsContainer.innerHTML = "";
  out._findingsContainer.classList.add("hidden");
  out._findingsDetailsId = "scan-output-details";
  getScanProgress(statusEl).start();
  attachWS(scan.id, out, "scan-status");
```

- [ ] **Step 2: Verify syntax**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0. (Skip if `node` unavailable.)

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): nmap submit starts progress + clears stale findings"
```

---

## Task 5: Start progress + clear stale results in `wireToolForm`

**Files:**
- Modify: `src/pentk_web/static/app.js:234-251` (tail of the `wireToolForm` submit handler)

**Why:** This generic path backs ffuf, gobuster, whatweb, subfinder, and msfvenom. Same treatment: clear stale findings (only the tools that have a findings container) and `start()` before `attachWS`.

- [ ] **Step 1: Replace the post-POST block**

Find this block inside `wireToolForm` (currently lines 234-251):

```javascript
    $(`#${cmdPreviewId}`).classList.remove("hidden");
    $(`#${cmdPreviewId}`).textContent = "$ " + scan.command;
    $(`#${statusId}`).classList.remove("hidden");
    $(`#${statusId}`).textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
    const out = $(`#${outputId}`);
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
      out._findingsContainer.dataset.scanId = String(scan.id);
      if (opts.outputDetailsId) out._findingsDetailsId = opts.outputDetailsId;
    }
    if (opts.outputDetailsId) {
      $(`#${opts.outputDetailsId}`).classList.remove("hidden");
    } else {
      out.classList.remove("hidden");
    }
    out.textContent = "";
    attachWS(scan.id, out, statusId);
```

Replace it with:

```javascript
    $(`#${cmdPreviewId}`).classList.remove("hidden");
    $(`#${cmdPreviewId}`).textContent = "$ " + scan.command;
    const statusEl = $(`#${statusId}`);
    statusEl.classList.remove("hidden");
    statusEl.textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
    const out = $(`#${outputId}`);
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
      out._findingsContainer.dataset.scanId = String(scan.id);
      // Clear the previous run's findings so stale results don't linger.
      out._findingsContainer.innerHTML = "";
      out._findingsContainer.classList.add("hidden");
      if (opts.outputDetailsId) out._findingsDetailsId = opts.outputDetailsId;
    }
    if (opts.outputDetailsId) {
      $(`#${opts.outputDetailsId}`).classList.remove("hidden");
    } else {
      out.classList.remove("hidden");
    }
    out.textContent = "";
    getScanProgress(statusEl).start();
    attachWS(scan.id, out, statusId);
```

- [ ] **Step 2: Verify syntax**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0. (Skip if `node` unavailable.)

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): wireToolForm starts progress + clears stale findings"
```

---

## Task 6: Deploy + manual verification

**Files:** none (verification only)

**Why:** No JS test harness exists, so behavior is confirmed in the running app. This also catches any syntax error if `node --check` was skipped.

- [ ] **Step 1: Confirm the backend suite still passes (no backend change expected)**

Run (in an environment with the venv, e.g. the container or a WSL checkout):
```bash
pytest -q
```
Expected: same pass count as before this branch (no new failures). If `pytest` isn't available locally, note it and rely on the unchanged-backend argument.

- [ ] **Step 2: Push the branch and redeploy on the server**

On the laptop:
```bash
git push -u origin feat/scan-progress
```
On the media server:
```bash
cd ~/projects/pentk
git fetch origin
git checkout feat/scan-progress
docker compose --env-file .env.compose up -d --build
```
(Static files are baked into the image via editable install, so a rebuild is required to pick up the changed `app.js`/`index.html`.)

- [ ] **Step 3: Browser checks (at `http://192.168.0.216:8000`)**

Confirm each:
- [ ] **Fast success:** nmap target `127.0.0.1`, ports `8000`, Origin **Direct** → bar appears running, then turns green with `✓ done in 0:0X`, and the port table shows `8000/tcp open`.
- [ ] **Slow run animates:** nmap target `scanme.nmap.org`, blank ports, Origin **Tor / SOCKS5** → bar animates and the `⏱ M:SS` timer ticks up for the duration; finishes green; table renders. (Proves "not frozen.")
- [ ] **Stale cleared:** immediately after the fast `127.0.0.1` run, start the `scanme.nmap.org` run — the previous port table disappears the moment you click Run (does not linger).
- [ ] **Failure path:** nmap target `10.255.255.1` (unroutable), ports `80`, Origin **Direct** → bar finishes red with `✗ failed in …` OR green with an empty table; either way the raw-output `<details>` auto-opens. (If nmap exits 0 with no open ports, this shows the empty-table branch; both are acceptable.)
- [ ] **Other tools wired:** open the ffuf tab, submit any run → a progress bar appears under its status line. Repeat-glance for gobuster, whatweb, subfinder, msfvenom.
- [ ] **No duplicate bars:** switch to another tab mid-scan and back → exactly one bar under the status line (idempotent `start`).

- [ ] **Step 4: Final note (no commit needed — code already committed per task)**

If any check fails, fix on the laptop, push, rebuild, re-verify. Once all pass, the branch is ready to merge.

---

## Self-review notes

- **Spec coverage:** indeterminate bar + timer (Tasks 1-2), start on submit + clear stale (Tasks 4-5), finish success/error via `GET /api/scans/{id}` + auto-open raw on failure (Task 3), ws error → fail (Task 3), scope = all attachWS tools / listener excluded (listener never calls `attachWS`, so untouched by construction), manual test matrix (Task 6). All covered.
- **Type/name consistency:** `getScanProgress` / `fmtElapsed` / `_progress` / `.scan-progress` / `pentk-indeterminate` / `.start()` / `.finish(success)` / `.fail(reason)` used identically across Tasks 1-5.
- **No placeholders:** every code step shows complete before/after text.
