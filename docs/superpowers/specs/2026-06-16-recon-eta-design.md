# Auto-recon ETA — Design

**Date:** 2026-06-16
**Status:** approved (brainstorm)
**Branch:** `feat/recon-eta`

## Goal

Show a live, self-refining time estimate while an Auto-recon run is in progress:
`⏱ Stage 4/12 · 0:48 elapsed · ~3m left`. Rough on start, snaps accurate once
nmap reveals how many web URLs there are. Beginner-friendly, honest about variance.

## Background (current code)

- Auto-recon is a frontend-orchestrated sequential chain: `runReconChain(...)` in
  `src/pentk_web/static/app.js`. Stages run in fixed order, each via `runScanAsync`,
  each wrapped by `addReconStageRow(label) → {start, done}`.
- Stage set depends on enabled checkboxes (`stages` Set) AND target type:
  internetdb (public IP only), subfinder + gau (domains only), nmap (always),
  searchsploit (per unique service+version from nmap, capped 8), then per web URL
  (capped `RECON_MAX_WEB_URLS = 5`) × enabled {wafw00f, whatweb, httpx, ffuf,
  gobuster, nikto, nuclei, gowitness}.
- The **web-URL count is unknown until nmap finishes** (`reconBuildWebUrls(target,
  nmap.findings)`), and ffuf/nikto/nuclei are high-variance — so a fixed upfront
  number can't be accurate. This is why the estimate must refine.
- The nmap tab already has an ETA: `_ETA_TABLE[timing][bucket]` (range strings),
  `_bucketIndex(portCount)`, `countPorts(spec)`, `estimateScanTime(...)`. We reuse
  `countPorts` + `_bucketIndex` and add a **numeric** seconds table for nmap.
- Stop-scan already added: `reconAbort`, `currentReconScanId`, `abortGuard()`,
  `#recon-stop`, and a reset block at the top of `runReconChain`. The ETA hooks
  alongside these.

## Architecture

Frontend-only. One controller + one pure estimator, both in `app.js`.

### 1. Duration model (pure, testable-by-inspection)

A constant table of typical per-run seconds (rough, documented as such):

```js
const RECON_SECS = {
  internetdb: 3, subfinder: 20, gau: 12, searchsploit: 2,
  wafw00f: 5, whatweb: 5, httpx: 6, ffuf: 60, gobuster: 60,
  nikto: 180, nuclei: 120, gowitness: 12,
};
const RECON_WEB_TOOLS = ["wafw00f", "whatweb", "httpx", "ffuf", "gobuster", "nikto", "nuclei", "gowitness"];
```

Numeric nmap seconds (midpoints aligned to `_bucketIndex`'s 4 buckets, × a Tor
multiplier when proxied):

```js
const _NMAP_SECS = {           // [timing][bucket]  tiny/small/medium/large
  T0: [240, 2700, 7200, 18000], T1: [90, 2400, 7200, 10800],
  T2: [60, 150, 1800, 5400],    T3: [20, 75, 600, 1500],
  T4: [10, 30, 360, 600],       T5: [6, 20, 210, 330],
};
function nmapSecs(portCount, timing, egress) {
  const row = _NMAP_SECS[timing] || _NMAP_SECS.T3;
  const s = row[_bucketIndex(portCount === null ? 1000 : portCount)];
  return egress !== "direct" ? s * 4 : s;   // Tor is several× slower
}
```

Pure estimator returns total seconds + planned stage count:

```js
function reconEstimate({ stages, target, ports, timing, egress, webUrls, services }) {
  const on = (s) => stages.has(s);
  let secs = 0, count = 0;
  if (on("internetdb") && reconIsPublicIp(target)) { secs += RECON_SECS.internetdb; count++; }
  if (on("subfinder") && reconIsDomain(target)) { secs += RECON_SECS.subfinder; count++; }
  if (on("gau") && reconIsDomain(target)) { secs += RECON_SECS.gau; count++; }
  secs += nmapSecs(countPorts(ports), timing, egress); count++;             // nmap always
  if (on("searchsploit")) { secs += services * RECON_SECS.searchsploit; count += services; }
  const perUrl = RECON_WEB_TOOLS.filter(on).reduce((a, t) => a + RECON_SECS[t], 0);
  const perUrlCount = RECON_WEB_TOOLS.filter(on).length;
  secs += webUrls * perUrl; count += webUrls * perUrlCount;
  return { secs, count };
}
```

### 2. Two compute points (the "refine")

- **On run start:** `webUrls = 1`, `services = 0` (both unknown). Immediate ballpark.
- **After nmap finishes:** recompute with real `webUrls = min(reconBuildWebUrls(target,
  nmap.findings).length, RECON_MAX_WEB_URLS)` and `services = min(#open_port, 8)`
  (close enough; searchsploit is ~2s each). Updates total seconds + `M`.

### 3. ETA controller

Attached to a new `#recon-eta` element, mirroring the `getScanProgress` style:

```js
const reconEta = {
  total: 0, planned: 0, done: 0, startMs: 0, timer: null,
  start(params) { ...compute initial {secs,count}; set total/planned/done=0;
                  startMs=Date.now(); show; tick(); setInterval(tick,1000) },
  refine(params) { ...recompute {secs,count}; update total/planned; tick() },
  step() { this.done++; this.tick(); },
  tick() { render `⏱ Stage {done}/{planned} · {elapsed} elapsed · {remaining}` },
  stop() { clearInterval; hide },
};
```

- `remaining` = `max(0, total − elapsed)` → `~Xm`/`~Xs`; when 0 but `done < planned`,
  show `…wrapping up`.
- `elapsed` uses the existing `fmtElapsed`.

### 4. Wiring into `runReconChain`

- Top reset block (added by stop-scan): also `reconEta.start({stages, target, ports, timing, egress, webUrls:1, services:0})`.
- Right after nmap's `row.done(...)`: `reconEta.refine({stages, target, ports, timing, egress, webUrls: min(reconBuildWebUrls(...).length, RECON_MAX_WEB_URLS), services: Math.min(totalPorts, 8)})`.
- `addReconStageRow(...).done(...)` calls `reconEta.step()` once per stage — single
  edit in `addReconStageRow`, so every stage (current + future) counts automatically.
- All three chain exits (`no web urls` return, normal end, and the submit handler's
  `finally` that also covers `abortGuard` returns) call `reconEta.stop()`.

## Data flow

```
Run → reconEta.start (rough: 1 web URL)        → ticker renders Stage 0/M · 0:00 · ~Xm
  stage completes → addReconStageRow.done → reconEta.step (done++)
  nmap completes → reconEta.refine (real web-URL + service counts) → M + total snap accurate
  ... web stages each step() ...
  chain ends / aborted → reconEta.stop (hide)
```

## Error handling / edge cases

- `countPorts` returns null for an unparseable custom port list → `nmapSecs` treats
  as 1000 (top-1000 default), so the estimate still renders.
- Overrun (ffuf/nikto slower than modelled): `remaining` clamps at 0 and shows
  `…wrapping up` rather than going negative.
- 0 web URLs after nmap: `refine` sets webUrls=0; `M` shrinks; chain hits the
  "no web services" early return which calls `stop()`.
- Abort (Stop recon): the submit `finally` calls `stop()`; partial elapsed discarded.

## Testing

Frontend-only, no backend change → **pytest suite stays 550**. No JS test harness in
pentk (same as all prior UI work): `node --check src/pentk_web/static/app.js` +
manual GUI smoke (watch the header refine after nmap; verify it hides on
completion and on Stop). The estimator is a small pure function reviewable by
inspection.

## Files

- Modify: `src/pentk_web/static/index.html` — add `#recon-eta` div next to `#recon-summary`.
- Modify: `src/pentk_web/static/app.js` — `RECON_SECS`, `RECON_WEB_TOOLS`, `_NMAP_SECS`,
  `nmapSecs`, `reconEstimate`, `reconEta` controller; `reconEta.step()` in
  `addReconStageRow.done`; start/refine/stop wiring in `runReconChain` + submit handler.

## Out of scope

- Server-side timing telemetry / learned per-tool averages (constants are fine).
- Changing the nmap-tab ETA (untouched; we only add a parallel numeric table).
- Per-stage countdowns (we show one overall header, not per-row ETAs).
