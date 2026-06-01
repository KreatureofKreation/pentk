# pentk — nmap port-scope toggle + live ETA design

**Date:** 2026-06-02
**Status:** Approved (brainstorming)
**Branch:** `feat/scan-progress` (stacked on the progress-bar work)

## Problem

The nmap tab's Ports field is a free-text box. Beginners don't know that leaving it blank means "top 1000," that a full scan needs `1-65535`, or that a full scan over Tor at T2 can take hours. There's no guidance on how long a chosen combination will take.

## Goal

1. A **port-scope segmented control** (Top 1000 / All ports / Custom) above the Ports field that fills/locks the field appropriately, so a full scan is one click and the meaning of each choice is explicit.
2. A **live ETA hint** under the Run button that estimates scan duration from the chosen scope × timing × origin, updating on any change.

Non-goals: changing nmap flags, backend, validators, or the command itself. `1-65535` already passes the existing `^[0-9,\-]+$` ports validator. Frontend-only.

## Design

### Port-scope segmented control

Three `type="button"` buttons inserted between the Target field and the Ports field in `#scan-form`:

```
Port scope
[ Top 1000 ]  [ All ports ]  [ Custom ]
```

- Active button highlighted with the existing `bg-slate-200` style (same as nav tabs).
- **Top 1000** (default): Ports `<input>` value cleared, `disabled = true` (greyed), placeholder "leave blank for top 1000". Submitting sends no ports → nmap top-1000.
- **All ports**: Ports `<input>` value set to `1-65535`, `disabled = true`.
- **Custom**: Ports `<input>` `disabled = false`, focused; user types `22,80,443` or ranges.

The submit handler already reads `f.ports.value.trim()` directly in JS, which works regardless of the `disabled` attribute (disabled only suppresses native form serialization, not property reads). So no submit-path change beyond what the progress work already added.

### Live ETA hint

A `<div id="scan-eta">` under the Run button. Text form:

```
⏱ Estimated: ~3–10 min · all ports, T4, direct
```

Recomputed by `updateScanEta()` on: scope-button click, Timing `<select>` change, Origin `<select>` change, and (for Custom) Ports `<input>` input. Also once on page load.

### ETA model

Two pure helpers in `app.js`:

- `countPorts(spec)` → integer count, or `null` if unparseable. Blank → 1000 (top-1000 default). Splits on commas; `a-b` expands to `b-a+1`; bare digits count 1; anything else → `null`.
- `estimateScanTime(portCount, timing, egress)` → display string.
  - Bucket by count: **tiny** ≤200, **small** ≤2000, **medium** ≤15000, **large** >15000.
  - Direct-egress range lookup table, timing (`T0`–`T5`) × bucket:

    | timing | tiny | small | medium | large |
    |--------|------|-------|--------|-------|
    | T0 | 1–5 min | 30+ min | hours | many hours |
    | T1 | 30–90 s | 15–40 min | 1–2 h | hours |
    | T2 | 20–60 s | 1–3 min | 20–40 min | 1–2 h |
    | T3 | 5–15 s | 20–40 s | 5–15 min | 10–30 min |
    | T4 | 3–10 s | 10–30 s | 2–8 min | 3–10 min |
    | T5 | 2–6 s | 5–15 s | 1–5 min | 2–6 min |

  - If `egress !== "direct"` (i.e. proxied/Tor): append ` · via Tor: several× slower`, and for **large** bucket prepend a `⚠` and the word "avoid" (`⚠ hours over Tor — avoid; use Direct on your own lab`).
  - Scope label (`top 1000` / `all ports` / `custom`) + timing + origin appended for context.
  - `countPorts` returning `null` (bad custom input) → `Estimated: depends on your port list`.

The form's Timing select only exposes T2/T3/T4 today; the table covers T0–T5 so it stays correct if more options are added.

## What does NOT change

- No Python, API, schema, DB, or validator change.
- nmap flags and command construction unchanged.
- Other tool tabs unchanged (only nmap has a ports field).
- The progress-bar behavior from the prior work is untouched.

## Testing

No JS test framework (backend pytest unaffected). `node --check` for syntax + browser manual:

1. Default load → "Top 1000" active, Ports greyed/blank, ETA shows a top-1000/T2(default)/Tor(default) estimate.
2. Click **All ports** → field shows `1-65535`, greyed; ETA updates to large-bucket text.
3. Change Timing T2→T4 and Origin Tor→Direct → ETA text updates live each time.
4. Click **Custom** → field editable, focus; type `1-100` → ETA shows tiny/small estimate; type garbage `abc` → ETA shows "depends on your port list".
5. Run an **All ports** + T4 + Direct scan against `scanme.nmap.org` → command preview shows `-p 1-65535`, scan runs, progress bar + findings work as before.

## Risks / edge cases

- **Disabled input + JS read:** confirmed `f.ports.value` returns the set value even when `disabled`. If a future refactor switches to `FormData(form)`, the disabled field would drop out — noted here so that change also flips these to `readonly` instead of `disabled`.
- **ETA accuracy:** deliberately ranges, not promises. Real time depends on target responsiveness, firewalling, and open-port count for `-sV`. The label says "Estimated."
- **Custom huge ranges:** `countPorts("1-65535,...")` could exceed 65535; bucket caps at "large" regardless, so the message stays sane.
