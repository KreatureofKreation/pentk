# Authenticated recon (cookie propagation) — design

**Date:** 2026-06-04
**Status:** approved (design phase)

## Goal

Let the user run **authenticated** recon: supply a session cookie once on the
Auto-recon tab; it's passed to the web recon tools so they scan as a logged-in
user, stored per-engagement, and auto-filled into the adversarial tabs
(sqlmap/dalfox/hydra) so it never has to be re-pasted.

This is the first of a 3-feature program; it establishes the **per-engagement
cookie store** that the later **login helper** and **mitmproxy** features will
populate. Those are out of scope here.

## Non-goals

- No cookie *acquisition* (login helper / mitmproxy come later).
- No nikto/gowitness cookie wiring (no clean per-run cookie flag — deferred).
- No backend persistence of the cookie (browser localStorage; per-browser).

## Component A — per-wrapper cookie support

Add an optional `cookie: str | None = None` to five web wrappers; when set, emit
the tool's cookie flag (no cookie → unchanged command):

| Wrapper | Flag emitted |
|---------|--------------|
| whatweb | `--cookie=<c>` |
| ffuf | `-H` `Cookie: <c>` |
| gobuster | `-H` `Cookie: <c>` |
| httpx | `-H` `Cookie: <c>` |
| nuclei | `-H` `Cookie: <c>` |

Validation: a shared `validate_cookie(value)` in `pentk_core/validators.py`
rejects control chars (`\x00\n\r`) and returns the value (cookies are passed as
a single argv element, so no shell risk). Each wrapper calls it when `cookie`
is set. `cookie` rides in the existing `args` dict — **no `ScanIn` Literal
change**; the `*Args` dataclasses just gain the field (default `None`,
backward-compatible).

## Component B — cookie store (frontend)

`localStorage["pentk_cookie_" + eid]`. Two helpers in `app.js`:
- `saveEngagementCookie(eid, cookie)` — store (or remove if empty).
- `loadEngagementCookie(eid)` — read (or `""`).

This is the shared seam the login-helper/mitmproxy will write to later.

## Component C — Auto-recon uses + stores the cookie

- **index.html**: add a **Cookie (optional)** field to `#recon-form`.
- **app.js `runReconChain`**: read the cookie; on a non-empty value call
  `saveEngagementCookie(eid, cookie)`. Pass `cookie` into the args of the
  whatweb, ffuf, gobuster, httpx, nuclei stages (only those; passive stages —
  subfinder/gau/internetdb/nmap/searchsploit/wafw00f/gowitness/nikto — ignore it).
- Teaching note: cookie = authenticated scanning; only for sites you can log
  into / are authorised to test.

## Component D — adversarial autofill

When sqlmap/dalfox/hydra open (the existing `showTab` hook that already calls
`populateReconPicker`), additionally: if the tab's `[name=cookie]` field is
empty and a stored cookie exists for the active engagement, fill it and show a
small "↻ using saved cookie" hint. The user can overwrite it.

## Data flow

```
Auto-recon Cookie field
  ├─ saveEngagementCookie(eid) ─► localStorage[pentk_cookie_eid] ─► sqlmap/dalfox/hydra autofill
  └─ runReconChain ─► whatweb/ffuf/gobuster/httpx/nuclei args.cookie ─► authenticated scan
```

## Error handling

- Empty cookie → no flag, nothing stored, no autofill (current behaviour).
- Control chars in cookie → `validate_cookie` raises `ValueError` → 400 (same
  path as other bad args).
- No engagement / no stored cookie → adversarial fields left as-is.

## Testing

- **Backend** — per wrapper (whatweb/ffuf/gobuster/httpx/nuclei): `cookie="a=b"`
  → correct flag present with the right value; no cookie → flag absent. Plus a
  `validate_cookie` unit test (accepts `PHPSESSID=x; security=low`, rejects a
  newline). ~12 tests.
- **Frontend** — `node --check app.js`; GUI smoke: set a cookie on Auto-recon,
  run, confirm the web stages used it (DVWA authed page reachable) and that
  opening sqlmap shows the cookie pre-filled.

## Build / deploy

Single branch `feat/authed-recon`. Build → `pentk test` (≈518) → GUI smoke →
ff-merge → prune.
