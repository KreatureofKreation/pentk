# Login helper (creds → session cookie) — design

**Date:** 2026-06-04
**Status:** approved (design phase)

## Goal

Auto-obtain a session cookie for an authorised target: the user supplies the
login URL + credentials + field names; pentk POSTs the login form (scraping a
CSRF token first if needed), captures the resulting `Set-Cookie`, and writes it
to the per-engagement cookie store — so authed-recon and the adversarial tabs
get the cookie without the manual mint. Generalises the DVWA cookie-mint
one-liner.

Feature 2 of the cookie program (authed-recon shipped; mitmproxy later).

## Non-goals

- No brute force / credential guessing (that's hydra).
- No generic crawler-based login detection — the user names the fields.
- No persistent server-side cookie storage (browser localStorage, as established).

## Component A — backend endpoint

`POST /api/engagements/{eid}/login` (new router `src/pentk_api/routers/login.py`,
registered in the app like the other routers).

- **Request (`LoginIn`):** `login_url` (http/https), `username`, `password`,
  `username_field="username"`, `password_field="password"`,
  `csrf_field: str|None=None`, `extra: str|None=None` (raw `k=v&k2=v2` appended
  to the POST body), `egress: Literal["direct","privado"]="privado"`.
- **Flow** with one `httpx.Client(follow_redirects=True, timeout=20, proxy=…)`
  (proxy = `proxy.url()` when `egress=="privado"`, else `None`):
  1. If `csrf_field`: `GET login_url`; scrape the token with a regex that
     matches both attribute orders —
     `name=['"]<field>['"][^>]*?value=['"]([^'"]+)['"]` and
     `value=['"]([^'"]+)['"][^>]*?name=['"]<field>['"]`.
  2. Build the form: `{username_field: username, password_field: password}`
     + the token (`{csrf_field: token}`) + parsed `extra`.
  3. `POST login_url` with the form (shared cookie jar).
  4. Capture cookies from `client.cookies` → `"; ".join(f"{k}={v}")`.
- **Response (`LoginOut`):** `ok: bool`, `cookie: str`, `status: int|None`,
  `error: str|None`. `ok = bool(cookie)` (got at least one cookie).
- **Validation:** `login_url` via the URL guard (http/https, no control chars);
  host via `validate_target_address`. 404 if engagement missing. Network/timeout
  errors → `200 {ok:false, error:"<msg>", cookie:""}` (not a 500 — it's an
  expected outcome the UI surfaces).
- **Egress:** reuses `get_proxy`. Internal lab (dvwa) → direct; real target → Tor.

## Component B — frontend panel

A collapsible **"Get a cookie (log in)"** `<details>` at the top of the
Auto-recon tab, above the Cookie field:
- Inputs: login URL, username, password, username field, password field, CSRF
  field (optional), extra (optional), origin (Tor/Direct).
- **Log in** button → `POST /api/engagements/<eid>/login` → on `ok`: fill the
  recon **Cookie** field with `cookie`, call `saveEngagementCookie(eid, cookie)`
  (the authed-recon store → autofills sqlmap/dalfox/hydra), and show
  `✓ got cookie (status N)`. On `!ok`: show `✗ <error>` / "no cookie returned".
- DVWA preset hint in placeholders: URL `http://dvwa/login.php`, user `admin`,
  pass `password`, CSRF field `user_token`, extra `Login=Login`.

## Data flow

```
login form ─POST /engagements/{eid}/login─► httpx (GET token → POST creds)
   └─ Set-Cookie ─► LoginOut.cookie ─► recon Cookie field + saveEngagementCookie(eid)
                                          └─► authed-recon + sqlmap/dalfox/hydra
```

## Error handling

- Missing CSRF token when `csrf_field` set → proceed without it (some apps
  don't require it); the POST may still succeed or return no cookie → `ok:false`.
- httpx `RequestError`/timeout → `{ok:false, error}`.
- No cookie in jar after POST → `{ok:false, error:"login produced no cookie"}`.

## Testing

`respx` mocks httpx:
- CSRF flow: mock `GET login.php` returning a page with
  `name='user_token' value='abc'`, mock `POST login.php` returning
  `Set-Cookie: PHPSESSID=sess` → endpoint returns `ok:true`,
  `cookie` contains `PHPSESSID=sess`, and the POST body included `user_token=abc`.
- No-CSRF flow: only the POST mocked.
- Network error → `ok:false`.
- 404 for unknown engagement.

Frontend: `node --check` + GUI smoke (DVWA login → cookie appears + autofills).

## Build / deploy

Single branch `feat/login-helper`. Build → `pentk test` → GUI smoke (DVWA
login → cookie → run authed recon with it) → ff-merge → prune.
