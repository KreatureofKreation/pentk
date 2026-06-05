# Login helper Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `POST /api/engagements/{eid}/login` that logs into a target with supplied creds (scraping a CSRF token if named), captures the session cookie, and a frontend panel that drops that cookie into the per-engagement store.

**Architecture:** Login logic lives in `pentk_runner/login.py` (`do_login`, plain `httpx.Client` — SOCKS-aware) for testability with `respx`; a thin router maps it to JSON. The endpoint test monkeypatches `do_login` to avoid the respx-vs-TestClient transport clash. Frontend writes the result into the cookie store built for authed-recon.

**Tech Stack:** httpx[socks] (already a dep), respx (test), FastAPI, vanilla JS.

**Branch:** `feat/login-helper` off `main`.

---

### Task 1: `do_login` (TDD with respx)

**Files:** Create `src/pentk_runner/login.py`; Test `tests/test_login.py`

- [ ] **Step 1: Write failing tests** — `tests/test_login.py`:

```python
import httpx
import respx

from pentk_runner.login import do_login


@respx.mock
def test_do_login_with_csrf_captures_cookie_and_sends_token():
    respx.get("http://dvwa/login.php").mock(
        return_value=httpx.Response(200, html="<input name='user_token' value='abc123' />"))
    seen = {}
    def _post(request):
        seen["body"] = request.content.decode()
        return httpx.Response(200, headers={"set-cookie": "PHPSESSID=sess1; path=/"})
    respx.post("http://dvwa/login.php").mock(side_effect=_post)

    res = do_login(login_url="http://dvwa/login.php", username="admin", password="password",
                   csrf_field="user_token", extra="Login=Login", egress="direct")
    assert res.ok is True
    assert "PHPSESSID=sess1" in res.cookie
    assert "user_token=abc123" in seen["body"]
    assert "Login=Login" in seen["body"]
    assert "username=admin" in seen["body"]


@respx.mock
def test_do_login_no_cookie_is_not_ok():
    respx.post("http://dvwa/login.php").mock(return_value=httpx.Response(200))
    res = do_login(login_url="http://dvwa/login.php", username="a", password="b", egress="direct")
    assert res.ok is False
    assert res.cookie == ""


@respx.mock
def test_do_login_network_error():
    respx.post("http://dvwa/login.php").mock(side_effect=httpx.ConnectError("boom"))
    res = do_login(login_url="http://dvwa/login.php", username="a", password="b", egress="direct")
    assert res.ok is False and res.error


def test_do_login_rejects_bad_url():
    import pytest
    with pytest.raises(ValueError):
        do_login(login_url="ftp://x", username="a", password="b", egress="direct")
```

- [ ] **Step 2: Run → fail** — `python -m pytest tests/test_login.py -q` (ModuleNotFound).

- [ ] **Step 3: Implement** — `src/pentk_runner/login.py`:

```python
"""Login helper: POST a target's login form and capture the session cookie.

Lives in pentk_runner (not the router) so it's testable with respx without the
FastAPI TestClient's own httpx transport getting in the way.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlparse

import httpx

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.tools._url_guard import validate_http_url

_TIMEOUT = 20.0


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    cookie: str
    status: int | None = None
    error: str | None = None


def _scrape_token(html: str, field: str) -> str | None:
    f = re.escape(field)
    for pat in (
        rf"name=['\"]{f}['\"][^>]*?value=['\"]([^'\"]+)['\"]",
        rf"value=['\"]([^'\"]+)['\"][^>]*?name=['\"]{f}['\"]",
    ):
        m = re.search(pat, html, re.I)
        if m:
            return m.group(1)
    return None


def do_login(*, login_url: str, username: str, password: str,
             username_field: str = "username", password_field: str = "password",
             csrf_field: str | None = None, extra: str | None = None,
             proxy: ProxyConfig | None = None, egress: str = "privado") -> LoginResult:
    url = validate_http_url(login_url)
    host = urlparse(url).hostname or ""
    validate_target_address(host)
    proxy_url = proxy.url() if (egress == "privado" and proxy is not None) else None
    form = {username_field: username, password_field: password}
    if extra:
        form.update(dict(parse_qsl(extra)))
    try:
        with httpx.Client(proxy=proxy_url, timeout=_TIMEOUT, follow_redirects=True) as c:
            if csrf_field:
                token = _scrape_token(c.get(url).text, csrf_field)
                if token:
                    form[csrf_field] = token
            r = c.post(url, data=form)
            cookie = "; ".join(f"{k}={v}" for k, v in c.cookies.items())
            if not cookie:
                return LoginResult(ok=False, cookie="", status=r.status_code,
                                   error="login produced no cookie")
            return LoginResult(ok=True, cookie=cookie, status=r.status_code)
    except httpx.HTTPError as e:
        return LoginResult(ok=False, cookie="", status=None,
                           error=str(e) or e.__class__.__name__)
```

- [ ] **Step 4: Run → pass** — `python -m pytest tests/test_login.py -q` → 4 passed.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(login): do_login helper (httpx, CSRF scrape, cookie capture)"`

---

### Task 2: schemas + router + registration (endpoint)

**Files:** Modify `src/pentk_api/schemas.py`, `src/pentk_api/main.py`; Create `src/pentk_api/routers/login.py`; Test `tests/api/test_login_endpoint.py`

- [ ] **Step 1: Failing endpoint tests** — `tests/api/test_login_endpoint.py`:

```python
from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _eid(client):
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_login_endpoint_maps_result(tmp_home, monkeypatch):
    from pentk_api.routers import login as login_router
    from pentk_runner.login import LoginResult
    monkeypatch.setattr(login_router, "do_login",
                        lambda **kw: LoginResult(ok=True, cookie="PHPSESSID=z", status=200))
    client = TestClient(create_app())
    eid = _eid(client)
    r = client.post(f"/api/engagements/{eid}/login", json={
        "login_url": "http://dvwa/login.php", "username": "admin", "password": "password",
        "csrf_field": "user_token", "extra": "Login=Login", "egress": "direct"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["cookie"] == "PHPSESSID=z" and body["status"] == 200


def test_login_endpoint_404_for_unknown_engagement(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements/99999/login", json={
        "login_url": "http://x/", "username": "a", "password": "b"})
    assert r.status_code == 404


def test_login_endpoint_surfaces_not_ok(tmp_home, monkeypatch):
    from pentk_api.routers import login as login_router
    from pentk_runner.login import LoginResult
    monkeypatch.setattr(login_router, "do_login",
                        lambda **kw: LoginResult(ok=False, cookie="", status=None, error="boom"))
    client = TestClient(create_app())
    eid = _eid(client)
    r = client.post(f"/api/engagements/{eid}/login", json={
        "login_url": "http://x/", "username": "a", "password": "b"})
    assert r.status_code == 200 and r.json()["ok"] is False and r.json()["error"] == "boom"
```

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Add schemas** — in `src/pentk_api/schemas.py`, after `ScanOut` (or near the other `*In/*Out`), add:

```python
class LoginIn(BaseModel):
    login_url: str
    username: str
    password: str
    username_field: str = "username"
    password_field: str = "password"
    csrf_field: Optional[str] = None
    extra: Optional[str] = None
    egress: Literal["direct", "privado"] = "privado"


class LoginOut(BaseModel):
    ok: bool
    cookie: str
    status: Optional[int] = None
    error: Optional[str] = None
```

- [ ] **Step 4: Create the router** — `src/pentk_api/routers/login.py`:

```python
"""Login helper endpoint: obtain a session cookie from creds."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from pentk_api.deps import get_proxy, get_session
from pentk_api.schemas import LoginIn, LoginOut
from pentk_core.models import Engagement
from pentk_core.proxy import ProxyConfig
from pentk_core.validators import InvalidInputError
from pentk_runner.login import do_login

router = APIRouter()


@router.post("/engagements/{eid}/login", response_model=LoginOut)
def engagement_login(
    eid: int,
    body: LoginIn,
    session: Session = Depends(get_session),
    proxy: ProxyConfig | None = Depends(get_proxy),
) -> LoginOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    try:
        res = do_login(
            login_url=body.login_url, username=body.username, password=body.password,
            username_field=body.username_field, password_field=body.password_field,
            csrf_field=body.csrf_field, extra=body.extra, proxy=proxy, egress=body.egress,
        )
    except (InvalidInputError, ValueError) as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    return LoginOut(ok=res.ok, cookie=res.cookie, status=res.status, error=res.error)
```

- [ ] **Step 5: Register** — in `src/pentk_api/main.py`: add `login,` to the `from pentk_api.routers import (...)` tuple (alphabetical: after `lhost,`), and add after the lhost include line:
```python
    app.include_router(login.router, prefix="/api")
```

- [ ] **Step 6: Run → pass** — `python -m pytest tests/api/test_login_endpoint.py -q` → 3 passed.

- [ ] **Step 7: Commit** — `git add -A && git commit -m "feat(api): POST /engagements/{eid}/login endpoint"`

---

### Task 3: Frontend login panel (index.html + app.js)

**Files:** Modify `src/pentk_web/static/index.html`, `src/pentk_web/static/app.js`

- [ ] **Step 1: Add the panel** — in `index.html`, immediately BEFORE `<form id="recon-form"`, insert:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm mb-3">
        <summary class="font-medium cursor-pointer py-1">Get a cookie (log in)</summary>
        <p class="text-xs text-slate-500 my-1">Authorised targets only. Logs in and captures the session cookie, then fills the Cookie field below + the adversarial tabs.</p>
        <div class="grid grid-cols-2 gap-2">
          <label class="block text-sm col-span-2"><span class="font-medium">Login URL</span>
            <input id="login-url" placeholder="http://dvwa/login.php" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm"><span class="font-medium">Username</span>
            <input id="login-user" placeholder="admin" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm"><span class="font-medium">Password</span>
            <input id="login-pass" placeholder="password" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm"><span class="font-medium">Username field</span>
            <input id="login-userfield" value="username" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm"><span class="font-medium">Password field</span>
            <input id="login-passfield" value="password" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm"><span class="font-medium">CSRF field (optional)</span>
            <input id="login-csrf" placeholder="user_token" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm"><span class="font-medium">Extra body (optional)</span>
            <input id="login-extra" placeholder="Login=Login" class="block border rounded px-2 py-1 w-full font-mono"></label>
          <label class="block text-sm col-span-2"><span class="font-medium">Origin</span>
            <select id="login-egress" class="block border rounded px-2 py-1 w-full">
              <option value="privado" selected>Tor / SOCKS5</option>
              <option value="direct">Direct</option>
            </select></label>
        </div>
        <button type="button" id="login-btn" class="bg-blue-600 text-white px-3 py-2 rounded mt-2">Log in</button>
        <div id="login-result" class="text-xs mt-2"></div>
      </details>
```

- [ ] **Step 2: Wire the button** — in `app.js`, just after the `wireReconPickers();` block added by authed-recon (or anywhere at top level after `saveEngagementCookie` is defined), add:

```javascript
(function wireLoginHelper() {
  const btn = document.getElementById("login-btn");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    const eid = requireEngagement();
    if (eid === null) return;
    const out = document.getElementById("login-result");
    const val = (id) => (document.getElementById(id)?.value || "").trim();
    const body = {
      login_url: val("login-url"), username: val("login-user"), password: val("login-pass"),
      username_field: val("login-userfield") || "username",
      password_field: val("login-passfield") || "password",
      csrf_field: val("login-csrf") || null,
      extra: val("login-extra") || null,
      egress: document.getElementById("login-egress").value,
    };
    out.textContent = "Logging in…";
    let r;
    try {
      r = await fetch(`/api/engagements/${eid}/login`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    } catch (e) { out.textContent = "✗ request failed"; return; }
    if (!r.ok) { out.textContent = "✗ " + await formatApiError(r); return; }
    const data = await r.json();
    if (data.ok) {
      const ck = data.cookie;
      const reconCookie = document.querySelector('#recon-form [name="cookie"]');
      if (reconCookie) reconCookie.value = ck;
      saveEngagementCookie(eid, ck);
      out.innerHTML = `<span class="text-green-700">✓ got cookie (status ${data.status ?? "?"})</span> <span class="font-mono break-all">${escapeHtml(ck)}</span>`;
    } else {
      out.innerHTML = `<span class="text-red-700">✗ ${escapeHtml(data.error || "no cookie returned")}</span>`;
    }
  });
})();
```

- [ ] **Step 3: Syntax-check** — `node --check src/pentk_web/static/app.js` → exit 0.

- [ ] **Step 4: Commit** — `git add -A && git commit -m "feat(ui): login-helper panel on Auto-recon -> cookie store"`

---

### Task 4: Push + deploy + verify

- [ ] **Step 1: Push** — `git push -u origin feat/login-helper`

- [ ] **Step 2: Build + test (server)**

```bash
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/login-helper && git pull --ff-only
docker compose up -d --build
docker compose exec pentk pentk test 2>&1 | tail -3
```
Expected: **520 passed** (513 + 7 new: 4 do_login + 3 endpoint).

- [ ] **Step 3: GUI smoke (DVWA)**

- Auto-recon tab → "Get a cookie (log in)" → URL `http://dvwa/login.php`, user `admin`, pass `password`, CSRF field `user_token`, extra `Login=Login`, Origin **Direct** → **Log in**.
- Expect `✓ got cookie (status …) PHPSESSID=…; security=…` and the Cookie field below now filled.
- Open **sqlmap** → its Cookie field is pre-filled (store written). Run authed recon → reaches logged-in pages.

- [ ] **Step 4: Finish** — mark task #40 complete, then finishing-a-development-branch (ff-merge, push, prune).

---

## Self-review notes

- **Spec coverage:** endpoint ✓ (Task 2), `do_login` flow w/ CSRF scrape + cookie capture + egress ✓ (Task 1), `LoginIn/LoginOut` ✓, frontend panel writing to the cookie store ✓ (Task 3), error/404 paths ✓.
- **respx-vs-TestClient:** sidestepped — `do_login` is respx-tested directly; the endpoint test monkeypatches `do_login` (no real httpx through the TestClient).
- **Type consistency:** `do_login(**kwargs)` names match `LoginIn` fields and the router call; `LoginResult(ok,cookie,status,error)` maps 1:1 to `LoginOut`; frontend writes via `saveEngagementCookie(eid, ck)` (same store as authed-recon) and fills `#recon-form [name="cookie"]`.
- **Egress:** internal lab → Direct (Tor can't reach dvwa); real target → Tor via `get_proxy`/`proxy.url()`.
