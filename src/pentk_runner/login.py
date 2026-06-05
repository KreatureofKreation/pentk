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
