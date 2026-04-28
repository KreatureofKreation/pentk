"""Pre-flight check: compare direct vs proxy (e.g. Tor) public IP."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import httpx

from pentk_core.proxy import ProxyConfig

IPINFO_URL = "https://ipinfo.io/json"
TIMEOUT_SECONDS = 8.0


# Field names use 'privado_*' for API/DB stability (changing them is breaking).
# User-visible banner strings say "Proxy" — see banner() below.
@dataclass(frozen=True)
class EgressCheckResult:
    direct_ip: str | None
    privado_ip: str | None
    privado_ok: bool
    tunnel_leaks: bool

    def banner(self) -> str:
        if not self.privado_ok:
            return "Proxy unreachable. Scans set to proxy egress will refuse to run."
        if self.tunnel_leaks:
            return "TUNNEL BROKEN — direct and proxy IPs match. Don't run scans until fixed."
        return f"Proxy OK. Target sees {self.privado_ip}, not your direct IP {self.direct_ip}."


def _default_factory(*, proxy: str | None = None):
    return httpx.Client(proxy=proxy, timeout=TIMEOUT_SECONDS)


def _fetch_ip(client_factory: Callable, *, proxy: str | None) -> str | None:
    try:
        with client_factory(proxy=proxy) as client:
            r = client.get(IPINFO_URL, timeout=TIMEOUT_SECONDS)
            r.raise_for_status()
            return r.json().get("ip")
    except (httpx.HTTPError, ValueError):
        return None


def check_egress(
    proxy: ProxyConfig | None,
    *,
    _http_factory: Callable = _default_factory,
) -> EgressCheckResult:
    direct_ip = _fetch_ip(_http_factory, proxy=None)

    privado_ip = None
    if proxy is not None:
        privado_ip = _fetch_ip(_http_factory, proxy=proxy.url())

    privado_ok = privado_ip is not None
    tunnel_leaks = (
        direct_ip is not None and privado_ip is not None and direct_ip == privado_ip
    )
    return EgressCheckResult(
        direct_ip=direct_ip,
        privado_ip=privado_ip,
        privado_ok=privado_ok,
        tunnel_leaks=tunnel_leaks,
    )
