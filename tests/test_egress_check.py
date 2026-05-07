import json

import httpx
import pytest
import respx

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress_check import EgressCheckResult, check_egress


@respx.mock
def test_check_egress_both_succeed():
    respx.get("https://ipinfo.io/json").mock(
        return_value=httpx.Response(200, json={"ip": "73.10.20.30", "country": "US"})
    )
    proxy = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    result = check_egress(proxy, _http_factory=_fake_factory(["73.10.20.30", "198.50.60.70"]))
    assert isinstance(result, EgressCheckResult)
    assert result.direct_ip == "73.10.20.30"
    assert result.privado_ip == "198.50.60.70"
    assert result.privado_ok is True
    assert result.tunnel_leaks is False


def test_check_egress_tunnel_leaks_when_ips_match():
    proxy = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    result = check_egress(proxy, _http_factory=_fake_factory(["same.ip", "same.ip"]))
    # NOTE: factory returns same IP for both calls
    assert result.direct_ip == "same.ip"
    assert result.privado_ip == "same.ip"
    assert result.tunnel_leaks is True


def test_check_egress_privado_unreachable():
    proxy = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    result = check_egress(proxy, _http_factory=_fake_factory(["73.10.20.30", None]))
    assert result.direct_ip == "73.10.20.30"
    assert result.privado_ip is None
    assert result.privado_ok is False


def test_check_egress_no_proxy_config():
    result = check_egress(None, _http_factory=_fake_factory(["73.10.20.30", None]))
    assert result.direct_ip == "73.10.20.30"
    assert result.privado_ip is None
    assert result.privado_ok is False


# --- helpers ----------------------------------------------------------

def _fake_factory(ips):
    """Returns a factory that yields fake httpx Clients answering with given IPs."""
    ips_iter = iter(list(ips))

    class _Client:
        def __init__(self, *_, **__): pass
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def get(self, url, timeout=None):
            try:
                ip = next(ips_iter)
            except StopIteration:
                ip = None
            if ip is None:
                raise httpx.ConnectError("simulated failure")
            return httpx.Response(200, json={"ip": ip}, request=httpx.Request("GET", url))

    def factory(*, proxy=None):
        return _Client()

    return factory
