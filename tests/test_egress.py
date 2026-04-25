import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress import EgressError, apply_egress, supports_native_socks


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


# --- direct -----------------------------------------------------------

def test_direct_returns_command_unchanged():
    out = apply_egress(["nmap", "-sT", "10.0.0.1"], "direct", proxy())
    assert out == ["nmap", "-sT", "10.0.0.1"]


def test_direct_with_no_proxy_config_ok():
    out = apply_egress(["nmap", "10.0.0.1"], "direct", None)
    assert out == ["nmap", "10.0.0.1"]


# --- privado for tools without native SOCKS support -------------------

def test_privado_wraps_nmap_with_proxychains():
    out = apply_egress(["nmap", "-sT", "10.0.0.1"], "privado", proxy())
    assert out[:2] == ["proxychains4", "-q"]
    assert out[2:] == ["nmap", "-sT", "10.0.0.1"]


def test_privado_wraps_whatweb_with_proxychains():
    out = apply_egress(["whatweb", "http://t"], "privado", proxy())
    assert out[0] == "proxychains4"


# --- privado for tools with native SOCKS support ----------------------

def test_privado_uses_native_flag_for_ffuf():
    out = apply_egress(["ffuf", "-u", "http://t/FUZZ", "-w", "/tmp/wl"], "privado", proxy())
    # proxychains is NOT used
    assert out[0] == "ffuf"
    # -x socks5://... is injected
    assert "-x" in out
    idx = out.index("-x")
    assert out[idx + 1] == "socks5://alice:s3cret@us-001.socks5.privadovpn.net:1080"


def test_privado_uses_native_flag_for_gobuster_dir():
    out = apply_egress(["gobuster", "dir", "-u", "http://t", "-w", "/tmp/wl"], "privado", proxy())
    assert out[0] == "gobuster"
    assert "--proxy" in out
    idx = out.index("--proxy")
    assert out[idx + 1].startswith("socks5://")


# --- error cases ------------------------------------------------------

def test_unknown_egress_raises():
    with pytest.raises(EgressError):
        apply_egress(["nmap"], "tor", proxy())


def test_privado_without_proxy_raises():
    with pytest.raises(EgressError):
        apply_egress(["nmap"], "privado", None)


def test_privado_without_creds_uses_anonymous_socks():
    cfg = ProxyConfig("h", 1080, None, None)
    out = apply_egress(["ffuf", "-u", "http://t/FUZZ"], "privado", cfg)
    assert "socks5://h:1080" in out


# --- helper -----------------------------------------------------------

@pytest.mark.parametrize("tool,expected", [
    ("ffuf", True),
    ("gobuster", True),
    ("curl", True),
    ("nmap", False),
    ("whatweb", False),
])
def test_supports_native_socks(tool, expected):
    assert supports_native_socks(tool) is expected
