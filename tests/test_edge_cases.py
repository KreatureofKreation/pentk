"""Edge-case coverage for the security-critical modules.

Plan 1 Task 20 requires 100% coverage on validators, proxy, egress, and the
nmap wrapper. This file fills in the lines pure unit-test files miss."""
from __future__ import annotations

import pytest

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import (
    InvalidInputError,
    is_lab_address,
    validate_lhost,
    validate_target_address,
    validate_wordlist_path,
)
from pentk_runner.egress import EgressError, apply_egress
from pentk_runner.tools.nmap import NmapArgs, NmapWrapper


# --- proxy.url_redacted no-creds branch -------------------------------------

def test_proxy_url_redacted_no_creds():
    cfg = ProxyConfig("h.example", 1080, None, None)
    assert cfg.url_redacted() == "socks5://h.example:1080"


# --- validator type and CIDR error paths ------------------------------------

def test_validate_target_address_rejects_non_string():
    with pytest.raises(InvalidInputError):
        validate_target_address(12345)  # type: ignore[arg-type]


def test_validate_target_address_rejects_bad_cidr_suffix():
    with pytest.raises(InvalidInputError):
        validate_target_address("10.0.0.0/99")


def test_validate_target_address_rejects_bad_ipv4_in_cidr():
    with pytest.raises(InvalidInputError):
        validate_target_address("10.0.0.999/24")


def test_is_lab_address_returns_false_on_invalid():
    assert is_lab_address("not a valid host;") is False


def test_validate_lhost_rejects_non_string():
    with pytest.raises(InvalidInputError):
        validate_lhost(12345)  # type: ignore[arg-type]


def test_validate_wordlist_path_rejects_empty():
    with pytest.raises(InvalidInputError):
        validate_wordlist_path("")


def test_validate_wordlist_path_rejects_non_string():
    with pytest.raises(InvalidInputError):
        validate_wordlist_path(None)  # type: ignore[arg-type]


# --- egress error and tool-specific paths -----------------------------------

def _proxy():
    return ProxyConfig("h", 1080, "u", "p")


def test_apply_egress_empty_cmd_raises():
    with pytest.raises(EgressError):
        apply_egress([], "direct", None)


def test_apply_egress_gobuster_without_mode_raises():
    with pytest.raises(EgressError):
        apply_egress(["gobuster"], "privado", _proxy())


def test_apply_egress_curl_uses_socks5_hostname():
    out = apply_egress(["curl", "https://t"], "privado", _proxy())
    assert out[0] == "curl"
    assert "--socks5-hostname" in out
    idx = out.index("--socks5-hostname")
    assert out[idx + 1] == "u:p@h:1080"


def test_apply_egress_wget_falls_back_to_proxychains():
    out = apply_egress(["wget", "https://t"], "privado", _proxy())
    assert out[:2] == ["proxychains4", "-q"]


# --- nmap edge paths --------------------------------------------------------

def test_nmap_rejects_invalid_ports_spec():
    with pytest.raises(ValueError):
        NmapWrapper().build_command(NmapArgs(target="10.0.0.1", ports="22; rm"), "direct", None)


def test_nmap_parse_output_skips_host_without_ipv4():
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
    <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports>
  </host>
</nmaprun>"""
    assert NmapWrapper().parse_output(xml, "") == []


def test_nmap_parse_output_skips_invalid_portid():
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="not-a-number"><state state="open"/></port></ports>
  </host>
</nmaprun>"""
    assert NmapWrapper().parse_output(xml, "") == []
