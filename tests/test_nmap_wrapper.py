import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.nmap import NmapArgs, NmapWrapper


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


def test_build_command_defaults_direct():
    args = NmapArgs(target="10.0.0.5")
    cmd = NmapWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[0] == "nmap"
    assert "-sT" in cmd
    assert "-Pn" in cmd
    assert "-sV" in cmd
    assert "--open" in cmd
    assert "-T2" in cmd
    assert "-oX" in cmd
    assert cmd[-1] == "10.0.0.5"


def test_build_command_with_ports():
    cmd = NmapWrapper().build_command(NmapArgs(target="10.0.0.5", ports="22,80,443"), "direct", None)
    assert "-p" in cmd
    assert "22,80,443" in cmd


def test_build_command_top_ports_default_omitted():
    """Default ports = top-1000, achieved by NOT passing -p (nmap default)."""
    cmd = NmapWrapper().build_command(NmapArgs(target="10.0.0.5"), "direct", None)
    assert "-p" not in cmd


def test_build_command_privado_prepends_proxychains_and_forces_tcp_connect():
    args = NmapArgs(target="10.0.0.5")
    cmd = NmapWrapper().build_command(args, egress="privado", proxy=proxy())
    assert cmd[0] == "proxychains4"
    assert "-sT" in cmd  # forced
    # -sS would never appear in v1, but if a future caller passed it the wrapper still forces -sT


def test_build_command_rejects_invalid_target():
    with pytest.raises(ValueError):
        NmapWrapper().build_command(NmapArgs(target="10.0.0.1; rm"), "direct", None)


def test_build_command_rejects_invalid_timing():
    with pytest.raises(ValueError):
        NmapWrapper().build_command(NmapArgs(target="10.0.0.1", timing="T9"), "direct", None)


def test_build_command_accepts_t0_through_t5():
    for t in ["T0", "T1", "T2", "T3", "T4", "T5"]:
        cmd = NmapWrapper().build_command(NmapArgs(target="10.0.0.1", timing=t), "direct", None)
        assert f"-{t}" in cmd
