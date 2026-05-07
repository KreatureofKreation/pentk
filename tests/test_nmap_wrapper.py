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


NMAP_XML_SAMPLE = """<?xml version="1.0"?>
<nmaprun>
  <host starttime="0" endtime="0">
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="lab.local" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.41"/>
      </port>
      <port protocol="tcp" portid="135">
        <state state="closed"/>
        <service name="msrpc"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_output_extracts_open_ports_only():
    findings = NmapWrapper().parse_output(NMAP_XML_SAMPLE, "")
    open_ports = [f for f in findings if f.kind == "open_port"]
    assert len(open_ports) == 2
    addrs = {f.data["port"] for f in open_ports}
    assert addrs == {22, 80}


def test_parse_output_includes_service_details():
    findings = NmapWrapper().parse_output(NMAP_XML_SAMPLE, "")
    by_port = {f.data["port"]: f for f in findings if f.kind == "open_port"}
    assert by_port[22].data["service_name"] == "ssh"
    assert by_port[22].data["product"] == "OpenSSH"
    assert by_port[22].data["version"] == "8.2p1"
    assert by_port[22].data["protocol"] == "tcp"
    assert by_port[22].host_address == "10.0.0.5"


def test_parse_output_handles_empty_string():
    assert NmapWrapper().parse_output("", "") == []


def test_parse_output_handles_garbage():
    assert NmapWrapper().parse_output("not xml at all", "") == []
