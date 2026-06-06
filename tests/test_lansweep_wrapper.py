import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.lansweep import LansweepArgs, LansweepWrapper

XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.0.1" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Netgear"/>
    <hostnames><hostname name="router.lan" type="PTR"/></hostnames>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.0.42" addrtype="ipv4"/>
    <hostnames/>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.0.99" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


def test_build_command_direct():
    cmd = LansweepWrapper().build_command(
        LansweepArgs(target="192.168.0.0/24"), egress="direct", proxy=None)
    # Unprivileged TCP-connect ping (no raw sockets in the container).
    assert cmd[0] == "nmap"
    assert "-sn" in cmd
    assert "--unprivileged" in cmd
    assert any(c.startswith("-PS") for c in cmd)
    assert cmd[-3:] == ["-oX", "-", "192.168.0.0/24"]


def test_build_command_forces_direct_even_on_privado():
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = LansweepWrapper().build_command(
        LansweepArgs(target="10.0.0.0/24"), egress="privado", proxy=p)
    assert cmd[0] == "nmap"  # NOT proxychains4


def test_build_command_rejects_bad_target():
    with pytest.raises(ValueError):
        LansweepWrapper().build_command(
            LansweepArgs(target="not a target;"), egress="direct", proxy=None)


def test_parse_output_live_hosts():
    findings = LansweepWrapper().parse_output(XML, "")
    assert len(findings) == 2
    assert all(f.kind == "live_host" for f in findings)
    a = findings[0].data
    assert a["ip"] == "192.168.0.1"
    assert a["hostname"] == "router.lan"
    assert a["mac"] == "AA:BB:CC:DD:EE:FF"
    assert a["vendor"] == "Netgear"
    b = findings[1].data
    assert b["ip"] == "192.168.0.42" and b["hostname"] == "" and b["mac"] == ""


def test_parse_output_empty():
    assert LansweepWrapper().parse_output("", "") == []
    assert LansweepWrapper().parse_output("not xml", "") == []
