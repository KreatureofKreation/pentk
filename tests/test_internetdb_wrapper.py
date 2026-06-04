import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.internetdb import InternetdbArgs, InternetdbWrapper


def test_build_command_public_ip_direct():
    cmd = InternetdbWrapper().build_command(
        InternetdbArgs(ip="1.1.1.1"), egress="direct", proxy=None)
    assert cmd == ["curl", "-s", "-m", "20", "https://internetdb.shodan.io/1.1.1.1"]


def test_build_command_privado_injects_socks():
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = InternetdbWrapper().build_command(
        InternetdbArgs(ip="8.8.8.8"), egress="privado", proxy=p)
    assert cmd[0] == "curl"
    i = cmd.index("--socks5-hostname")
    assert cmd[i + 1] == "127.0.0.1:9050"
    assert cmd[-1] == "https://internetdb.shodan.io/8.8.8.8"


def test_build_command_rejects_private_ip():
    with pytest.raises(ValueError):
        InternetdbWrapper().build_command(
            InternetdbArgs(ip="192.168.0.10"), egress="direct", proxy=None)


def test_build_command_rejects_loopback():
    with pytest.raises(ValueError):
        InternetdbWrapper().build_command(
            InternetdbArgs(ip="127.0.0.1"), egress="direct", proxy=None)


def test_build_command_rejects_non_ip():
    with pytest.raises(ValueError):
        InternetdbWrapper().build_command(
            InternetdbArgs(ip="example.com"), egress="direct", proxy=None)


def test_parse_output_extracts_all_kinds():
    body = (
        '{"ip":"1.1.1.1","ports":[80,443],"hostnames":["one.one.one.one"],'
        '"cpes":["cpe:/a:nginx:nginx"],"tags":["cdn"],"vulns":["CVE-2021-1234"]}'
    )
    findings = InternetdbWrapper().parse_output(body, "")
    kinds = [f.kind for f in findings]
    assert kinds.count("open_port") == 2
    assert kinds.count("vulnerability") == 1
    assert kinds.count("subdomain") == 1
    assert kinds.count("web_technology") == 1
    assert kinds.count("web_finding") == 1
    port = next(f for f in findings if f.kind == "open_port")
    assert port.data["port"] == 80
    assert port.data["source"] == "shodan"
    assert port.host_address == "1.1.1.1"
    vuln = next(f for f in findings if f.kind == "vulnerability")
    assert vuln.data["name"] == "CVE-2021-1234"


def test_parse_output_404_detail_body():
    body = '{"detail":"No information available for that IP."}'
    assert InternetdbWrapper().parse_output(body, "") == []


def test_parse_output_empty_and_junk():
    assert InternetdbWrapper().parse_output("", "") == []
    assert InternetdbWrapper().parse_output("not json", "") == []
