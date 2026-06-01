import pytest

from pentk_runner.tools.nikto import NiktoArgs, NiktoWrapper


def test_build_command_basic():
    cmd = NiktoWrapper().build_command(
        NiktoArgs(target_url="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd[:3] == ["nikto", "-h", "http://10.0.0.5"]
    assert "-nointeractive" in cmd


def test_build_command_privado_wraps_proxychains():
    from pentk_core.proxy import ProxyConfig
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = NiktoWrapper().build_command(
        NiktoArgs(target_url="http://10.0.0.5"), egress="privado", proxy=p)
    assert cmd[0] == "proxychains4"


def test_parse_output_extracts_plus_lines():
    raw = (
        "- Nikto v2.5.0\n"
        "+ Target IP: 10.0.0.5\n"
        "+ Server: Apache/2.4.49\n"
        "+ /admin/: Admin login page identified.\n"
        "+ OSVDB-3268: /icons/: Directory indexing found.\n"
    )
    findings = NiktoWrapper().parse_output(raw, "")
    msgs = [f.data["message"] for f in findings]
    assert "/admin/: Admin login page identified." in msgs
    assert any("Directory indexing" in m for m in msgs)
    # Housekeeping lines filtered:
    assert all("Target IP" not in m for m in msgs)
    assert all(f.kind == "web_finding" for f in findings)


def test_parse_output_empty():
    assert NiktoWrapper().parse_output("", "") == []
