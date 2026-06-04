import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.dalfox import DalfoxArgs, DalfoxWrapper

URL = "http://dvwa/vulnerabilities/xss_r/?name=test"


def test_build_command_basic():
    cmd = DalfoxWrapper().build_command(
        DalfoxArgs(target_url=URL), egress="direct", proxy=None)
    assert cmd[0] == "dalfox" and cmd[1] == "url" and cmd[2] == URL
    assert "--format" in cmd and cmd[cmd.index("--format") + 1] == "json"
    assert "--silence" in cmd
    assert "--data" not in cmd and "-C" not in cmd
    assert "--proxy" not in cmd


def test_build_command_with_data_and_cookie():
    cmd = DalfoxWrapper().build_command(
        DalfoxArgs(target_url=URL, data="name=test", cookie="PHPSESSID=abc; security=low"),
        egress="direct", proxy=None)
    assert cmd[cmd.index("--data") + 1] == "name=test"
    assert cmd[cmd.index("-C") + 1] == "PHPSESSID=abc; security=low"


def test_build_command_privado_uses_native_proxy_not_proxychains():
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = DalfoxWrapper().build_command(
        DalfoxArgs(target_url=URL), egress="privado", proxy=p)
    assert cmd[0] == "dalfox"  # NOT proxychains4
    assert cmd[cmd.index("--proxy") + 1] == "socks5://127.0.0.1:9050"


def test_build_command_allows_ampersand_in_url():
    u = "http://dvwa/vulnerabilities/xss_r/?name=a&foo=b"
    cmd = DalfoxWrapper().build_command(DalfoxArgs(target_url=u), egress="direct", proxy=None)
    assert cmd[2] == u


def test_build_command_rejects_bad_url():
    with pytest.raises(ValueError):
        DalfoxWrapper().build_command(DalfoxArgs(target_url="ftp://x"), egress="direct", proxy=None)


def test_parse_output_json_array():
    raw = (
        '[{"type":"V","inject_type":"inHTML-URL","method":"GET",'
        '"data":"http://dvwa/vulnerabilities/xss_r/?name=%22%3E%3Cscript%3E",'
        '"param":"name","payload":"\\"><script>alert(1)</script>",'
        '"evidence":"12 line","cwe":"CWE-79","severity":"High"}]'
    )
    findings = DalfoxWrapper().parse_output(raw, "")
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "xss"
    assert f.data["param"] == "name"
    assert f.data["severity"] == "High"
    assert f.data["type"] == "inHTML-URL"
    assert f.data["payload"] == '"><script>alert(1)</script>'
    assert f.data["url"].startswith("http://dvwa/")
    assert f.data["cwe"] == "CWE-79"


def test_parse_output_jsonl_lines():
    raw = (
        '{"type":"V","inject_type":"inJS","method":"GET","data":"http://x/?q=1","param":"q","payload":"p1","severity":"Medium"}\n'
        '{"type":"R","inject_type":"inHTML","method":"GET","data":"http://x/?q=2","param":"q","payload":"p2","severity":"Low"}\n'
    )
    findings = DalfoxWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert {f.data["severity"] for f in findings} == {"Medium", "Low"}


def test_parse_output_empty_and_junk():
    assert DalfoxWrapper().parse_output("", "") == []
    assert DalfoxWrapper().parse_output("[INF] scanning...\nnot json\n", "") == []
