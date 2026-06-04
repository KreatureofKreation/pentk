import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.dalfox import DalfoxArgs, DalfoxWrapper

URL = "http://dvwa/vulnerabilities/xss_r/?name=test"


def test_wrapper_declares_findings_exit_code_ok():
    # dalfox exits 1 on findings; the runner must treat that as success.
    assert 1 in DalfoxWrapper.ok_exit_codes
    assert 0 in DalfoxWrapper.ok_exit_codes


def test_build_command_basic():
    cmd = DalfoxWrapper().build_command(
        DalfoxArgs(target_url=URL), egress="direct", proxy=None)
    assert cmd[:4] == ["dalfox", "url", "-u", URL]
    assert "--format" in cmd and cmd[cmd.index("--format") + 1] == "json"
    assert "--silence" in cmd
    assert "--data" not in cmd and "--cookies" not in cmd
    assert "--proxy" not in cmd


def test_build_command_with_data_and_cookie():
    cmd = DalfoxWrapper().build_command(
        DalfoxArgs(target_url=URL, data="name=test", cookie="PHPSESSID=abc; security=low"),
        egress="direct", proxy=None)
    assert cmd[cmd.index("--data") + 1] == "name=test"
    # dalfox v3 uses --cookies (v2 used -C)
    assert cmd[cmd.index("--cookies") + 1] == "PHPSESSID=abc; security=low"


def test_build_command_privado_uses_native_proxy_not_proxychains():
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = DalfoxWrapper().build_command(
        DalfoxArgs(target_url=URL), egress="privado", proxy=p)
    assert cmd[0] == "dalfox"  # NOT proxychains4
    assert cmd[cmd.index("--proxy") + 1] == "socks5://127.0.0.1:9050"


def test_build_command_allows_ampersand_in_url():
    u = "http://dvwa/vulnerabilities/xss_r/?name=a&foo=b"
    cmd = DalfoxWrapper().build_command(DalfoxArgs(target_url=u), egress="direct", proxy=None)
    assert cmd[cmd.index("-u") + 1] == u


def test_build_command_rejects_bad_url():
    with pytest.raises(ValueError):
        DalfoxWrapper().build_command(DalfoxArgs(target_url="ftp://x"), egress="direct", proxy=None)


# Real dalfox v3 output shape: results wrapped under "findings".
V3_JSON = """
{
  "findings": [
    {
      "cwe": "CWE-79",
      "data": "http://dvwa/vulnerabilities/xss_r/?name=%3Csvg%2Fonload%3Dalert%281%29%3E",
      "evidence": "DOM verification successful for param name (HTML element with sink)",
      "inject_type": "inHTML",
      "location": "Query",
      "message_id": 606,
      "message_str": "Triggered XSS Payload",
      "method": "GET",
      "param": "name",
      "payload": "<svg/onload=alert(1)>",
      "severity": "High",
      "type": "V",
      "type_description": "Verified XSS - payload confirmed executed in parsed DOM"
    }
  ],
  "meta": {"dalfox_version": "3.0.2", "findings_count": 1}
}
"""


def test_parse_output_v3_object():
    findings = DalfoxWrapper().parse_output(V3_JSON, "")
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "xss"
    assert f.data["param"] == "name"
    assert f.data["severity"] == "High"
    assert f.data["type"] == "inHTML"
    assert f.data["payload"] == "<svg/onload=alert(1)>"
    assert f.data["url"].startswith("http://dvwa/")
    assert f.data["cwe"] == "CWE-79"


def test_parse_output_v2_array_back_compat():
    raw = ('[{"inject_type":"inJS","data":"http://x/?q=1","param":"q",'
           '"payload":"p1","severity":"Medium"}]')
    findings = DalfoxWrapper().parse_output(raw, "")
    assert len(findings) == 1 and findings[0].data["severity"] == "Medium"


def test_parse_output_empty_and_junk():
    assert DalfoxWrapper().parse_output("", "") == []
    assert DalfoxWrapper().parse_output("[INF] scanning...\nnot json\n", "") == []
    # no-findings object
    assert DalfoxWrapper().parse_output('{"findings": [], "meta": {}}', "") == []
