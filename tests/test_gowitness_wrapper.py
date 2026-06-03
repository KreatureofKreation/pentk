import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.gowitness import GowitnessArgs, GowitnessWrapper


def test_build_command_basic(tmp_home):
    cmd = GowitnessWrapper().build_command(
        GowitnessArgs(target_url="http://10.0.0.5", engagement_id=1),
        egress="direct", proxy=None)
    assert cmd[:4] == ["gowitness", "scan", "single", "-u"]
    assert "http://10.0.0.5" in cmd
    assert "--chrome-path" in cmd and "/usr/bin/chromium" in cmd
    assert "--write-jsonl-file" in cmd and "/dev/stdout" in cmd
    # screenshot dir is engagement-scoped under PENTK_HOME
    s_idx = cmd.index("-s")
    assert cmd[s_idx + 1].endswith("/screenshots/gowitness/1")
    # no proxy flag on direct
    assert "--chrome-proxy" not in cmd


def test_build_command_privado_uses_native_chrome_proxy(tmp_home):
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = GowitnessWrapper().build_command(
        GowitnessArgs(target_url="http://10.0.0.5", engagement_id=2),
        egress="privado", proxy=p)
    assert cmd[0] == "gowitness"  # NOT proxychains4
    i = cmd.index("--chrome-proxy")
    assert cmd[i + 1] == "socks5://127.0.0.1:9050"


def test_build_command_rejects_bad_url(tmp_home):
    with pytest.raises(ValueError):
        GowitnessWrapper().build_command(
            GowitnessArgs(target_url="ftp://x", engagement_id=1), egress="direct", proxy=None)


def test_parse_output_extracts_screenshot(tmp_home):
    line = (
        '{"url":"https://example.com","final_url":"https://example.com/",'
        '"response_code":200,"title":"Example Domain",'
        '"file_name":"https---example.com.png","failed":false}'
    )
    findings = GowitnessWrapper().parse_output(line + "\n", "")
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "screenshot"
    assert f.data["file"] == "https---example.com.png"
    assert f.data["url"] == "https://example.com/"
    assert f.data["status"] == 200


def test_parse_output_skips_failed_and_nonjson(tmp_home):
    raw = (
        "some log line\n"
        '{"url":"https://dead.example","file_name":"x.png","failed":true}\n'
    )
    assert GowitnessWrapper().parse_output(raw, "") == []


def test_parse_output_empty(tmp_home):
    assert GowitnessWrapper().parse_output("", "") == []
