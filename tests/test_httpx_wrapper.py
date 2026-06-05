import pytest

from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper


def test_build_command_basic():
    cmd = HttpxWrapper().build_command(
        HttpxArgs(target="http://10.0.0.5"), egress="direct", proxy=None)
    # Absolute path to the PD scanner (Kali names it httpx-toolkit), not the
    # venv-shadowed python httpx lib.
    assert cmd[0] == "/usr/bin/httpx-toolkit"
    assert "-u" in cmd and "http://10.0.0.5" in cmd
    assert "-json" in cmd
    # An IP target needs no pre-resolution, so no injected Host header.
    assert "-H" not in cmd


def test_build_command_rejects_empty():
    with pytest.raises(ValueError):
        HttpxWrapper().build_command(HttpxArgs(target="  "), egress="direct", proxy=None)


def test_parse_output_jsonl():
    raw = (
        '{"url": "http://10.0.0.5", "status_code": 200, "title": "Home", '
        '"webserver": "nginx", "tech": ["PHP", "nginx"]}\n'
        'garbage line\n'
        '{"url": "http://10.0.0.5/admin", "status_code": 403}\n'
    )
    findings = HttpxWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert findings[0].kind == "http_probe"
    assert findings[0].data["status"] == 200
    assert findings[0].data["tech"] == "PHP,nginx"
    assert findings[1].data["url"] == "http://10.0.0.5/admin"


def test_parse_output_empty():
    assert HttpxWrapper().parse_output("", "") == []


def test_build_command_with_cookie():
    from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper
    cmd = HttpxWrapper().build_command(
        HttpxArgs(target="http://10.0.0.5", cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    pairs = [cmd[i + 1] for i, t in enumerate(cmd) if t == "-H"]
    assert "Cookie: PHPSESSID=x; security=low" in pairs
