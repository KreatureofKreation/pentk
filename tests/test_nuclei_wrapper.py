import pytest

from pentk_runner.tools.nuclei import NucleiArgs, NucleiWrapper


def test_build_command_default_severity():
    cmd = NucleiWrapper().build_command(
        NucleiArgs(target="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd[0] == "nuclei"
    assert "-jsonl" in cmd
    idx = cmd.index("-severity")
    assert cmd[idx + 1] == "medium,high,critical"


def test_build_command_rejects_bad_severity():
    with pytest.raises(ValueError):
        NucleiWrapper().build_command(
            NucleiArgs(target="http://10.0.0.5", severity="spicy"), egress="direct", proxy=None)


def test_build_command_custom_severity():
    cmd = NucleiWrapper().build_command(
        NucleiArgs(target="http://10.0.0.5", severity="high,critical"), egress="direct", proxy=None)
    assert cmd[cmd.index("-severity") + 1] == "high,critical"


def test_parse_output_jsonl():
    raw = (
        '{"template-id": "tech-detect", "info": {"severity": "info", "name": "Tech"}, "matched-at": "http://10.0.0.5"}\n'
        'noise\n'
        '{"template-id": "CVE-2021-1234", "info": {"severity": "high", "name": "Bad RCE"}, "host": "10.0.0.5"}\n'
    )
    findings = NucleiWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert findings[1].kind == "vulnerability"
    assert findings[1].data["template_id"] == "CVE-2021-1234"
    assert findings[1].data["severity"] == "high"
    assert findings[1].data["matched_at"] == "10.0.0.5"


def test_parse_output_empty():
    assert NucleiWrapper().parse_output("", "") == []


def test_build_command_with_cookie():
    from pentk_runner.tools.nuclei import NucleiArgs, NucleiWrapper
    cmd = NucleiWrapper().build_command(
        NucleiArgs(target="http://dvwa/", cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    assert cmd[cmd.index("-H") + 1] == "Cookie: PHPSESSID=x; security=low"
