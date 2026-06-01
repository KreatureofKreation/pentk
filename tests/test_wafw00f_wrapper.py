import pytest

from pentk_runner.tools.wafw00f import Wafw00fArgs, Wafw00fWrapper


def test_build_command_basic():
    cmd = Wafw00fWrapper().build_command(
        Wafw00fArgs(target_url="http://10.0.0.5"), egress="direct", proxy=None)
    assert cmd == ["wafw00f", "-a", "http://10.0.0.5"]


def test_build_command_rejects_bad_url():
    with pytest.raises(ValueError):
        Wafw00fWrapper().build_command(
            Wafw00fArgs(target_url="ftp://x"), egress="direct", proxy=None)


def test_parse_output_detects_waf():
    raw = "[+] The site http://x is behind Cloudflare (Cloudflare Inc.) WAF.\n"
    findings = Wafw00fWrapper().parse_output(raw, "")
    assert len(findings) == 1
    assert findings[0].kind == "waf"
    assert findings[0].data["detected"] is True
    assert "Cloudflare" in findings[0].data["name"]


def test_parse_output_no_waf():
    raw = "[-] No WAF detected by the generic detection\n"
    findings = Wafw00fWrapper().parse_output(raw, "")
    assert findings[0].data["detected"] is False


def test_parse_output_empty_means_no_waf():
    assert Wafw00fWrapper().parse_output("", "") == []
