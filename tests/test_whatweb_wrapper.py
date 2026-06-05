from pathlib import Path

import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.whatweb import WhatwebArgs, WhatwebWrapper


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


def test_build_command_defaults_aggression_1():
    args = WhatwebArgs(target_url="http://10.0.0.5")
    cmd = WhatwebWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[0] == "whatweb"
    assert "-a" in cmd
    idx = cmd.index("-a")
    assert cmd[idx + 1] == "1"
    assert "--log-json=-" in cmd
    assert "--quiet" in cmd
    assert "http://10.0.0.5" in cmd


def test_build_command_aggression_3():
    args = WhatwebArgs(target_url="http://10.0.0.5", aggression=3)
    cmd = WhatwebWrapper().build_command(args, egress="direct", proxy=None)
    idx = cmd.index("-a")
    assert cmd[idx + 1] == "3"


def test_build_command_aggression_4():
    args = WhatwebArgs(target_url="http://10.0.0.5", aggression=4)
    cmd = WhatwebWrapper().build_command(args, egress="direct", proxy=None)
    idx = cmd.index("-a")
    assert cmd[idx + 1] == "4"


@pytest.mark.parametrize("agg", [0, -1, 2, 5, "1"])
def test_build_command_rejects_bad_aggression(agg):
    with pytest.raises(ValueError):
        WhatwebArgs(target_url="http://10.0.0.5", aggression=agg)  # type: ignore[arg-type]


def test_build_command_privado_uses_proxychains():
    args = WhatwebArgs(target_url="http://10.0.0.5")
    cmd = WhatwebWrapper().build_command(args, egress="privado", proxy=proxy())
    assert cmd[:2] == ["proxychains4", "-q"]
    assert "whatweb" in cmd


def test_build_command_rejects_bad_host():
    with pytest.raises(ValueError):
        WhatwebWrapper().build_command(
            WhatwebArgs(target_url="http://10.0.0.1; rm/"), "direct", None,
        )


def test_build_command_url_guard_rejects_newline():
    """Regression: URL guard fires through whatweb for control chars."""
    with pytest.raises(ValueError):
        WhatwebWrapper().build_command(
            WhatwebArgs(target_url="http://10.0.0.5/\n"), "direct", None,
        )


def test_build_command_url_guard_rejects_ftp_scheme():
    """Regression: URL guard fires through whatweb for non-http(s) schemes."""
    with pytest.raises(ValueError):
        WhatwebWrapper().build_command(
            WhatwebArgs(target_url="ftp://example.com"), "direct", None,
        )


def test_parse_output_extracts_plugins():
    fixture = (Path(__file__).parent / "fixtures" / "whatweb_sample.json").read_text(encoding="utf-8")
    findings = WhatwebWrapper().parse_output(fixture, "")
    plugins = {f.data["plugin"] for f in findings}
    assert "HTTPServer" in plugins
    assert "Title" in plugins
    assert all(f.kind == "web_technology" for f in findings)


def test_parse_output_handles_empty():
    assert WhatwebWrapper().parse_output("", "") == []


def test_parse_output_handles_garbage():
    assert WhatwebWrapper().parse_output("not json\nnot json either\n", "") == []


def test_parse_output_skips_non_dict_plugins_field():
    """plugins field must be a dict; arrays/etc. skipped."""
    raw = '{"target":"http://10.0.0.5","plugins":["not","a","dict"]}\n'
    assert WhatwebWrapper().parse_output(raw, "") == []


def test_parse_output_skips_non_dict_plugin_info():
    """Each plugin's info must be a dict; non-dict entries skipped."""
    raw = (
        '{"target":"http://10.0.0.5","plugins":'
        '{"Bogus":"not-a-dict","Title":{"string":["ok"]}}}\n'
    )
    findings = WhatwebWrapper().parse_output(raw, "")
    plugins = {f.data["plugin"] for f in findings}
    assert plugins == {"Title"}


def test_parse_output_target_not_a_string():
    """target may be missing or non-string; host_address falls back to None."""
    raw = '{"target":12345,"plugins":{"Title":{"string":["x"]}}}\n'
    findings = WhatwebWrapper().parse_output(raw, "")
    assert len(findings) == 1
    assert findings[0].host_address is None


def test_parse_output_missing_plugins_field():
    """plugins field absent entirely -> no findings."""
    raw = '{"target":"http://10.0.0.5","http_status":200}\n'
    assert WhatwebWrapper().parse_output(raw, "") == []


def test_parse_output_plugin_with_non_list_version_and_string():
    """version/string fields that aren't lists collapse to None."""
    raw = (
        '{"target":"http://10.0.0.5","plugins":'
        '{"Foo":{"version":"not-a-list","string":"also-not"}}}\n'
    )
    findings = WhatwebWrapper().parse_output(raw, "")
    assert len(findings) == 1
    assert findings[0].data["version"] is None
    assert findings[0].data["string"] is None


def test_parse_output_plugin_with_empty_lists():
    """Empty version/string lists collapse to None."""
    raw = (
        '{"target":"http://10.0.0.5","plugins":'
        '{"Foo":{"version":[],"string":[]}}}\n'
    )
    findings = WhatwebWrapper().parse_output(raw, "")
    assert len(findings) == 1
    assert findings[0].data["version"] is None
    assert findings[0].data["string"] is None


def test_parse_output_skips_blank_lines():
    """Blank lines between JSON records are skipped."""
    raw = '\n\n{"target":"http://10.0.0.5","plugins":{"Title":{"string":["ok"]}}}\n\n'
    findings = WhatwebWrapper().parse_output(raw, "")
    assert len(findings) == 1


def test_build_command_with_cookie():
    from pentk_runner.tools.whatweb import WhatwebArgs, WhatwebWrapper
    cmd = WhatwebWrapper().build_command(
        WhatwebArgs(target_url="http://dvwa/", cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    assert "--cookie=PHPSESSID=x; security=low" in cmd
