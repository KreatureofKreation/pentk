import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.gau import GauArgs, GauWrapper


def test_build_command_basic():
    cmd = GauWrapper().build_command(GauArgs(domain="example.com"), egress="direct", proxy=None)
    assert cmd[0] == "gau"
    assert "example.com" in cmd
    assert "--threads" in cmd


def test_build_command_forces_direct_even_when_privado():
    # Passive — never proxied, even if caller asks for privado.
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = GauWrapper().build_command(GauArgs(domain="example.com"), egress="privado", proxy=p)
    assert cmd[0] == "gau"  # NOT proxychains4


def test_build_command_rejects_url():
    with pytest.raises(ValueError):
        GauWrapper().build_command(GauArgs(domain="http://example.com/x"), egress="direct", proxy=None)


def test_build_command_rejects_nonstring():
    with pytest.raises(ValueError):
        GauWrapper().build_command(GauArgs(domain=12345), egress="direct", proxy=None)


def test_parse_output_dedupes_urls():
    raw = (
        "https://example.com/a\n"
        "https://example.com/b\n"
        "https://example.com/a\n"   # dup
        "\n"
        "https://example.com/c?id=1\n"
    )
    findings = GauWrapper().parse_output(raw, "")
    urls = [f.data["url"] for f in findings]
    assert urls == ["https://example.com/a", "https://example.com/b", "https://example.com/c?id=1"]
    assert all(f.kind == "archived_url" for f in findings)


def test_parse_output_skips_non_url_lines():
    # A log/banner line that isn't a URL must not become a finding.
    raw = (
        'time="2026-06-03T09:12:10Z" level=warning msg="error reading config"\n'
        "https://example.com/real\n"
    )
    findings = GauWrapper().parse_output(raw, "")
    assert [f.data["url"] for f in findings] == ["https://example.com/real"]


def test_parse_output_empty():
    assert GauWrapper().parse_output("", "") == []
