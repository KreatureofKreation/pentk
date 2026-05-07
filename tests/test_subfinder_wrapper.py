from pathlib import Path

import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.subfinder import SubfinderArgs, SubfinderWrapper


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


def test_build_command_minimum():
    args = SubfinderArgs(domain="example.com")
    cmd = SubfinderWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[0] == "subfinder"
    assert "-d" in cmd
    idx = cmd.index("-d")
    assert cmd[idx + 1] == "example.com"
    assert "-silent" in cmd
    assert "-all" in cmd
    assert "-nc" in cmd


def test_build_command_forces_direct_even_when_caller_says_privado():
    """subfinder is passive OSINT - proxying gives nothing.
    Wrapper must override caller's egress."""
    args = SubfinderArgs(domain="example.com")
    cmd = SubfinderWrapper().build_command(args, egress="privado", proxy=proxy())
    assert cmd[0] == "subfinder"  # NOT proxychains, NOT --proxy injection
    assert "proxychains4" not in cmd
    assert "--proxy" not in cmd
    assert not any("socks5://" in arg for arg in cmd)


def test_build_command_rejects_url_input():
    with pytest.raises(ValueError):
        SubfinderWrapper().build_command(
            SubfinderArgs(domain="https://example.com"), "direct", None,
        )


def test_build_command_rejects_cidr():
    with pytest.raises(ValueError):
        SubfinderWrapper().build_command(
            SubfinderArgs(domain="10.0.0.0/24"), "direct", None,
        )


def test_build_command_rejects_shell_meta():
    with pytest.raises(ValueError):
        SubfinderWrapper().build_command(
            SubfinderArgs(domain="example.com; rm"), "direct", None,
        )


def test_build_command_rejects_non_string_domain():
    with pytest.raises(ValueError):
        SubfinderWrapper().build_command(
            SubfinderArgs(domain=12345),  # type: ignore[arg-type]
            "direct",
            None,
        )


def test_build_command_rejects_whitespace_domain():
    with pytest.raises(ValueError):
        SubfinderWrapper().build_command(
            SubfinderArgs(domain="example .com"), "direct", None,
        )


def test_build_command_rejects_control_char_domain():
    with pytest.raises(ValueError):
        SubfinderWrapper().build_command(
            SubfinderArgs(domain="example.com\n"), "direct", None,
        )


def test_parse_output_dedupes():
    fixture = (Path(__file__).parent / "fixtures" / "subfinder_sample.txt").read_text(encoding="utf-8")
    findings = SubfinderWrapper().parse_output(fixture, "")
    names = [f.data["name"] for f in findings]
    assert sorted(names) == ["api.example.com", "dev.example.com", "mail.example.com", "www.example.com"]
    assert all(f.kind == "subdomain" for f in findings)


def test_parse_output_handles_empty():
    assert SubfinderWrapper().parse_output("", "") == []


def test_parse_output_skips_blank_lines():
    findings = SubfinderWrapper().parse_output("a.example.com\n\n  \nb.example.com\n", "")
    names = sorted(f.data["name"] for f in findings)
    assert names == ["a.example.com", "b.example.com"]
