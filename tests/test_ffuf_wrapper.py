from pathlib import Path

import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.base import Finding
from pentk_runner.tools.ffuf import FfufArgs, FfufWrapper


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


def _make_wordlist(tmp_home) -> Path:
    """Create a wordlist file under <PENTK_HOME>/wordlists so the validator accepts it."""
    wl_dir = tmp_home / "wordlists"
    wl_dir.mkdir(parents=True, exist_ok=True)
    wl = wl_dir / "wl.txt"
    wl.write_text("admin\n")
    return wl


# --- build_command --------------------------------------------------------

def test_build_command_minimum_args(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url="http://10.0.0.5/FUZZ", wordlist=str(wl))
    cmd = FfufWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[0] == "ffuf"
    assert "-u" in cmd
    assert "http://10.0.0.5/FUZZ" in cmd
    assert "-w" in cmd
    assert str(wl) in cmd
    # Text output parsed from stdout (no JSON / -o / -s — they collide on stdout).
    assert "-of" not in cmd
    assert "-s" not in cmd
    assert "-mc" in cmd
    assert "200,204,301,302,307,401,403" in cmd
    assert "-t" in cmd and "50" in cmd


def test_build_command_with_extensions(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(
        target_url="http://10.0.0.5/FUZZ",
        wordlist=str(wl),
        extensions="php,html,txt",
    )
    cmd = FfufWrapper().build_command(args, egress="direct", proxy=None)
    assert "-e" in cmd
    idx = cmd.index("-e")
    # ffuf needs leading dots so the extension joins as "word.php", not "wordphp".
    assert cmd[idx + 1] == ".php,.html,.txt"


def test_build_command_single_extension_gets_dot(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url="http://10.0.0.5/FUZZ", wordlist=str(wl), extensions="php")
    cmd = FfufWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[cmd.index("-e") + 1] == ".php"


def test_build_command_privado_injects_native_socks(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url="http://10.0.0.5/FUZZ", wordlist=str(wl))
    cmd = FfufWrapper().build_command(args, egress="privado", proxy=proxy())
    assert cmd[0] == "ffuf"  # NOT proxychains
    assert "-x" in cmd
    idx = cmd.index("-x")
    assert cmd[idx + 1].startswith("socks5://alice:s3cret@")


def test_build_command_rejects_url_without_FUZZ(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url="http://10.0.0.5/", wordlist=str(wl))
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_rejects_invalid_extensions(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(
        target_url="http://10.0.0.5/FUZZ",
        wordlist=str(wl),
        extensions="php; rm -rf /",
    )
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_rejects_invalid_match_codes(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(
        target_url="http://10.0.0.5/FUZZ",
        wordlist=str(wl),
        match_codes="200; ls",
    )
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_threads_clamped_to_range(tmp_home):
    wl = _make_wordlist(tmp_home)
    with pytest.raises(ValueError):
        FfufArgs(target_url="http://t/FUZZ", wordlist=str(wl), threads=0)
    with pytest.raises(ValueError):
        FfufArgs(target_url="http://t/FUZZ", wordlist=str(wl), threads=999)


# --- Important Issue 1: target_url validator gate ------------------------

@pytest.mark.parametrize("bad_url", [
    "http://10.0.0.5/FUZZ\n",          # newline (the empirical bypass)
    "http://10.0.0.5/FUZZ\r",          # CR
    "http://10.0.0.5/FUZZ\t",          # tab
    "http://10.0.0.5/FUZZ\x00",        # NUL truncates
    "http://10.0.0.5/FUZZ;ls",         # semicolon
    "http://10.0.0.5/FUZZ&id",         # ampersand
    "http://10.0.0.5/FUZZ|cat",        # pipe
    "http://10.0.0.5/FUZZ`whoami`",    # backtick
    "http://10.0.0.5/FUZZ$x",          # dollar
    "http://10.0.0.5/FUZZ<x",          # redirect <
    "http://10.0.0.5/FUZZ>x",          # redirect >
    'http://10.0.0.5/FUZZ"x',          # double quote
    "http://10.0.0.5/FUZZ'x",          # single quote
    "http://10.0.0.5/FUZZ\\x",         # backslash
    "http://10.0.0.5/FU ZZ",           # space (also kills FUZZ marker)
])
def test_build_command_rejects_target_url_with_blocked_chars(tmp_home, bad_url):
    """target_url must reject newline / NUL / shell metachars even when
    urlparse().hostname still parses cleanly. (Important Issue 1.)"""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url=bad_url, wordlist=str(wl))
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


@pytest.mark.parametrize("bad_url", [
    "ftp://10.0.0.5/FUZZ",
    "file:///etc/passwd/FUZZ",
    "javascript:FUZZ",
    "//10.0.0.5/FUZZ",                  # no scheme at all
    "10.0.0.5/FUZZ",                    # no scheme at all
])
def test_build_command_rejects_target_url_with_disallowed_scheme(tmp_home, bad_url):
    """Only http/https schemes are accepted. (Important Issue 1.)"""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url=bad_url, wordlist=str(wl))
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_rejects_nonstring_target_url(tmp_home):
    """Defensive guard against a non-string target_url leaking past the
    dataclass (e.g. someone bypassing frozen= with object.__setattr__).
    (Important Issue 1, defense-in-depth.)"""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url="http://10.0.0.5/FUZZ", wordlist=str(wl))
    object.__setattr__(args, "target_url", 12345)  # bypass frozen=True
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_accepts_https_scheme(tmp_home):
    """https is also a valid scheme alongside http."""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(target_url="https://10.0.0.5/FUZZ", wordlist=str(wl))
    cmd = FfufWrapper().build_command(args, egress="direct", proxy=None)
    assert "https://10.0.0.5/FUZZ" in cmd


# --- Important Issue 2: extensions/match_codes regex tightening ---------

@pytest.mark.parametrize("bad_ext", [
    "",            # empty rejected by Optional logic only if not None; keep separate
    ",",           # comma only
    ",,,",         # multiple commas only
    ",php",        # leading comma
    "php,",        # trailing comma
    "php,,html",   # double comma
    "a" * 65,      # exceeds length cap
])
def test_build_command_rejects_malformed_extensions(tmp_home, bad_ext):
    """Comma-only / leading-comma / double-comma extensions must be rejected
    at the validator boundary. (Important Issue 2.)"""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(
        target_url="http://10.0.0.5/FUZZ",
        wordlist=str(wl),
        extensions=bad_ext,
    )
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


@pytest.mark.parametrize("bad_codes", [
    "",            # empty
    ",",           # comma only
    ",200",        # leading comma
    "200,",        # trailing comma
    "200,,301",    # double comma
    ",200,",       # surrounded by commas
    "1" * 65,      # exceeds length cap
])
def test_build_command_rejects_malformed_match_codes(tmp_home, bad_codes):
    """Comma-only / leading-comma / double-comma match_codes must be rejected
    at the validator boundary. (Important Issue 2.)"""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(
        target_url="http://10.0.0.5/FUZZ",
        wordlist=str(wl),
        match_codes=bad_codes,
    )
    with pytest.raises(ValueError):
        FfufWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_accepts_single_extension_and_code(tmp_home):
    """Single tokens (no commas) remain valid."""
    wl = _make_wordlist(tmp_home)
    args = FfufArgs(
        target_url="http://10.0.0.5/FUZZ",
        wordlist=str(wl),
        extensions="php",
        match_codes="200",
    )
    cmd = FfufWrapper().build_command(args, egress="direct", proxy=None)
    assert ".php" in cmd  # normalized to dotted form for ffuf's -e
    assert "200" in cmd


# --- parse_output ---------------------------------------------------------

# ffuf prints one result per line on stdout (banner/progress go to stderr):
_FFUF_TEXT = (
    "admin                   [Status: 301, Size: 178, Words: 6, Lines: 8, Duration: 3ms]\n"
    "login.php               [Status: 200, Size: 1523, Words: 47, Lines: 32, Duration: 1ms]\n"
    ".htaccess               [Status: 403, Size: 309, Words: 21, Lines: 10, Duration: 2ms]\n"
)


def test_parse_output_extracts_findings():
    findings = FfufWrapper().parse_output(_FFUF_TEXT, "")
    assert len(findings) == 3
    paths = {f.data["path"] for f in findings}
    assert paths == {"admin", "login.php", ".htaccess"}
    assert all(f.kind == "http_endpoint" for f in findings)


def test_parse_output_includes_status_and_length():
    findings = FfufWrapper().parse_output(_FFUF_TEXT, "")
    by_path = {f.data["path"]: f for f in findings}
    assert by_path["admin"].data["status"] == 301
    assert by_path["admin"].data["length"] == 178
    assert by_path["login.php"].data["status"] == 200


def test_parse_output_strips_ansi_color():
    # In a tty ffuf wraps the path in color codes; the parser must still match.
    line = "\x1b[32mlogin.php\x1b[0m               [Status: 200, Size: 1523, Words: 47, Lines: 32]\n"
    findings = FfufWrapper().parse_output(line, "")
    assert len(findings) == 1
    assert findings[0].data["path"] == "login.php"
    assert findings[0].data["status"] == 200


def test_parse_output_strips_ansi_erase_line():
    # ffuf in non-tty mode prefixes result lines with an erase-line CSI code
    # (\x1b[2K, ends in 'K' not 'm'). The parser must strip all CSI sequences,
    # not just SGR colour codes, or the path leaks "[2Kadmin".
    line = "\x1b[2Kadmin                   [Status: 200, Size: 10, Words: 1, Lines: 1]\n"
    findings = FfufWrapper().parse_output(line, "")
    assert len(findings) == 1
    assert findings[0].data["path"] == "admin"
    assert findings[0].data["status"] == 200


def test_parse_output_handles_empty():
    assert FfufWrapper().parse_output("", "") == []


def test_parse_output_ignores_non_result_lines():
    # Banner / blank / progress lines that don't match the result format are skipped.
    raw = (
        "        /'___\\  /'___\\           /'___\\\n"
        ":: Progress: [4614/4614] :: Job [1/1] :: 0 req/sec\n"
        "\n"
        "setup.php               [Status: 200, Size: 100, Words: 1, Lines: 1, Duration: 1ms]\n"
    )
    findings = FfufWrapper().parse_output(raw, "")
    assert len(findings) == 1
    assert findings[0].data["path"] == "setup.php"


def test_build_command_with_cookie(tmp_home):
    from pentk_runner.tools.ffuf import FfufArgs, FfufWrapper
    wd = tmp_home / "wordlists"; wd.mkdir(exist_ok=True)
    wl = wd / "w.txt"; wl.write_text("a\n")
    cmd = FfufWrapper().build_command(
        FfufArgs(target_url="http://dvwa/FUZZ", wordlist=str(wl),
                 cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    assert cmd[cmd.index("-H") + 1] == "Cookie: PHPSESSID=x; security=low"
