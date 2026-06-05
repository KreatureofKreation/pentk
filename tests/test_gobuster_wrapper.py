from pathlib import Path

import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.gobuster import GobusterArgs, GobusterWrapper


def proxy():
    return ProxyConfig("us-001.socks5.privadovpn.net", 1080, "alice", "s3cret")


def _make_wordlist(tmp_home, name="wl.txt", content="admin\n") -> Path:
    """Create a wordlist file under <PENTK_HOME>/wordlists so the validator accepts it."""
    wl_dir = tmp_home / "wordlists"
    wl_dir.mkdir(parents=True, exist_ok=True)
    wl = wl_dir / name
    wl.write_text(content)
    return wl


# --- build_command: dir ---------------------------------------------------

def test_build_command_dir_minimum(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(mode="dir", target="http://10.0.0.5/", wordlist=str(wl))
    cmd = GobusterWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[:2] == ["gobuster", "dir"]
    assert "-u" in cmd and "http://10.0.0.5/" in cmd
    assert "-w" in cmd and str(wl) in cmd
    assert "-q" in cmd
    assert "-t" in cmd and "50" in cmd


def test_build_command_dir_with_extensions(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(
        mode="dir", target="http://10.0.0.5/",
        wordlist=str(wl), extensions="php,html",
    )
    cmd = GobusterWrapper().build_command(args, egress="direct", proxy=None)
    assert "-x" in cmd
    idx = cmd.index("-x")
    assert cmd[idx + 1] == "php,html"


def test_build_command_dir_privado_injects_proxy_after_mode(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(mode="dir", target="http://10.0.0.5/", wordlist=str(wl))
    cmd = GobusterWrapper().build_command(args, egress="privado", proxy=proxy())
    assert cmd[:2] == ["gobuster", "dir"]
    assert "--proxy" in cmd
    idx = cmd.index("--proxy")
    assert cmd[idx + 1].startswith("socks5://alice:s3cret@")


# --- build_command: dns ---------------------------------------------------

def test_build_command_dns_uses_d_flag(tmp_home):
    wl = _make_wordlist(tmp_home, name="dns.txt", content="api\n")
    args = GobusterArgs(mode="dns", target="example.com", wordlist=str(wl))
    cmd = GobusterWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[:2] == ["gobuster", "dns"]
    assert "-d" in cmd
    idx = cmd.index("-d")
    assert cmd[idx + 1] == "example.com"
    assert "-u" not in cmd


# --- build_command: vhost -------------------------------------------------

def test_build_command_vhost_uses_u_flag(tmp_home):
    wl = _make_wordlist(tmp_home, name="vh.txt", content="dev\n")
    args = GobusterArgs(mode="vhost", target="http://10.0.0.5/", wordlist=str(wl))
    cmd = GobusterWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[:2] == ["gobuster", "vhost"]
    assert "-u" in cmd


# --- validation -----------------------------------------------------------

def test_build_command_rejects_bad_mode():
    with pytest.raises(ValueError):
        GobusterArgs(mode="badmode", target="x", wordlist="/tmp/x")  # type: ignore[arg-type]


def test_build_command_rejects_invalid_extensions(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(
        mode="dir", target="http://10.0.0.5/",
        wordlist=str(wl), extensions="php; rm",
    )
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_dir_rejects_invalid_url_host(tmp_home):
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(
        mode="dir", target="http://10.0.0.1; rm/", wordlist=str(wl),
    )
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_threads_clamped_to_range(tmp_home):
    wl = _make_wordlist(tmp_home)
    with pytest.raises(ValueError):
        GobusterArgs(mode="dir", target="http://10.0.0.5/", wordlist=str(wl), threads=0)
    with pytest.raises(ValueError):
        GobusterArgs(mode="dir", target="http://10.0.0.5/", wordlist=str(wl), threads=999)


# --- Hardening: URL char-blocklist + scheme allowlist (Task 2 lessons) ---

@pytest.mark.parametrize("bad_url", [
    "http://10.0.0.5/\n",          # newline
    "http://10.0.0.5/\r",          # CR
    "http://10.0.0.5/\t",          # tab
    "http://10.0.0.5/\x00",        # NUL truncates
    "http://10.0.0.5/;ls",         # semicolon
    "http://10.0.0.5/&id",         # ampersand
    "http://10.0.0.5/|cat",        # pipe
    "http://10.0.0.5/`whoami`",    # backtick
    "http://10.0.0.5/$x",          # dollar
    "http://10.0.0.5/<x",          # redirect <
    "http://10.0.0.5/>x",          # redirect >
    'http://10.0.0.5/"x',          # double quote
    "http://10.0.0.5/'x",          # single quote
    "http://10.0.0.5/\\x",         # backslash
    "http://10.0.0.5/ ",           # space
])
def test_build_command_dir_rejects_target_url_with_blocked_chars(tmp_home, bad_url):
    """target URL must reject newline / NUL / shell metachars even when
    urlparse().hostname still parses cleanly."""
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(mode="dir", target=bad_url, wordlist=str(wl))
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


@pytest.mark.parametrize("bad_url", [
    "http://10.0.0.5/\n",
    "http://10.0.0.5/;ls",
    "http://10.0.0.5/`whoami`",
])
def test_build_command_vhost_rejects_target_url_with_blocked_chars(tmp_home, bad_url):
    wl = _make_wordlist(tmp_home, name="vh.txt", content="dev\n")
    args = GobusterArgs(mode="vhost", target=bad_url, wordlist=str(wl))
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


@pytest.mark.parametrize("bad_url", [
    "ftp://10.0.0.5/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "//10.0.0.5/",                  # no scheme at all
    "10.0.0.5/",                    # no scheme at all
])
def test_build_command_dir_rejects_target_url_with_disallowed_scheme(tmp_home, bad_url):
    """Only http/https schemes are accepted."""
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(mode="dir", target=bad_url, wordlist=str(wl))
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


@pytest.mark.parametrize("bad_url", [
    "ftp://10.0.0.5/",
    "javascript:alert(1)",
])
def test_build_command_vhost_rejects_target_url_with_disallowed_scheme(tmp_home, bad_url):
    wl = _make_wordlist(tmp_home, name="vh.txt", content="dev\n")
    args = GobusterArgs(mode="vhost", target=bad_url, wordlist=str(wl))
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_dir_rejects_nonstring_target(tmp_home):
    """Defensive guard against a non-string target leaking past the dataclass."""
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(mode="dir", target="http://10.0.0.5/", wordlist=str(wl))
    object.__setattr__(args, "target", 12345)  # bypass frozen=True
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_dir_accepts_https_scheme(tmp_home):
    """https is also a valid scheme alongside http."""
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(mode="dir", target="https://10.0.0.5/", wordlist=str(wl))
    cmd = GobusterWrapper().build_command(args, egress="direct", proxy=None)
    assert "https://10.0.0.5/" in cmd


# --- Hardening: dns target must NOT be URL-shaped -----------------------

@pytest.mark.parametrize("url_shaped", [
    "http://example.com",
    "https://example.com",
    "example.com/",
    "example.com/api",
    "//example.com",
])
def test_build_command_dns_rejects_url_input(tmp_home, url_shaped):
    """dns mode validates target as a hostname directly. URL-shaped input would
    bypass the URL validation path; reject explicitly."""
    wl = _make_wordlist(tmp_home, name="dns.txt", content="api\n")
    args = GobusterArgs(mode="dns", target=url_shaped, wordlist=str(wl))
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_dns_rejects_nonstring_target(tmp_home):
    wl = _make_wordlist(tmp_home, name="dns.txt", content="api\n")
    args = GobusterArgs(mode="dns", target="example.com", wordlist=str(wl))
    object.__setattr__(args, "target", 12345)  # bypass frozen=True
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


# --- Hardening: extensions regex tightening -----------------------------

@pytest.mark.parametrize("bad_ext", [
    "",            # empty
    ",",           # comma only
    ",,,",         # multiple commas only
    ",php",        # leading comma
    "php,",        # trailing comma
    "php,,html",   # double comma
    "a" * 65,      # exceeds length cap
])
def test_build_command_rejects_malformed_extensions(tmp_home, bad_ext):
    """Comma-only / leading-comma / double-comma extensions must be rejected
    at the validator boundary."""
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(
        mode="dir", target="http://10.0.0.5/",
        wordlist=str(wl), extensions=bad_ext,
    )
    with pytest.raises(ValueError):
        GobusterWrapper().build_command(args, egress="direct", proxy=None)


def test_build_command_accepts_single_extension(tmp_home):
    """Single token (no commas) remains valid."""
    wl = _make_wordlist(tmp_home)
    args = GobusterArgs(
        mode="dir", target="http://10.0.0.5/",
        wordlist=str(wl), extensions="php",
    )
    cmd = GobusterWrapper().build_command(args, egress="direct", proxy=None)
    assert "php" in cmd


# --- parse_output ---------------------------------------------------------

def test_parse_output_dir():
    fixture = (Path(__file__).parent / "fixtures" / "gobuster_dir.txt").read_text(encoding="utf-8")
    findings = GobusterWrapper().parse_output(fixture, "", mode="dir")
    paths = {f.data["path"] for f in findings}
    assert paths == {"/admin", "/robots.txt", "/index.html"}
    by_path = {f.data["path"]: f for f in findings}
    assert by_path["/admin"].data["status"] == 301
    assert by_path["/admin"].data["size"] == 178
    assert all(f.kind == "http_endpoint" for f in findings)


def test_parse_output_dir_no_leading_slash():
    # gobuster v3.6+ prints paths without a leading slash.
    raw = (
        ".htaccess            (Status: 403) [Size: 309]\n"
        "login.php            (Status: 200) [Size: 1523]\n"
    )
    findings = GobusterWrapper().parse_output(raw, "", mode="dir")
    by_path = {f.data["path"]: f for f in findings}
    assert set(by_path) == {".htaccess", "login.php"}
    assert by_path["login.php"].data["status"] == 200
    assert by_path["login.php"].data["size"] == 1523
    assert all(f.kind == "http_endpoint" for f in findings)


def test_parse_output_dns():
    fixture = (Path(__file__).parent / "fixtures" / "gobuster_dns.txt").read_text(encoding="utf-8")
    findings = GobusterWrapper().parse_output(fixture, "", mode="dns")
    names = {f.data["name"] for f in findings}
    assert names == {"api.example.com", "dev.example.com", "mail.example.com"}
    assert all(f.kind == "subdomain" for f in findings)


def test_parse_output_vhost():
    fixture = (Path(__file__).parent / "fixtures" / "gobuster_vhost.txt").read_text(encoding="utf-8")
    findings = GobusterWrapper().parse_output(fixture, "", mode="vhost")
    names = {f.data["name"] for f in findings}
    assert names == {"dev.example.com", "staging.example.com"}
    assert all(f.kind == "vhost" for f in findings)


def test_parse_output_handles_empty():
    assert GobusterWrapper().parse_output("", "", mode="dir") == []


def test_parse_output_skips_unparseable_dir_lines():
    findings = GobusterWrapper().parse_output("not a gobuster line\n", "", mode="dir")
    assert findings == []


def test_parse_output_skips_unparseable_dns_lines():
    findings = GobusterWrapper().parse_output("not a gobuster line\n", "", mode="dns")
    assert findings == []


def test_parse_output_skips_unparseable_vhost_lines():
    findings = GobusterWrapper().parse_output("not a gobuster line\n", "", mode="vhost")
    assert findings == []


def test_parse_output_vhost_without_size_field():
    """vhost lines without [Size:...] should still parse with size=None."""
    raw = "Found: dev.example.com Status: 200\n"
    findings = GobusterWrapper().parse_output(raw, "", mode="vhost")
    assert len(findings) == 1
    assert findings[0].data["name"] == "dev.example.com"
    assert findings[0].data["status"] == 200
    assert findings[0].data["size"] is None


def test_parse_output_unknown_mode_returns_empty():
    """An unrecognized mode silently yields no findings."""
    raw = "/admin               (Status: 200) [Size: 10]\n"
    assert GobusterWrapper().parse_output(raw, "", mode="bogus") == []


def test_parse_output_skips_blank_lines_between_results():
    """Blank lines interspersed with real results should be skipped."""
    raw = "/admin               (Status: 200) [Size: 10]\n\n   \n/foo               (Status: 404) [Size: 0]\n"
    findings = GobusterWrapper().parse_output(raw, "", mode="dir")
    assert {f.data["path"] for f in findings} == {"/admin", "/foo"}


def test_build_command_with_cookie(tmp_home):
    from pentk_runner.tools.gobuster import GobusterArgs, GobusterWrapper
    wd = tmp_home / "wordlists"; wd.mkdir(exist_ok=True)
    wl = wd / "w.txt"; wl.write_text("a\n")
    cmd = GobusterWrapper().build_command(
        GobusterArgs(mode="dir", target="http://dvwa/", wordlist=str(wl),
                     cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    assert cmd[cmd.index("-H") + 1] == "Cookie: PHPSESSID=x; security=low"
