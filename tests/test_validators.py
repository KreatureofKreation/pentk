from pathlib import Path

import pytest

from pentk_core.validators import (
    InvalidInputError,
    is_lab_address,
    validate_lhost,
    validate_port,
    validate_target_address,
    validate_wordlist_path,
)


# --- target validation -------------------------------------------------

@pytest.mark.parametrize("addr", [
    "10.0.0.1",
    "192.168.1.1",
    "172.16.0.5",
    "127.0.0.1",
    "100.64.0.1",          # Tailscale CGNAT
    "scanme.nmap.org",
    "lab.local",
    "host-1.test.lan",
    "10.0.0.0/24",
])
def test_validate_target_address_accepts(addr):
    validate_target_address(addr)


@pytest.mark.parametrize("addr", [
    "",
    " ",
    "10.0.0.1; rm -rf /",
    "10.0.0.1 && curl evil",
    "$(curl evil)",
    "`id`",
    "10.0.0.1 10.0.0.2",
    "../../../etc/passwd",
    "10.0.0.1\n",
    "10.0.0.1\x00",
    "10.0.0.999",
    "999.999.999.999",
])
def test_validate_target_address_rejects(addr):
    with pytest.raises(InvalidInputError):
        validate_target_address(addr)


# --- lab vs public classifier -----------------------------------------

@pytest.mark.parametrize("addr,expected", [
    ("10.0.0.5", True),
    ("192.168.1.1", True),
    ("172.16.0.0", True),
    ("172.31.255.255", True),
    ("127.0.0.1", True),
    ("100.64.0.1", True),
    ("100.127.255.254", True),
    ("8.8.8.8", False),
    ("1.1.1.1", False),
    ("172.32.0.1", False),       # outside 172.16/12
    ("100.128.0.0", False),      # outside CGNAT
    ("scanme.nmap.org", False),  # public hostname
])
def test_is_lab_address(addr, expected):
    assert is_lab_address(addr) is expected


# --- lhost (revshell / msfvenom callback) -----------------------------

@pytest.mark.parametrize("addr", [
    "10.0.0.5",
    "192.168.1.10",
    "172.16.0.5",
    "127.0.0.1",
    "100.64.0.1",
])
def test_validate_lhost_accepts_lab(addr):
    validate_lhost(addr)


@pytest.mark.parametrize("addr", [
    "8.8.8.8",
    "1.1.1.1",
    "203.0.113.5",
    "scanme.nmap.org",
    "",
    "10.0.0.5; rm",
])
def test_validate_lhost_rejects_public_or_invalid(addr):
    with pytest.raises(InvalidInputError):
        validate_lhost(addr)


# --- port -------------------------------------------------------------

@pytest.mark.parametrize("port", [1, 22, 80, 443, 65535])
def test_validate_port_accepts(port):
    assert validate_port(port) == port


@pytest.mark.parametrize("port", [0, -1, 65536, 99999])
def test_validate_port_rejects(port):
    with pytest.raises(InvalidInputError):
        validate_port(port)


def test_validate_port_accepts_string():
    assert validate_port("8080") == 8080


def test_validate_port_rejects_garbage_string():
    with pytest.raises(InvalidInputError):
        validate_port("eighty")


# --- wordlist path ----------------------------------------------------

def test_validate_wordlist_path_under_pentk_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    wl_dir = tmp_path / "wordlists"
    wl_dir.mkdir()
    wl = wl_dir / "common.txt"
    wl.write_text("admin\nlogin\n")
    resolved = validate_wordlist_path(str(wl))
    assert resolved == wl.resolve()


def test_validate_wordlist_path_under_system_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    # /usr/share/wordlists is whitelisted; we need a real file under it for this test.
    # Skip if not present.
    sys_dir = Path("/usr/share/wordlists")
    if not sys_dir.exists():
        pytest.skip("/usr/share/wordlists not present in this environment")
    candidates = list(sys_dir.rglob("*.txt"))
    if not candidates:
        pytest.skip("no .txt wordlists found under /usr/share/wordlists")
    resolved = validate_wordlist_path(str(candidates[0]))
    assert str(resolved).startswith(str(sys_dir))


def test_validate_wordlist_path_rejects_traversal(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    with pytest.raises(InvalidInputError):
        validate_wordlist_path("/etc/passwd")


def test_validate_wordlist_path_rejects_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    (tmp_path / "wordlists").mkdir()
    with pytest.raises(InvalidInputError):
        validate_wordlist_path(str(tmp_path / "wordlists" / "nope.txt"))


def test_validate_wordlist_path_accepts_seclists_snap_root():
    """Files under /snap/seclists/current/ should be accepted (Plan 4 ffuf panel
    recommends this path)."""
    # We can't actually create a file at /snap/seclists/current/ in a test,
    # so instead just confirm the constant includes the snap path:
    from pentk_core import validators
    assert Path("/snap/seclists/current") in validators._WORDLIST_ROOTS


def test_validate_wordlist_path_accepts_seclists_apt_root():
    """Files under /usr/share/seclists/ should be accepted (Kali's seclists
    package installs there; ffuf/gobuster panels recommend it for DNS lists)."""
    # As above, we can't create a file under /usr/share/seclists in a test,
    # so just confirm the constant includes the apt path:
    from pentk_core import validators
    assert Path("/usr/share/seclists") in validators._WORDLIST_ROOTS


def test_validate_cookie_accepts_normal():
    from pentk_core.validators import validate_cookie
    assert validate_cookie("PHPSESSID=abc123; security=low") == "PHPSESSID=abc123; security=low"


def test_validate_cookie_rejects_control_chars():
    from pentk_core.validators import validate_cookie
    for bad in ("a=b\nc=d", "a=b\rc", "a\x00b"):
        with pytest.raises(InvalidInputError):
            validate_cookie(bad)
