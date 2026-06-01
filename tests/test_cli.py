import subprocess
import sys

import pytest

from pentk_cli import main as cli_main


def test_cli_init_creates_home(tmp_home):
    r = subprocess.run(
        [sys.executable, "-m", "pentk_cli.main", "init"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert (tmp_home / "config.toml").exists()
    assert (tmp_home / "wordlists").is_dir()
    assert (tmp_home / "loot").is_dir()


def test_cli_help_lists_commands():
    r = subprocess.run(
        [sys.executable, "-m", "pentk_cli.main", "--help"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "init" in r.stdout
    assert "serve" in r.stdout
    assert "doctor" in r.stdout
    assert "test" in r.stdout


def test_test_subcommand_runs_pytest(tmp_home, monkeypatch):
    """`pentk test` resolves the tests dir and forwards args to pytest.main."""
    calls = {}

    class _FakePytest:
        @staticmethod
        def main(argv):
            calls["argv"] = argv
            return 0

    import sys as _sys
    monkeypatch.setitem(_sys.modules, "pytest", _FakePytest)

    rc = cli_main.cli(["test", "-k", "ffuf"])

    assert rc == 0
    # First arg is the resolved tests dir; the rest are forwarded verbatim.
    assert calls["argv"][0].endswith("tests")
    assert calls["argv"][1:] == ["-k", "ffuf"]


def test_doctor_reports_missing_tools_and_unreachable_proxy(tmp_home, monkeypatch, capsys):
    """When nothing is installed and the proxy socket refuses, exit code = required-missing."""
    monkeypatch.setattr(cli_main.shutil, "which", lambda _name: None)
    monkeypatch.setattr(cli_main, "_check_proxy_reachable", lambda *_a, **_k: False)

    rc = cli_main.cli(["doctor"])

    out = capsys.readouterr().out
    # Required: nmap + tor + (unreachable localhost proxy adds 1) = 3
    assert rc == 3
    assert "MISSING (required)" in out
    assert "nmap" in out
    assert "tor" in out
    assert "UNREACHABLE" in out
    # Optional tools still listed but with lowercase "missing"
    for opt in ("ffuf", "gobuster", "whatweb", "subfinder", "msfvenom", "socat", "proxychains4"):
        assert opt in out


def test_doctor_all_green(tmp_home, monkeypatch, capsys):
    """When every binary is found and the proxy socket connects, exit code = 0."""
    monkeypatch.setattr(cli_main.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(cli_main, "_check_proxy_reachable", lambda *_a, **_k: True)

    rc = cli_main.cli(["doctor"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "All checks passed" in out
    assert "MISSING (required)" not in out
    assert "UNREACHABLE" not in out


def test_doctor_optional_missing_does_not_fail(tmp_home, monkeypatch, capsys):
    """Required tools present, some optionals missing → exit 0 with warning text."""
    have = {"nmap", "tor"}
    monkeypatch.setattr(cli_main.shutil, "which",
                        lambda name: f"/usr/bin/{name}" if name in have else None)
    monkeypatch.setattr(cli_main, "_check_proxy_reachable", lambda *_a, **_k: True)

    rc = cli_main.cli(["doctor"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "Core dependencies present" in out
    assert "optional missing" in out


def test_check_proxy_reachable_uses_connector(monkeypatch):
    """Smoke test the helper without opening a real socket."""
    calls = []

    def fake_connect(addr, timeout):
        calls.append((addr, timeout))
        class _Sock:
            def close(self_inner): pass
        return _Sock()

    assert cli_main._check_proxy_reachable("h", 9050, _connector=fake_connect) is True
    assert calls == [(("h", 9050), 2.0)]


def test_check_proxy_reachable_returns_false_on_oserror():
    def boom(_addr, _timeout):
        raise OSError("refused")
    assert cli_main._check_proxy_reachable("h", 9050, _connector=boom) is False
