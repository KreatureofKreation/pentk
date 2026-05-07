import subprocess
import sys

import pytest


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
