from importlib.resources import files


def test_common_wordlist_is_installed_as_package_resource():
    text = (files("pentk_core.seeds.wordlists") / "common.txt").read_text(encoding="utf-8")
    assert "admin" in text.splitlines()
    assert "robots.txt" in text.splitlines()
    assert len(text.splitlines()) >= 30


import subprocess
import sys


def test_pentk_init_copies_starter_wordlist(tmp_home):
    r = subprocess.run(
        [sys.executable, "-m", "pentk_cli.main", "init"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    wl = tmp_home / "wordlists" / "common.txt"
    assert wl.exists()
    assert "admin" in wl.read_text(encoding="utf-8").splitlines()


def test_pentk_init_does_not_overwrite_existing_wordlist(tmp_home):
    (tmp_home / "wordlists").mkdir()
    custom = tmp_home / "wordlists" / "common.txt"
    custom.write_text("only-my-words\n", encoding="utf-8")
    r = subprocess.run(
        [sys.executable, "-m", "pentk_cli.main", "init"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert custom.read_text(encoding="utf-8") == "only-my-words\n"
