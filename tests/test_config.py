from pathlib import Path
import os

import pytest

from pentk_core.config import Config, load_config


@pytest.fixture
def tmp_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    return tmp_path


def test_load_config_creates_defaults(tmp_home):
    cfg = load_config()
    assert (tmp_home / "config.toml").exists()
    assert cfg.proxy_host == "us-001.socks5.privadovpn.net"
    assert cfg.proxy_port == 1080
    assert cfg.default_egress == "privado"
    assert cfg.beginner_mode is True


def test_load_config_reads_secrets_from_env(tmp_home, monkeypatch):
    monkeypatch.setenv("PENTK_PROXY_USER", "alice")
    monkeypatch.setenv("PENTK_PROXY_PASS", "s3cret")
    cfg = load_config()
    assert cfg.proxy_user == "alice"
    assert cfg.proxy_pass == "s3cret"


def test_load_config_secrets_default_to_none(tmp_home, monkeypatch):
    monkeypatch.delenv("PENTK_PROXY_USER", raising=False)
    monkeypatch.delenv("PENTK_PROXY_PASS", raising=False)
    cfg = load_config()
    assert cfg.proxy_user is None
    assert cfg.proxy_pass is None


def test_existing_config_is_preserved(tmp_home):
    custom = '''
[proxy]
host = "custom.example.com"
port = 9999

[defaults]
egress = "direct"
beginner_mode = false
'''
    (tmp_home / "config.toml").write_text(custom)
    cfg = load_config()
    assert cfg.proxy_host == "custom.example.com"
    assert cfg.proxy_port == 9999
    assert cfg.default_egress == "direct"
    assert cfg.beginner_mode is False
