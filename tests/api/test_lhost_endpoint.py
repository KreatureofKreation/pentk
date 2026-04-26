import subprocess
from unittest.mock import patch

from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_lhost_suggest_returns_tailscale_ip(tmp_home):
    fake = subprocess.CompletedProcess(args=["tailscale", "ip", "-4"], returncode=0,
                                        stdout="100.64.10.5\n", stderr="")
    with patch("pentk_api.routers.lhost.subprocess.run", return_value=fake):
        client = TestClient(create_app())
        r = client.get("/api/lhost/suggest")
    assert r.status_code == 200
    assert r.json() == {"lhost": "100.64.10.5"}


def test_lhost_suggest_returns_null_when_tailscale_missing(tmp_home):
    with patch("pentk_api.routers.lhost.subprocess.run", side_effect=FileNotFoundError("tailscale")):
        client = TestClient(create_app())
        r = client.get("/api/lhost/suggest")
    assert r.status_code == 200
    assert r.json() == {"lhost": None}


def test_lhost_suggest_returns_null_on_nonzero_exit(tmp_home):
    fake = subprocess.CompletedProcess(args=["tailscale", "ip", "-4"], returncode=1,
                                        stdout="", stderr="not logged in")
    with patch("pentk_api.routers.lhost.subprocess.run", return_value=fake):
        client = TestClient(create_app())
        r = client.get("/api/lhost/suggest")
    assert r.status_code == 200
    assert r.json() == {"lhost": None}


def test_lhost_suggest_returns_null_on_invalid_lhost(tmp_home):
    """Tailscale returns a public IP somehow — we still validate."""
    fake = subprocess.CompletedProcess(args=["tailscale", "ip", "-4"], returncode=0,
                                        stdout="8.8.8.8\n", stderr="")
    with patch("pentk_api.routers.lhost.subprocess.run", return_value=fake):
        client = TestClient(create_app())
        r = client.get("/api/lhost/suggest")
    assert r.status_code == 200
    assert r.json() == {"lhost": None}


def test_lhost_suggest_returns_null_on_timeout(tmp_home):
    with patch("pentk_api.routers.lhost.subprocess.run",
               side_effect=subprocess.TimeoutExpired(cmd=["tailscale"], timeout=2)):
        client = TestClient(create_app())
        r = client.get("/api/lhost/suggest")
    assert r.status_code == 200
    assert r.json() == {"lhost": None}


def test_lhost_suggest_returns_null_on_empty_stdout(tmp_home):
    fake = subprocess.CompletedProcess(args=["tailscale", "ip", "-4"], returncode=0,
                                        stdout="   \n", stderr="")
    with patch("pentk_api.routers.lhost.subprocess.run", return_value=fake):
        client = TestClient(create_app())
        r = client.get("/api/lhost/suggest")
    assert r.status_code == 200
    assert r.json() == {"lhost": None}
