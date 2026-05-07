from unittest.mock import patch

from fastapi.testclient import TestClient

from pentk_api.main import create_app
from pentk_runner.egress_check import EgressCheckResult


def test_egress_check_endpoint(tmp_home):
    fake_result = EgressCheckResult(
        direct_ip="73.10.20.30",
        privado_ip="198.50.60.70",
        privado_ok=True,
        tunnel_leaks=False,
    )
    with patch("pentk_api.routers.egress.check_egress", return_value=fake_result):
        client = TestClient(create_app())
        r = client.get("/api/egress/check")
    assert r.status_code == 200
    body = r.json()
    assert body["direct_ip"] == "73.10.20.30"
    assert body["privado_ip"] == "198.50.60.70"
    assert body["privado_ok"] is True
    assert body["tunnel_leaks"] is False
    assert "Privado OK" in body["banner"]


def test_egress_check_endpoint_tunnel_leak(tmp_home):
    fake_result = EgressCheckResult(
        direct_ip="73.10.20.30",
        privado_ip="73.10.20.30",
        privado_ok=True,
        tunnel_leaks=True,
    )
    with patch("pentk_api.routers.egress.check_egress", return_value=fake_result):
        client = TestClient(create_app())
        r = client.get("/api/egress/check")
    assert r.status_code == 200
    assert r.json()["tunnel_leaks"] is True
