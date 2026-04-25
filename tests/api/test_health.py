from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_health_ok(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "version" in body
