from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_health_ok(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_root_serves_index(tmp_home):
    client = TestClient(create_app())
    r = client.get("/")
    assert r.status_code == 200
    assert "<title>pentk</title>" in r.text


def test_static_app_js_served(tmp_home):
    client = TestClient(create_app())
    r = client.get("/static/app.js")
    assert r.status_code == 200
    assert "WebSocket" in r.text
