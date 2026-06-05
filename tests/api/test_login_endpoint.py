from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _eid(client):
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_login_endpoint_maps_result(tmp_home, monkeypatch):
    from pentk_api.routers import login as login_router
    from pentk_runner.login import LoginResult
    monkeypatch.setattr(login_router, "do_login",
                        lambda **kw: LoginResult(ok=True, cookie="PHPSESSID=z", status=200))
    client = TestClient(create_app())
    eid = _eid(client)
    r = client.post(f"/api/engagements/{eid}/login", json={
        "login_url": "http://dvwa/login.php", "username": "admin", "password": "password",
        "csrf_field": "user_token", "extra": "Login=Login", "egress": "direct"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["cookie"] == "PHPSESSID=z" and body["status"] == 200


def test_login_endpoint_404_for_unknown_engagement(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements/99999/login", json={
        "login_url": "http://x/", "username": "a", "password": "b"})
    assert r.status_code == 404


def test_login_endpoint_surfaces_not_ok(tmp_home, monkeypatch):
    from pentk_api.routers import login as login_router
    from pentk_runner.login import LoginResult
    monkeypatch.setattr(login_router, "do_login",
                        lambda **kw: LoginResult(ok=False, cookie="", status=None, error="boom"))
    client = TestClient(create_app())
    eid = _eid(client)
    r = client.post(f"/api/engagements/{eid}/login", json={
        "login_url": "http://x/", "username": "a", "password": "b"})
    assert r.status_code == 200 and r.json()["ok"] is False and r.json()["error"] == "boom"
