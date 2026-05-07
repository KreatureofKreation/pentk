from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_create_and_list_engagement(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements", json={"name": "HTB-Lame", "notes": "easy"})
    assert r.status_code == 201, r.text
    eid = r.json()["id"]

    r = client.get("/api/engagements")
    assert r.status_code == 200
    names = [e["name"] for e in r.json()]
    assert "HTB-Lame" in names

    r = client.get(f"/api/engagements/{eid}")
    assert r.status_code == 200
    assert r.json()["notes"] == "easy"


def test_create_engagement_duplicate_name_409(tmp_home):
    client = TestClient(create_app())
    client.post("/api/engagements", json={"name": "dup"})
    r = client.post("/api/engagements", json={"name": "dup"})
    assert r.status_code == 409


def test_get_missing_engagement_404(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/engagements/999")
    assert r.status_code == 404
