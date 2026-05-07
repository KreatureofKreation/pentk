from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _engagement(client) -> int:
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_add_and_list_loot(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/loot", json={
        "kind": "cred",
        "label": "ssh-admin",
        "data": {"username": "admin", "password": "P@ss!", "service": "ssh"},
    })
    assert r.status_code == 201, r.text
    lid = r.json()["id"]
    assert r.json()["data"]["username"] == "admin"

    r = client.get(f"/api/engagements/{eid}/loot")
    assert r.status_code == 200
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["kind"] == "cred"


def test_invalid_kind_rejected(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/loot", json={"kind": "bogus"})
    assert r.status_code == 422


def test_loot_engagement_404(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements/999/loot", json={"kind": "note", "data": {"text": "x"}})
    assert r.status_code == 404


def test_delete_loot(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/loot", json={"kind": "note", "data": {"text": "x"}})
    lid = r.json()["id"]
    r = client.delete(f"/api/engagements/{eid}/loot/{lid}")
    assert r.status_code == 204
    r = client.get(f"/api/engagements/{eid}/loot")
    assert r.json() == []
