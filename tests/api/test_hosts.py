from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _engagement(client) -> int:
    r = client.post("/api/engagements", json={"name": "e1"})
    return r.json()["id"]


def test_add_and_list_hosts(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.5", "hostname": "lab.local"})
    assert r.status_code == 201, r.text
    r = client.get(f"/api/engagements/{eid}/hosts")
    assert r.status_code == 200
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["address"] == "10.0.0.5"


def test_invalid_address_rejected(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.1; rm"})
    assert r.status_code == 400


def test_duplicate_host_409(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.5"})
    r = client.post(f"/api/engagements/{eid}/hosts", json={"address": "10.0.0.5"})
    assert r.status_code == 409


def test_engagement_not_found(tmp_home):
    client = TestClient(create_app())
    r = client.post("/api/engagements/999/hosts", json={"address": "10.0.0.5"})
    assert r.status_code == 404
