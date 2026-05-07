from fastapi.testclient import TestClient

from pentk_api.main import create_app


def test_get_nmap_knowledge(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/nmap")
    assert r.status_code == 200
    body = r.json()
    assert body["key"] == "nmap"
    assert "<h1>nmap</h1>" in body["html"]
    assert "TCP-connect" in body["html"]


def test_get_glossary(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/glossary")
    assert r.status_code == 200
    body = r.json()
    assert "Egress" in body["html"]


def test_unknown_key_404(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/does-not-exist")
    assert r.status_code == 404


def test_path_traversal_rejected(tmp_home):
    client = TestClient(create_app())
    r = client.get("/api/knowledge/..%2F..%2Fetc%2Fpasswd")
    assert r.status_code in {404, 400}
