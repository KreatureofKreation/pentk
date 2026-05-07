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


def test_get_nested_service_knowledge(tmp_home):
    """services/port-22 slug should render the file at services/port-22.md."""
    client = TestClient(create_app())
    r = client.get("/api/knowledge/services/port-22")
    assert r.status_code == 200, r.text
    body = r.json()
    assert "html" in body
    assert "<h1>" in body["html"]  # rendered, not raw
    assert "ssh" in body["html"].lower() or "openssh" in body["html"].lower()


def test_double_slash_rejected(tmp_home):
    """services/foo/bar (more than one slash) must 400."""
    client = TestClient(create_app())
    r = client.get("/api/knowledge/services/foo/bar")
    assert r.status_code == 400
