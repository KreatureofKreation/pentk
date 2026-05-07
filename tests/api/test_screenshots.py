from pathlib import Path

from fastapi.testclient import TestClient

from pentk_api.main import create_app


def _png_bytes() -> bytes:
    """Minimal valid 1x1 PNG."""
    return (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
        b"\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
        b"\x00\x00\x00\x00IEND\xaeB`\x82"
    )


def _jpeg_bytes() -> bytes:
    """Minimal JPEG header + EOI."""
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def _engagement(client) -> int:
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_upload_and_list_screenshot(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("login.png", _png_bytes(), "image/png")},
        data={"caption": "login page"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["caption"] == "login page"
    assert body["file_path"].endswith(".png")
    # Stored filename must be a generated UUID, NOT the user's original name.
    assert "login.png" not in body["file_path"]
    assert body["file_path"].startswith(f"screenshots/{eid}/")

    r = client.get(f"/api/engagements/{eid}/screenshots")
    assert r.status_code == 200
    assert len(r.json()) == 1


def test_upload_jpeg(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("photo.jpg", _jpeg_bytes(), "image/jpeg")},
    )
    assert r.status_code == 201, r.text
    assert r.json()["file_path"].endswith(".jpg")


def test_reject_non_image(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("evil.exe", b"MZ\x90\x00rest of pe", "image/png")},
        data={"caption": "fake"},
    )
    assert r.status_code == 400


def test_reject_oversize(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    big = _png_bytes() + b"\x00" * (15 * 1024 * 1024)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("big.png", big, "image/png")},
    )
    assert r.status_code == 413


def test_reject_path_traversal_filename(tmp_home):
    """Even if a malicious original filename is sent, server generates its own UUID."""
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("../../../etc/passwd.png", _png_bytes(), "image/png")},
    )
    assert r.status_code == 201, r.text
    rel = r.json()["file_path"]
    # Must not contain any traversal segments
    assert ".." not in rel
    assert "passwd" not in rel
    # Must resolve under PENTK_HOME/screenshots/
    full = (Path(tmp_home) / rel).resolve()
    assert full.is_relative_to((Path(tmp_home) / "screenshots").resolve())


def test_get_raw_image(tmp_home):
    client = TestClient(create_app())
    eid = _engagement(client)
    r = client.post(
        f"/api/engagements/{eid}/screenshots",
        files={"file": ("a.png", _png_bytes(), "image/png")},
    )
    sid = r.json()["id"]
    r = client.get(f"/api/engagements/{eid}/screenshots/{sid}/raw")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("image/")
    assert r.content.startswith(b"\x89PNG")


def test_engagement_404_on_upload(tmp_home):
    client = TestClient(create_app())
    r = client.post(
        "/api/engagements/999/screenshots",
        files={"file": ("a.png", _png_bytes(), "image/png")},
    )
    assert r.status_code == 404
