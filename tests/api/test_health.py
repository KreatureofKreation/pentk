import logging

from fastapi.testclient import TestClient

from pentk_api.main import _HealthAccessFilter, create_app


def _access_record(message: str) -> logging.LogRecord:
    return logging.LogRecord(
        name="uvicorn.access", level=logging.INFO, pathname=__file__,
        lineno=1, msg=message, args=(), exc_info=None,
    )


def test_health_access_filter_drops_successful_health_pings():
    f = _HealthAccessFilter()
    # A successful health ping is suppressed...
    assert f.filter(_access_record('127.0.0.1:55732 - "GET /api/health HTTP/1.1" 200 OK')) is False
    # ...but a failing health check still logs...
    assert f.filter(_access_record('127.0.0.1:55732 - "GET /api/health HTTP/1.1" 500 Error')) is True
    # ...and unrelated traffic always logs.
    assert f.filter(_access_record('127.0.0.1:55732 - "POST /api/scans HTTP/1.1" 202 Accepted')) is True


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
