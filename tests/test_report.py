from pathlib import Path

from pentk_api.report import build_report_html, _chromium_argv

ROWS = [
    {"kind": "open_port", "data": {"port": 80, "service_name": "http"}, "tool": "nmap", "target": "dvwa"},
    {"kind": "open_port", "data": {"port": 22, "service_name": "ssh"}, "tool": "nmap", "target": "dvwa"},
    {"kind": "vulnerability", "data": {"name": "Low thing", "severity": "low", "matched_at": "http://dvwa/"}, "tool": "nuclei", "target": "dvwa"},
    {"kind": "vulnerability", "data": {"name": "Critical RCE", "severity": "critical", "matched_at": "http://dvwa/x"}, "tool": "nuclei", "target": "dvwa"},
    {"kind": "sql_injection", "data": {"param": "id", "dbms": "MySQL"}, "tool": "sqlmap", "target": "dvwa"},
    {"kind": "credential", "data": {"service": "http-get-form", "host": "dvwa", "port": 80, "username": "admin", "password": "password"}, "tool": "hydra", "target": "dvwa"},
    {"kind": "http_endpoint", "data": {"url": "http://dvwa/admin", "status": 200}, "tool": "ffuf", "target": "dvwa"},
]


def test_build_report_html_has_sections_and_counts():
    html = build_report_html("Engagement One", ROWS, Path("/nonexistent"))
    assert "Engagement One" in html
    assert "<html" in html.lower()
    assert "Open ports" in html
    for tool in ("nmap", "nuclei", "sqlmap", "hydra", "ffuf"):
        assert tool in html


def test_build_report_html_orders_vulns_critical_before_low():
    html = build_report_html("E", ROWS, Path("/nonexistent"))
    assert html.index("Critical RCE") < html.index("Low thing")


def test_build_report_html_includes_sqli_cred_xss_in_highlights():
    html = build_report_html("E", ROWS, Path("/nonexistent"))
    assert "SQLi" in html and "id" in html
    assert "admin" in html and "password" in html


def test_build_report_html_escapes_data():
    rows = [{"kind": "web_finding", "data": {"message": "<script>alert(1)</script>"}, "tool": "nikto", "target": "x"}]
    html = build_report_html("E", rows, Path("/nonexistent"))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_build_report_html_embeds_screenshot(tmp_path):
    shots = tmp_path / "shots"
    shots.mkdir()
    (shots / "a.png").write_bytes(b"\x89PNG\r\n\x1a\nFAKE")
    html = build_report_html("E", [], shots)
    assert "data:image/png;base64," in html


def test_chromium_argv_shape():
    argv = _chromium_argv("/t/report.html", "/t/report.pdf")
    assert argv[0] == "chromium"
    assert "--headless=new" in argv and "--no-sandbox" in argv
    assert "--print-to-pdf=/t/report.pdf" in argv
    assert argv[-1] == "file:///t/report.html"


def test_report_includes_wifi():
    rows = [
        {"kind": "wifi_ap", "data": {"ssid": "HomeNet", "bssid": "AA:BB", "channel": "6", "security": "WPA2", "signal": "-42"}, "tool": "wifi-import", "target": None},
        {"kind": "wifi_client", "data": {"mac": "99:88", "bssid": "AA:BB", "probes": "HomeNet"}, "tool": "wifi-import", "target": None},
    ]
    html = build_report_html("E", rows, Path("/nonexistent"))
    assert "Wireless APs" in html
    assert "HomeNet" in html and "WPA2" in html
    assert "wifi-import" in html


def test_report_includes_live_hosts():
    rows = [{"kind": "live_host", "data": {"ip": "192.168.0.1", "hostname": "router.lan", "vendor": "Netgear"}, "tool": "lansweep", "target": "192.168.0.0/24"}]
    html = build_report_html("E", rows, Path("/nonexistent"))
    assert "Live hosts" in html and "192.168.0.1" in html
