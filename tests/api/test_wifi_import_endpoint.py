from fastapi.testclient import TestClient

from pentk_api.main import create_app

CSV = """\

BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, t, t, 6, 130, WPA2, CCMP, PSK, -42, 500, 10, 0.0.0.0, 7, HomeNet,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:88:77:66:55:44, t, t, -60, 120, AA:BB:CC:DD:EE:FF,
"""


def _eid(client):
    return client.post("/api/engagements", json={"name": "e1"}).json()["id"]


def test_wifi_import_creates_findings(tmp_home):
    client = TestClient(create_app())
    eid = _eid(client)
    r = client.post(f"/api/engagements/{eid}/wifi-import", json={"csv": CSV})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ap_count"] == 1 and body["client_count"] == 1
    rows = client.get(f"/api/engagements/{eid}/findings").json()
    kinds = sorted(row["kind"] for row in rows)
    assert kinds == ["wifi_ap", "wifi_client"]
    ap = next(row for row in rows if row["kind"] == "wifi_ap")
    assert ap["tool"] == "wifi-import" and ap["data"]["ssid"] == "HomeNet"


def test_wifi_import_404(tmp_home):
    client = TestClient(create_app())
    assert client.post("/api/engagements/99999/wifi-import", json={"csv": CSV}).status_code == 404
