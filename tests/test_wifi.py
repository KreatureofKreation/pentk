from pentk_runner.wifi import parse_airodump_csv

SAMPLE = """\

BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2024-01-01 10:00:00, 2024-01-01 10:05:00,  6,  130, WPA2, CCMP, PSK, -42,  500,   10,   0.  0.  0.  0,   7, HomeNet,
11:22:33:44:55:66, 2024-01-01 10:00:00, 2024-01-01 10:05:00, 36,  866, WPA3, CCMP, SAE, -55,  200,    0,   0.  0.  0.  0,   8, Office5G,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:88:77:66:55:44, 2024-01-01 10:01:00, 2024-01-01 10:05:00, -60,  120, AA:BB:CC:DD:EE:FF,
DE:AD:BE:EF:00:01, 2024-01-01 10:02:00, 2024-01-01 10:05:00, -70,   30, (not associated), HomeNet,FreeWiFi
"""


def test_parse_aps():
    findings = parse_airodump_csv(SAMPLE)
    aps = [f for f in findings if f.kind == "wifi_ap"]
    assert len(aps) == 2
    by_ssid = {a.data["ssid"]: a.data for a in aps}
    assert by_ssid["HomeNet"]["security"] == "WPA2"
    assert by_ssid["HomeNet"]["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert by_ssid["HomeNet"]["channel"] == "6"
    assert by_ssid["Office5G"]["security"] == "WPA3"
    assert by_ssid["Office5G"]["auth"] == "SAE"


def test_parse_clients():
    findings = parse_airodump_csv(SAMPLE)
    clients = [f for f in findings if f.kind == "wifi_client"]
    assert len(clients) == 2
    assoc = next(c for c in clients if c.data["mac"] == "99:88:77:66:55:44")
    assert assoc.data["bssid"] == "AA:BB:CC:DD:EE:FF"
    free = next(c for c in clients if c.data["mac"] == "DE:AD:BE:EF:00:01")
    assert free.data["bssid"] == "(not associated)"
    assert "HomeNet" in free.data["probes"] and "FreeWiFi" in free.data["probes"]


def test_parse_empty():
    assert parse_airodump_csv("") == []
    assert parse_airodump_csv("   \n  ") == []
