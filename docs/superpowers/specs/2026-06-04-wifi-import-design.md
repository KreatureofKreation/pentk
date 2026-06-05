# WiFi scan import (airodump CSV) — design

**Date:** 2026-06-04
**Status:** approved (design phase)

## Goal

pentk can't touch a radio (container, no monitor mode), but the host's AX200 can
capture passively. So pentk **ingests** an airodump-ng CSV the user captures on
the host, parses it into findings, and shows/teaches/reports them — a wireless
inventory + WPA2/WPA3 study aid. No attacks, no cracking.

## Non-goals

- pentk does not run airmon-ng/airodump or touch the radio (the user captures on
  the host).
- No injection/deauth/active attacks (AX200 can't inject anyway).
- No `.cap`/pcap handshake parsing in v1 (phase-2, deferred until an injection
  adapter makes forcing handshakes useful).

## Component A — parser

`src/pentk_runner/wifi.py` → `parse_airodump_csv(text: str) -> list[Finding]`
(pure, testable). Airodump CSV has two sections; the second starts with a
`Station MAC,` header line:

- **AP rows** (15 cols): `BSSID, First time seen, Last time seen, channel, Speed,
  Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length,
  ESSID, Key` → `Finding(kind="wifi_ap", data={ssid, bssid, channel, security,
  cipher, auth, signal})` (`security` = Privacy field, e.g. `WPA2`/`WPA3`/`OPN`/
  `WEP`; `signal` = Power).
- **Station rows** (7 cols): `Station MAC, First time seen, Last time seen, Power,
  # packets, BSSID, Probed ESSIDs` → `Finding(kind="wifi_client", data={mac,
  bssid, signal, probes})` (`bssid` = associated AP or `(not associated)`;
  `probes` = the trailing comma-joined SSID list).

Parsing rules: split into the two sections on the `Station MAC` header; for each
data row, split on `,` and strip each field; skip blank/short rows; for stations,
everything after the 6th comma is `probes` (it may itself contain commas). Empty
input → `[]`.

## Component B — persistence (reuse the pipeline)

`POST /api/engagements/{eid}/wifi-import` (new router `routers/wifi.py`):
- Body `WifiImportIn {csv: str}`.
- 404 if engagement missing.
- Create a synthetic `Scan(engagement_id=eid, tool="wifi-import", args_json="{}",
  command="(imported airodump CSV)", egress="direct", status="done",
  started_at/finished_at=now)`, then a `Finding` row per parsed item
  (`scan_id=scan.id, kind, data_json=json.dumps(data)`).
- Return `WifiImportOut {scan_id, ap_count, client_count}`.

Because the findings live under a normal Scan in the engagement, they
**automatically** appear in `GET /engagements/{eid}/findings` and the **PDF
report** — no extra wiring. `"wifi-import"` is added to the `Scan.status`/tool
flow only as a stored string (no `ScanIn.tool` Literal change — this endpoint
creates the Scan directly, not via `/scans`).

## Component C — UI: a WiFi tab

New nav tab **WiFi** in the recon-passive group. Pane has:
- A short **capture recipe** (`airmon-ng start wlp3s0`, `airodump-ng -w cap
  --output-format csv …`, copy the CSV) so the user knows how to produce input.
- A **paste box** + **Import** button → `POST …/wifi-import` → render two tables:
  `wifi_ap` (encryption-coloured: open=red, WEP=red, WPA2=amber, WPA3=green) and
  `wifi_client` (MAC → associated AP, probes).
- A **teaching panel**: WPA2 (PSK + 4-way handshake, offline-crackable) vs WPA3
  (SAE/Dragonfly, no crackable handshake, forward secrecy, mandatory PMF) vs
  transition mode (downgrade surface) vs Open/WEP.

## Component D — PDF report

Add `wifi_ap`/`wifi_client` cases to `report.py`'s `_detail`, and (since they're
grouped under the `wifi-import` tool) they appear in the per-tool section
automatically. Add a count to the exec summary (`Wireless APs`, `WiFi clients`).

## Data flow

```
host: airmon-ng + airodump-ng (AX200, passive) → cap-01.csv
  → paste into WiFi tab → POST /engagements/{eid}/wifi-import
  → parse_airodump_csv → Scan(wifi-import) + wifi_ap/wifi_client findings
  → WiFi tab tables + engagement findings + PDF report
```

## Error handling

- Empty/garbage CSV → parser returns `[]`; endpoint still creates the Scan with 0
  findings, returns `{ap_count:0, client_count:0}` (UI shows "nothing parsed —
  paste an airodump CSV").
- Malformed rows → skipped, never throw.

## Testing

- **Parser** (`tests/test_wifi.py`): a sample two-section airodump CSV →
  correct `wifi_ap` (ssid/bssid/channel/security) + `wifi_client` (mac/bssid/
  probes); empty → `[]`; rows with `(not associated)` + multi-SSID probes.
- **Endpoint** (`tests/api/test_wifi_import_endpoint.py`): POST a CSV → creates a
  `wifi-import` Scan + findings; counts correct; appears in
  `/engagements/{eid}/findings`; 404 for unknown engagement.
- **Report**: `build_report_html` with `wifi_ap`/`wifi_client` rows → Wireless
  entries present (extend `tests/test_report.py`).
- Frontend: `node --check` + GUI smoke (paste a real AX200 capture).

## Build / deploy

Single branch `feat/wifi-import`. Build → `pentk test` → on the host, run a real
airodump capture, paste the CSV → verify APs/clients/teaching render + PDF
includes them → ff-merge → prune. (First real capture confirms the exact CSV
column layout; adjust the parser if the AX200's airodump build differs.)
