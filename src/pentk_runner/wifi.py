"""Parse an airodump-ng CSV (passive WiFi capture) into findings.

airodump CSV has two sections: APs, then a 'Station MAC,' header and the
stations. pentk only ingests this file — it never drives the radio.
"""
from __future__ import annotations

from pentk_runner.tools.base import Finding


def parse_airodump_csv(text: str) -> list[Finding]:
    if not text or not text.strip():
        return []
    lines = text.splitlines()
    sta_idx = None
    for i, ln in enumerate(lines):
        if ln.strip().lower().startswith("station mac"):
            sta_idx = i
            break
    ap_lines = lines[:sta_idx] if sta_idx is not None else lines
    sta_lines = lines[sta_idx + 1:] if sta_idx is not None else []

    findings: list[Finding] = []
    for ln in ap_lines:
        s = ln.strip()
        if not s or s.lower().startswith("bssid"):
            continue
        cols = [c.strip() for c in s.split(",")]
        if len(cols) < 14 or not cols[0]:
            continue
        findings.append(Finding(kind="wifi_ap", data={
            "bssid": cols[0],
            "channel": cols[3],
            "security": cols[5],
            "cipher": cols[6],
            "auth": cols[7],
            "signal": cols[8],
            "ssid": cols[13] or "(hidden)",
        }, host_address=cols[0]))

    for ln in sta_lines:
        s = ln.strip()
        if not s or s.lower().startswith("station mac"):
            continue
        cols = [c.strip() for c in s.split(",")]
        if len(cols) < 6 or not cols[0]:
            continue
        probes = ", ".join(c for c in (x.strip() for x in cols[6:]) if c)
        findings.append(Finding(kind="wifi_client", data={
            "mac": cols[0],
            "bssid": cols[5],
            "signal": cols[3],
            "probes": probes,
        }, host_address=cols[0]))
    return findings
