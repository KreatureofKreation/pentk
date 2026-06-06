"""Parse an airodump-ng CSV (passive WiFi capture) into findings.

airodump CSV has two sections: APs, then a 'Station MAC,' header and the
stations. pentk only ingests this file — it never drives the radio.
"""
from __future__ import annotations

import re

from pentk_runner.tools.base import Finding


def parse_wifi_scan(text: str) -> list[Finding]:
    """Dispatch on format: airodump-ng CSV (has a 'BSSID,' header line) vs
    Windows `netsh wlan show networks mode=bssid` text."""
    if not text or not text.strip():
        return []
    if re.search(r"(?im)^\s*BSSID\s*,", text):
        return parse_airodump_csv(text)
    return parse_netsh(text)


def parse_netsh(text: str) -> list[Finding]:
    """Parse `netsh wlan show networks mode=bssid` output -> wifi_ap findings.
    One finding per BSSID (an SSID may broadcast several). No client/station
    data (netsh is managed-mode, APs only)."""
    findings: list[Finding] = []
    ssid: str | None = None
    auth = ""
    enc = ""
    cur: dict | None = None

    def _flush() -> None:
        nonlocal cur
        if cur:
            findings.append(Finding(kind="wifi_ap", data=cur, host_address=cur.get("bssid")))
            cur = None

    for raw in text.splitlines():
        ln = raw.strip()
        m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", ln)
        if m:
            _flush()
            ssid = m.group(1).strip() or "(hidden)"
            auth = ""
            enc = ""
            continue
        m = re.match(r"^Authentication\s*:\s*(.*)$", ln)
        if m:
            auth = m.group(1).strip()
            continue
        m = re.match(r"^Encryption\s*:\s*(.*)$", ln)
        if m:
            enc = m.group(1).strip()
            continue
        m = re.match(r"^BSSID\s+\d+\s*:\s*([0-9A-Fa-f:]{17})", ln)
        if m:
            _flush()
            cur = {"ssid": ssid or "?", "bssid": m.group(1).lower(),
                   "security": auth or "?", "cipher": enc, "auth": auth,
                   "channel": "", "signal": ""}
            continue
        m = re.match(r"^Signal\s*:\s*(.*)$", ln)
        if m and cur:
            cur["signal"] = m.group(1).strip()
            continue
        m = re.match(r"^Channel\s*:\s*(.*)$", ln)
        if m and cur:
            cur["channel"] = m.group(1).strip()
            continue
    _flush()
    return findings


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
