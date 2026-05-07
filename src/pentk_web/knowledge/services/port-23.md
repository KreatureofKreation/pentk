# Port 23 — Telnet

Telnet is the unencrypted ancestor of SSH. **It transmits everything — usernames, passwords, command output, file contents — in plaintext.** Anyone watching the network sees it all. There is essentially no legitimate reason for telnet to be open in 2026.

## Why it's flagged critical

- **No encryption**: a passive observer on the path captures credentials on first login.
- **No integrity**: an active attacker can inject commands into a session.
- **Often paired with**: ancient embedded devices (printers, IoT, industrial control) that have never been patched and shipped with default credentials.

## What to try

- **Default credentials**: telnet rarely runs with strong creds. Try `admin/admin`, `root/root`, blank password, the device vendor's documented default. Routers and IoT devices often have well-known defaults.
- **Banner grab**: `telnet target 23` and look at the prompt — the banner often reveals the device model and firmware version, which Exploit-DB has CVEs for.
- **Sniff a real session**: if you can ARP-spoof or be on the wire, capture a login and you have working creds for whatever else is on the network.

## Hardening (defender's perspective)

- Just turn it off. Replace with SSH. There is no modern use case for telnet outside specific lab/legacy contexts.
- If it absolutely must stay (vendor support contract, etc.), tunnel it through SSH or a VPN.
