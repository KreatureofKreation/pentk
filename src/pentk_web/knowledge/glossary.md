# Glossary

Plain-English definitions of terms used in the GUI. Filled out further in Plan 4.

**Egress.** Where your scan traffic appears to come from. "Direct" = your real IP. "Privado" = bounced through PrivadoVPN's SOCKS5 proxy first, so the target sees Privado's IP instead.

**Port.** A numbered slot on a computer where a specific program listens for connections. SSH = port 22, HTTP = 80, HTTPS = 443.

**Service.** The program listening on a port. nmap tries to identify it (e.g. "OpenSSH 8.2p1").

**SOCKS5.** A protocol for forwarding TCP traffic through a proxy. Most pen-test tools support it natively or via `proxychains`.

**RFC1918.** The set of "private" IPv4 ranges that are not routed on the public internet: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. Your home LAN uses one of these.

**CGNAT.** "Carrier-grade NAT", `100.64.0.0/10`. Tailscale uses this range for the addresses it gives your devices.

**Tailscale.** A VPN-like mesh that connects all your own devices privately. Lets your phone reach a server at home without exposing the server to the internet.

**Engagement.** A folder for one target box / network / lab session. Hosts, scans, loot, screenshots all hang off an engagement.
