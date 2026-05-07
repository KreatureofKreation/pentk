# nmap

**What it does.** nmap finds which TCP ports on a target accept connections, and tries to identify the program running on each. It is the first tool you run on a new target. Results tell you what to attack next.

**When to use.** Always, on any new host.

**How to read results.**

- `22/tcp open ssh OpenSSH 8.2p1` — port 22 is reachable, running OpenSSH 8.2p1. Try `ssh-audit` next, look up CVEs for that version.
- `80/tcp open http Apache 2.4.41` — web server is up. Move on to web enum (subfinder → whatweb → ffuf).
- `closed` / `filtered` ports — not reachable, ignore.

**Quietness tips.**

- Default timing here is `T2` (polite). Slower than default but much harder to spot in logs.
- TCP-connect scan (`-sT`) only — works through SOCKS proxy. Raw SYN scans don't.
- When egress = Privado, the toolkit forces `-sT -Pn`.
