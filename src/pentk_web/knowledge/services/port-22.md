# Port 22 — SSH

SSH (Secure Shell) is the encrypted-by-default remote-shell protocol. Almost every Linux server has it open. Whether it's a vulnerability depends entirely on the version, the credentials, and the auth configuration.

## What to check

- **Version**: nmap's `-sV` should report something like `OpenSSH 9.6p1`. Search Exploit-DB and CVE Mitre for that exact version.
- **Auth method**: try connecting with `ssh -o PreferredAuthentications=publickey -o PubkeyAuthentication=no user@host` — if the server says "Permission denied (publickey)", password auth is disabled (good for the defender). If it asks for a password, brute-force may be possible.
- **Default credentials**: try `root/root`, `admin/admin`, `pi/raspberry` (Raspberry Pi default), `kali/kali`, `vagrant/vagrant`. Common on lab images.
- **Username enumeration**: older OpenSSH versions (pre-7.7) leak whether a user exists via timing differences in failed auth.

## Common attacks

- **Brute force** with hydra: `hydra -L users.txt -P passwords.txt ssh://target`. Slow — modern SSH rate-limits and locks out fast.
- **CVE lookup**: OpenSSH has had a handful of post-auth privilege escalation CVEs but remote-pre-auth code execution is rare. Worth checking on lab boxes.
- **Key-leak**: a `.ssh/authorized_keys` or `.ssh/id_rsa` left in a writable web directory is the actual common path in. Pair with ffuf to find it.

## Hardening (defender's perspective)

- Disable password auth, use keys only.
- `PermitRootLogin no`.
- Move to a non-22 port (security through obscurity, but reduces noise).
- Use fail2ban or rate limits.
