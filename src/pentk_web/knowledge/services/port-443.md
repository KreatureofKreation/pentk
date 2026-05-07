# Port 443 — HTTPS

HTTP over TLS. Same web app as port 80 but encrypted on the wire. Pen-testing it is mostly the same — but you have one extra surface to check: the certificate and the TLS configuration.

## What to check (in addition to port-80 things)

- **Certificate validity**: `openssl s_client -connect target:443 -showcerts</dev/null`. Look at:
  - **Issuer**: Let's Encrypt is normal. Self-signed = lab box or misconfigured prod.
  - **Subject (CN / SANs)**: leaks all the hostnames this server responds to. Often reveals internal hostnames (`api-internal.corp.local`) that should never have been on a public cert.
  - **Expiry**: expired certs sometimes mean the host is abandoned but still online.
- **TLS version and ciphers**: `nmap --script ssl-enum-ciphers -p 443 target`. SSLv3 / TLS 1.0 / TLS 1.1 / RC4 / DES / EXPORT ciphers = old box. Heartbleed (CVE-2014-0160) on OpenSSL 1.0.1 to 1.0.1f is still alive on truly ancient hosts.
- **Subject Alternative Names (SANs)** in the cert often list dev/staging hostnames you didn't know about. Add them to your scope and run subfinder + nmap on each.

## Common attacks

- **Heartbleed (CVE-2014-0160)**: pre-auth memory leak on vulnerable OpenSSL. Use `nmap --script ssl-heartbleed`.
- **POODLE / BEAST / FREAK / Logjam**: TLS-protocol downgrade or cipher attacks. Mostly historical but lab boxes still have them.
- **Cert misconfiguration**: a wildcard cert that covers `*.corp.example.com` shipped onto a public-facing box leaks the structure of internal infrastructure.

## Workflow

1. Same as port 80: whatweb, ffuf/gobuster.
2. Plus: `openssl s_client` for cert details, `testssl.sh` for full TLS-config audit.
