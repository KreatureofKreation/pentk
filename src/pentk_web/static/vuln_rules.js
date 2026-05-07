// Heuristic vulnerability classification for nmap and ffuf findings.
// Plain-script module: assigns classifier functions onto window so app.js
// can call them at render time. Loaded BEFORE app.js in index.html.
//
// Each classifier returns {severity, reason, learn_more_slug} or null when
// no rule matches. Severity is one of: "critical" | "warning" | "info" | "ok".
// First match wins per finding.

const NMAP_RULES = [
  // Critical — known-bad on default ports
  { match: f => f.data.port === 23,    severity: "critical", reason: "Telnet — credentials sent in cleartext. Don't use; switch to SSH." },
  { match: f => [512, 513, 514].includes(f.data.port),
                                       severity: "critical", reason: "rsh / rlogin / rexec — legacy r-services, no encryption, no auth on common configs. Should not exist on a modern host." },
  { match: f => f.data.port === 6379,  severity: "critical", reason: "Redis — often unauthenticated by default. RCE via CONFIG SET dir + dbfilename." },
  { match: f => f.data.port === 27017, severity: "critical", reason: "MongoDB — older versions ship without auth. Read entire DB if exposed." },
  { match: f => f.data.port === 9200,  severity: "critical", reason: "Elasticsearch — unauth read/write to indices. CVE-2014-3120 RCE on old versions." },
  { match: f => f.data.port === 11211, severity: "critical", reason: "Memcached — UDP amplification source + unauth data read. Should not be public-facing." },
  { match: f => f.data.port === 2375,  severity: "critical", reason: "Docker daemon (HTTP, no TLS) — unauthenticated container control = host RCE." },
  { match: f => (f.data.product || "").toLowerCase().includes("vsftpd") && (f.data.version || "").startsWith("2.3.4"),
                                       severity: "critical", reason: "vsftpd 2.3.4 — backdoored release. Smile-face login triggers shell on port 6200." },

  // Warning — possibly bad / needs investigation
  { match: f => f.data.port === 21,
                                       severity: "warning", reason: "FTP — verify TLS is enforced (often plaintext by default; many servers also allow anonymous login). Test with: ftp -p target." },
  { match: f => f.data.port === 22,    severity: "warning",  reason: "SSH — fine if patched and using keys. Try default creds (root/root, admin/admin) and brute-force resistance." },
  { match: f => f.data.port === 3389,  severity: "warning",  reason: "RDP — historic bluekeep / DejaBlue CVEs. Check version + NLA setting." },
  { match: f => [137, 138, 139].includes(f.data.port),
                                       severity: "warning",  reason: "NetBIOS / SMB legacy ports — often paired with 445; check for SMBv1 (EternalBlue)." },
  { match: f => f.data.port === 445,   severity: "warning",  reason: "SMB — check for v1 (EternalBlue), null-session enumeration, and weak share permissions." },
  { match: f => f.data.port === 3306,  severity: "warning",  reason: "MySQL/MariaDB — default port. Try default creds; check for remote root login." },
  { match: f => f.data.port === 5432,  severity: "warning",  reason: "PostgreSQL — default port. Default postgres/postgres still works on lazy installs." },
  { match: f => f.data.port === 1433,  severity: "warning",  reason: "MSSQL — try sa/sa, sa/(blank), known-default creds." },
  { match: f => f.data.port === 5900,  severity: "warning",  reason: "VNC — older versions accept blank passwords. Check auth requirement." },

  // Info — noteworthy but not flagged
  { match: f => [80, 8080, 8000, 8888].includes(f.data.port),
                                       severity: "info",     reason: "HTTP — fingerprint with whatweb, fuzz paths with ffuf/gobuster.", learn_more_slug: "ffuf" },
  { match: f => [443, 8443].includes(f.data.port),
                                       severity: "info",     reason: "HTTPS — same as HTTP plus check cert (expired / self-signed / weak ciphers)." },
  { match: f => f.data.port === 53,    severity: "info",     reason: "DNS — try zone transfers (AXFR) and subdomain enumeration." },
];

window.classifyNmapFinding = function(finding) {
  if (finding.kind !== "open_port") return null;
  for (const rule of NMAP_RULES) {
    if (rule.match(finding)) {
      return {
        severity: rule.severity,
        reason: rule.reason,
        learn_more_slug: rule.learn_more_slug || null,
      };
    }
  }
  return null;
};

const FFUF_PATH_PATTERNS = {
  critical: [
    { rx: /\/\.git(\/|$)/i,         reason: ".git directory exposed — full source-code disclosure if /.git/HEAD or /.git/config served." },
    { rx: /\/\.env(\/|$)?/i,        reason: ".env file exposed — credentials, API keys, DB strings often inside." },
    { rx: /\/\.bashrc/i,            reason: "Shell config exposed — environment variables and aliases inside." },
    { rx: /\/wp-config\.php/i,      reason: "WordPress config — DB credentials inside if PHP isn't being executed." },
    { rx: /\/phpinfo\.php/i,        reason: "phpinfo() page — leaks version, config, env vars. Useful but should never be public." },
    { rx: /\/\.htpasswd/i,          reason: "Apache htpasswd — bcrypt hashes. Crack with hashcat -m 3200." },
    { rx: /\/server-status/i,       reason: "Apache server-status — leaks request URLs, IPs, internal paths if exposed." },
  ],
  warning: [
    { rx: /\/admin(\/|$)/i,         reason: "Admin panel — try default creds, auth-bypass, parameter fuzzing." },
    { rx: /\/login(\/|$)/i,         reason: "Login form — try default creds, account lockout test, SQLi in form params." },
    { rx: /\/wp-admin(\/|$)/i,      reason: "WordPress admin — enumerate users via /?author=N, try common WP creds." },
    { rx: /\/phpmyadmin(\/|$)/i,    reason: "phpMyAdmin — try default root creds, check version for known CVEs." },
    { rx: /\/api(\/|$)/i,           reason: "API root — enumerate endpoints, look for unauth methods, swagger/openapi at /api/docs." },
    { rx: /\/backup(\/|$)|\.bak$|\.old$/i,
                                    reason: "Backup file/dir — often contains DB dumps, source, creds." },
    { rx: /\/upload(\/|$)/i,        reason: "Upload endpoint — test file-type filtering for shell upload, unrestricted content-type." },
  ],
};

window.suggestNextSteps = function(finding, targetHost) {
  // Returns an array of {label, tab, prefill: {field: value}}
  // Empty array if no suggestion.
  if (finding.kind !== "open_port") return [];
  const d = finding.data;
  const steps = [];

  // HTTP / HTTPS ports → recon the web app
  if ([80, 8080, 8000, 8888].includes(d.port)) {
    const baseUrl = `http://__PENTK_TARGET__:${d.port}`;
    steps.push({
      label: "Fingerprint with whatweb",
      tab: "whatweb",
      prefill: { target_url: baseUrl }
    });
    steps.push({
      label: "Fuzz paths with ffuf",
      tab: "ffuf",
      prefill: { target_url: `${baseUrl}/FUZZ` }
    });
  }
  if ([443, 8443].includes(d.port)) {
    const baseUrl = `https://__PENTK_TARGET__:${d.port}`;
    steps.push({
      label: "Fingerprint with whatweb",
      tab: "whatweb",
      prefill: { target_url: baseUrl }
    });
    steps.push({
      label: "Fuzz paths with ffuf",
      tab: "ffuf",
      prefill: { target_url: `${baseUrl}/FUZZ` }
    });
  }

  // SMB → suggest gobuster vhost? Actually no — SMB is its own beast
  // we don't have an SMB tool. Skip for now.

  // DNS → subfinder, but only if target looks like a domain (not bare IP)
  if (d.port === 53) {
    const looksLikeIP = targetHost && /^[0-9.]+$|^[0-9a-f:]+$/i.test(targetHost);
    if (!looksLikeIP) {
      steps.push({
        label: "Find subdomains via OSINT",
        tab: "subfinder",
        prefill: { domain: "__PENTK_TARGET__" }
      });
    }
  }

  return steps;
};

window.classifyFfufFinding = function(finding) {
  if (finding.kind !== "http_endpoint") return null;
  const url = (finding.data.url || finding.data.path || "").toLowerCase();
  const status = finding.data.status;

  // Path-based critical / warning
  for (const sev of ["critical", "warning"]) {
    for (const rule of FFUF_PATH_PATTERNS[sev]) {
      if (rule.rx.test(url)) {
        return { severity: sev, reason: rule.reason, learn_more_slug: null };
      }
    }
  }

  // Status-code-based info
  if (status === 200) return { severity: "info", reason: "200 OK — page exists. Worth a manual look.", learn_more_slug: null };
  if (status === 401 || status === 403) return { severity: "warning", reason: `${status} — exists but blocked. Often a hidden admin or auth-required resource.`, learn_more_slug: null };
  if (status === 301 || status === 302) return { severity: "info", reason: `${status} redirect — follow the Location header.`, learn_more_slug: null };
  if (status >= 500 && status < 600) return { severity: "warning", reason: `${status} server error — investigate; sometimes triggers stack traces or debug pages.`, learn_more_slug: null };

  return null;
};
