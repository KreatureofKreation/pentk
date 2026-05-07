# Port 80 — HTTP

Plain unencrypted HTTP. A web server listens here and serves HTML, APIs, files — whatever the application is. Almost every web pen-test starts at port 80 (or 443, or both).

## What to check

- **Server fingerprint**: run `whatweb` on `http://target:80` to identify the web server (nginx, Apache, IIS), the framework (Flask, Express, Rails), the CMS (WordPress, Drupal, Joomla). Each tells you which CVEs to look up.
- **Hidden paths**: run `ffuf` or `gobuster` against `http://target:80/FUZZ` with a wordlist (`/snap/seclists/current/Discovery/Web-Content/common.txt` is a starter). Look for `/admin`, `/login`, `/api`, `/.git`, `/.env`, `/phpmyadmin`.
- **Robots.txt and sitemap.xml**: `curl http://target/robots.txt` — sometimes lists paths the admin doesn't want crawled, which is exactly where the goodies are.
- **Headers**: `curl -I http://target` — leaks server version, framework, sometimes IP of the backend if there's a misconfigured reverse proxy.

## Common findings

- **Default install pages**: `/manager` on Tomcat, `/server-status` on Apache, `/server-info` on Apache. Usually unauth-readable when admins forgot.
- **Source code disclosure**: `.git/` directory served as static files = full source code dump.
- **Admin panels**: `/admin`, `/wp-admin`, `/phpmyadmin` reachable from public internet. Try default creds, weak creds, SQLi in login form.

## Workflow

1. whatweb the URL → know what's running.
2. ffuf/gobuster against `/FUZZ` → find hidden paths.
3. For each interesting path: read it, check it for SQLi/XSS/auth bypass manually.
4. Burp Suite or browser dev tools for deeper interaction.
