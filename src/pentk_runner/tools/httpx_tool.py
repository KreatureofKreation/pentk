"""httpx (ProjectDiscovery) wrapper - probe a URL/host for liveness + metadata."""
from __future__ import annotations

import ipaddress
import json
import socket
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_cookie, validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

# Kali ships the ProjectDiscovery scanner as httpx-toolkit (renamed to avoid
# colliding with python3-httpx, whose venv console script is first on PATH).
_HTTPX = "/usr/bin/httpx-toolkit"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class HttpxArgs:
    target: str
    cookie: str | None = None


class HttpxWrapper:
    name = "httpx"

    def build_command(self, args: HttpxArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.target, str) or not args.target.strip():
            raise ValueError("httpx target must be a non-empty string")
        target = args.target.strip()
        # Normalize to a URL so the host is unambiguous (accept a bare host too).
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = parsed.hostname or ""
        validate_target_address(host)

        cmd = [
            _HTTPX, "-json", "-silent", "-no-color",
            "-status-code", "-title", "-tech-detect", "-web-server",
        ]

        url = urlunparse(parsed)
        host_header: str | None = None
        # httpx ignores /etc/resolv.conf and its -r flag won't query Docker's
        # embedded DNS (127.0.0.11), so internal names like `dvwa` never
        # resolve. Pre-resolve hostnames to an IP via libc — which DOES use
        # Docker DNS — and pass the original name as a Host header so name-based
        # vhosts still match.
        if not _is_ip(host):
            try:
                ip = socket.getaddrinfo(host, parsed.port or None)[0][4][0]
            except (socket.gaierror, OSError):
                ip = None
            if ip:
                netloc = ip if parsed.port is None else f"{ip}:{parsed.port}"
                url = urlunparse(parsed._replace(netloc=netloc))
                host_header = host if parsed.port is None else f"{host}:{parsed.port}"

        cmd += ["-u", url]
        if host_header:
            cmd += ["-H", f"Host: {host_header}"]
        if args.cookie:
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(o, dict):
                continue
            tech = o.get("tech")
            findings.append(Finding(
                kind="http_probe",
                data={
                    "url": o.get("url"),
                    "status": o.get("status_code"),
                    "title": o.get("title"),
                    "webserver": o.get("webserver"),
                    "tech": ",".join(tech) if isinstance(tech, list) else None,
                },
            ))
        return findings
