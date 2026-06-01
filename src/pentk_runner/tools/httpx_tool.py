"""httpx (ProjectDiscovery) wrapper - probe a URL/host for liveness + metadata."""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding


@dataclass(frozen=True)
class HttpxArgs:
    target: str


class HttpxWrapper:
    name = "httpx"

    def build_command(self, args: HttpxArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.target, str) or not args.target.strip():
            raise ValueError("httpx target must be a non-empty string")
        # Accept a bare host or a URL; validate the host part.
        host = urlparse(args.target).hostname or args.target
        validate_target_address(host)
        # Kali installs the ProjectDiscovery scanner as `/usr/bin/httpx-toolkit`
        # (renamed to avoid colliding with python3-httpx's /usr/bin/httpx). The
        # `httpx` PyPI lib (our dependency) also ships a venv console script
        # that's first on PATH — so we pin the absolute toolkit path.
        # httpx ships its own resolvers (defaults to 1.1.1.1) and ignores
        # /etc/resolv.conf, so Docker-internal names (e.g. the `dvwa` lab) never
        # resolve. Point it at Docker's embedded DNS (127.0.0.11), which answers
        # internal names and forwards external queries upstream.
        cmd = [
            "/usr/bin/httpx-toolkit", "-u", args.target, "-json", "-silent", "-no-color",
            "-status-code", "-title", "-tech-detect", "-web-server",
            "-r", "127.0.0.11:53",
        ]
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
