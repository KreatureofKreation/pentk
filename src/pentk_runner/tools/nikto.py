"""nikto wrapper - web server misconfiguration / dangerous-file scanner."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


@dataclass(frozen=True)
class NiktoArgs:
    target_url: str


class NiktoWrapper:
    name = "nikto"

    def build_command(self, args: NiktoArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        cmd = ["nikto", "-h", url, "-nointeractive", "-ask", "no"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for raw_line in raw_stdout.splitlines():
            line = _ANSI_RE.sub("", raw_line).strip()
            if line.startswith("+ ") and len(line) > 2:
                msg = line[2:].strip()
                # Skip nikto's housekeeping lines.
                if msg.lower().startswith(("target ip", "target hostname", "target port",
                                           "start time", "end time", "server:", "0 host")):
                    continue
                findings.append(Finding(kind="web_finding", data={"message": msg}))
        return findings
