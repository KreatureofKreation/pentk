"""wafw00f wrapper - detect whether a WAF sits in front of a web app."""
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
_BEHIND_RE = re.compile(r"is behind\s+(?P<name>.+?)(?:\s+WAF)?\.?\s*$")
_NONE_RE = re.compile(r"No WAF detected", re.IGNORECASE)


@dataclass(frozen=True)
class Wafw00fArgs:
    target_url: str


class Wafw00fWrapper:
    name = "wafw00f"

    def build_command(self, args: Wafw00fArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        cmd = ["wafw00f", "-a", url]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        for raw_line in raw_stdout.splitlines():
            line = _ANSI_RE.sub("", raw_line).strip()
            m = _BEHIND_RE.search(line)
            if m:
                return [Finding(kind="waf", data={"detected": True, "name": m.group("name").strip()})]
            if _NONE_RE.search(line):
                return [Finding(kind="waf", data={"detected": False, "name": None})]
        return [Finding(kind="waf", data={"detected": False, "name": None})]
