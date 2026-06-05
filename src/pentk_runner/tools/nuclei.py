"""nuclei wrapper - template-based vulnerability scanner."""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_cookie, validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


@dataclass(frozen=True)
class NucleiArgs:
    target: str
    severity: str = "medium,high,critical"
    cookie: str | None = None


class NucleiWrapper:
    name = "nuclei"

    def build_command(self, args: NucleiArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        parts = [s.strip() for s in args.severity.split(",") if s.strip()]
        if not parts or any(p not in _VALID_SEVERITIES for p in parts):
            raise ValueError(f"invalid severity {args.severity!r}; allowed: {sorted(_VALID_SEVERITIES)}")
        severity = ",".join(parts)
        cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-no-color", "-severity", severity]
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
            info = o.get("info") or {}
            findings.append(Finding(
                kind="vulnerability",
                data={
                    "template_id": o.get("template-id"),
                    "severity": info.get("severity") if isinstance(info, dict) else None,
                    "name": info.get("name") if isinstance(info, dict) else None,
                    "matched_at": o.get("matched-at") or o.get("host"),
                },
            ))
        return findings
