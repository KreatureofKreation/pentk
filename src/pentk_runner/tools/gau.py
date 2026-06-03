"""gau (getallurls) wrapper - passive historical URL discovery.

Pulls URLs a domain has exposed in the past from public archives (Wayback,
CommonCrawl, OTX, URLScan). Passive: never touches the target — only queries
third-party archives. Forces direct egress (like subfinder; proxying the
archive queries gains nothing and the providers rate-limit Tor exits).
"""
from __future__ import annotations

from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

# Cap findings so a large domain can't dump tens of thousands of rows into the DB/UI.
_MAX_URLS = 1000


@dataclass(frozen=True)
class GauArgs:
    domain: str


class GauWrapper:
    name = "gau"

    def build_command(self, args: GauArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.domain, str):
            raise ValueError(f"gau domain must be a string, got {type(args.domain).__name__}")
        if "/" in args.domain or "://" in args.domain:
            raise ValueError(f"gau domain must be a bare hostname, not a URL/CIDR: {args.domain!r}")
        validate_target_address(args.domain)
        cmd: list[str] = ["gau", "--threads", "5", "--timeout", "30", args.domain]
        # Override caller egress — passive archive queries, always direct.
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        seen: set[str] = set()
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            url = line.strip()
            # Only real URLs — guards against any log/banner line leaking to stdout.
            if not url.startswith(("http://", "https://")) or url in seen:
                continue
            seen.add(url)
            findings.append(Finding(kind="archived_url", data={"url": url}))
            if len(findings) >= _MAX_URLS:
                break
        return findings
