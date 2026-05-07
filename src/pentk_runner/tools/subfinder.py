"""subfinder tool wrapper - passive subdomain OSINT.

Forces direct egress regardless of caller request: the locked v1
design rationale is that proxying passive OSINT through Privado adds
nothing (the OSINT sources observe Privado, not the user, but pentk's
contribution to anonymity is zero in either case).
"""
from __future__ import annotations

from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding


@dataclass(frozen=True)
class SubfinderArgs:
    domain: str


class SubfinderWrapper:
    name = "subfinder"

    def build_command(self, args: SubfinderArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.domain, str):
            raise ValueError(
                f"subfinder domain must be a string, got {type(args.domain).__name__}"
            )
        if "/" in args.domain or "://" in args.domain:
            raise ValueError(
                f"subfinder domain must be a bare hostname, not a URL/CIDR: {args.domain!r}"
            )
        validate_target_address(args.domain)
        cmd: list[str] = ["subfinder", "-d", args.domain, "-silent", "-all", "-nc"]
        # Override caller's egress - see module docstring.
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        seen: set[str] = set()
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            name = line.strip()
            if not name or name in seen:
                continue
            seen.add(name)
            findings.append(Finding(kind="subdomain", data={"name": name}))
        return findings
