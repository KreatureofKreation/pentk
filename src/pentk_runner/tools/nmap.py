"""nmap tool wrapper — command construction.

XML parsing is added in Task 9.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_VALID_TIMINGS = {"T0", "T1", "T2", "T3", "T4", "T5"}
_PORTS_RE = re.compile(r"^[0-9,\-]+$")


@dataclass(frozen=True)
class NmapArgs:
    target: str
    ports: str | None = None        # e.g. "22,80,443" or "1-1000". None = nmap default top-1000
    timing: str = "T2"
    service_detect: bool = True


class NmapWrapper:
    name = "nmap"

    def build_command(self, args: NmapArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        validate_target_address(args.target)
        if args.timing not in _VALID_TIMINGS:
            raise ValueError(f"invalid nmap timing {args.timing!r}; must be one of {sorted(_VALID_TIMINGS)}")
        if args.ports is not None and not _PORTS_RE.match(args.ports):
            raise ValueError(f"invalid ports spec {args.ports!r}")

        # When egress=privado, we MUST use TCP connect scan; raw scans can't go through SOCKS.
        # We always use -sT in v1 (works with or without root), so this is automatic.
        cmd: list[str] = [
            "nmap",
            "-sT", "-Pn", "--open", f"-{args.timing}",
        ]
        if args.service_detect:
            cmd.append("-sV")
        if args.ports:
            cmd.extend(["-p", args.ports])
        cmd.extend(["-oX", "-"])      # XML to stdout
        cmd.append(args.target)

        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        # Implemented in Task 9.
        return []
