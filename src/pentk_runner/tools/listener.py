"""listener wrapper. Spawns pentk_runner.listener_helper as a subprocess,
parses its marker lines into a listener_session Finding."""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_port
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_CLIENT_RE = re.compile(r"^CLIENT_CONNECTED\s+(\S+)\s*$", re.MULTILINE)
_END_RE = re.compile(r"^SESSION_END\s+duration_seconds=([\d.]+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class ListenerArgs:
    lport: int = 4444

    def __post_init__(self) -> None:
        validate_port(self.lport)


class ListenerWrapper:
    name = "listener"

    def build_command(self, args: ListenerArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        # Listener always binds locally; egress/proxy are accepted to satisfy the ToolWrapper
        # Protocol but intentionally ignored — there is no outbound traffic to route.
        cmd = [sys.executable, "-m", "pentk_runner.listener_helper", str(args.lport)]
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str, *, _args: ListenerArgs | None = None) -> list[Finding]:
        if _args is None:
            return []
        client_match = _CLIENT_RE.search(raw_stdout)
        if not client_match:
            return []
        end_match = _END_RE.search(raw_stdout)
        duration = float(end_match.group(1)) if end_match else None
        return [Finding(
            kind="listener_session",
            data={
                "lport": _args.lport,
                "client_addr": client_match.group(1),
                "duration_seconds": duration,
            },
            # host_address intentionally None: listener_session is about the inbound peer,
            # not a finding *about* a known host. The peer addr lives in `data.client_addr`.
        )]
