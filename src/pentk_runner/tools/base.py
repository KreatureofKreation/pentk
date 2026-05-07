"""ToolWrapper protocol and shared types."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from pentk_core.proxy import ProxyConfig


@dataclass(frozen=True)
class Finding:
    kind: str
    data: dict[str, Any]
    host_address: str | None = None


class ToolWrapper(Protocol):
    name: str

    def build_command(self, args: Any, egress: str, proxy: ProxyConfig | None) -> list[str]: ...

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]: ...
