"""whatweb tool wrapper - JSONL plugin parser, aggression 1 default."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_cookie, validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_VALID_AGGRESSION = {1, 3, 4}


@dataclass(frozen=True)
class WhatwebArgs:
    target_url: str
    aggression: Literal[1, 3, 4] = 1
    cookie: str | None = None

    def __post_init__(self) -> None:
        if self.aggression not in _VALID_AGGRESSION:
            raise ValueError(
                f"aggression must be one of {sorted(_VALID_AGGRESSION)}; got {self.aggression}"
            )


class WhatwebWrapper:
    name = "whatweb"

    def build_command(self, args: WhatwebArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        cmd: list[str] = [
            "whatweb",
            "-a", str(args.aggression),
            "--log-json=-",
            "--quiet",
            url,
        ]
        if args.cookie:
            cmd.append(f"--cookie={validate_cookie(args.cookie)}")
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for raw_line in raw_stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            target = obj.get("target")
            host = urlparse(target).hostname if isinstance(target, str) else None
            plugins = obj.get("plugins", {})
            if not isinstance(plugins, dict):
                continue
            for plugin_name, info in plugins.items():
                if not isinstance(info, dict):
                    continue
                v = info.get("version")
                versions = v if isinstance(v, list) else []
                s = info.get("string")
                strings = s if isinstance(s, list) else []
                findings.append(Finding(
                    kind="web_technology",
                    data={
                        "plugin": plugin_name,
                        "version": versions[0] if versions else None,
                        "string": strings[0] if strings else None,
                    },
                    host_address=host,
                ))
        return findings
