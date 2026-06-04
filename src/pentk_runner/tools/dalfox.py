"""dalfox wrapper - automated XSS scanner. ADVERSARIAL: actively injects
payloads into the target's parameters.

dalfox is a Go binary, so proxychains can't wrap it (Go ignores LD_PRELOAD,
like gowitness/gau). Tor egress uses dalfox's native --proxy; we do NOT route
through apply_egress's proxychains path. Findings come from dalfox's
`--format json` proof-of-concept objects.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.tools.base import Finding

_CTRL = "\x00\n\r"
# Like the shared URL guard but ALLOWS '&' (XSS targets carry multi-param query
# strings). Argv-safe: the URL is one subprocess-list element, never a shell.
_URL_BLOCKED = "\x00\n\r\t ;|`$<>\"'\\"


def _clean(label: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"dalfox {label} must be a string")
    if any(c in value for c in _CTRL):
        raise ValueError(f"dalfox {label} contains control characters")
    return value


def _validate_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("dalfox target_url must be a string")
    if any(c in url for c in _URL_BLOCKED):
        raise ValueError(f"dalfox target_url contains blocked character: {url!r}")
    scheme = urlparse(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"dalfox target_url scheme must be http/https: {url!r}")
    return url


@dataclass(frozen=True)
class DalfoxArgs:
    target_url: str
    data: str | None = None
    cookie: str | None = None


class DalfoxWrapper:
    name = "dalfox"
    # dalfox exits 1 when it FINDS XSS (0 = clean) — both are successful runs,
    # so the runner shouldn't mark a scan that found a vuln as "error".
    ok_exit_codes = (0, 1)

    def build_command(self, args: DalfoxArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = _validate_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        # dalfox v3 (Rust): URL via -u, cookie via --cookies (v2 used a positional
        # URL and -C). --format json wraps results as {"findings":[...]}.
        cmd: list[str] = ["dalfox", "url", "-u", url, "--format", "json", "--silence", "--no-color"]
        if args.data is not None:
            cmd += ["--data", _clean("data", args.data)]
        if args.cookie is not None:
            cmd += ["--cookies", _clean("cookie", args.cookie)]
        # Go binary: proxychains can't wrap it. Use native --proxy for Tor.
        if egress == "privado":
            if proxy is None:
                raise ValueError("egress=privado requires a proxy")
            cmd += ["--proxy", proxy.url()]
        return cmd

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        objs = self._extract_objects(raw_stdout)
        findings: list[Finding] = []
        for o in objs:
            if not isinstance(o, dict) or not o.get("param"):
                continue
            findings.append(Finding(
                kind="xss",
                data={
                    "param": o.get("param"),
                    "type": o.get("inject_type") or o.get("type"),
                    "severity": o.get("severity"),
                    "url": o.get("data"),
                    "payload": o.get("payload"),
                    "cwe": o.get("cwe"),
                },
            ))
        return findings

    @staticmethod
    def _extract_objects(raw: str) -> list:
        text = raw.strip()
        # 1. whole output is JSON. dalfox v3 wraps results as {"findings":[...]};
        #    v2 emitted a bare array. Handle both, plus a lone object.
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if isinstance(parsed.get("findings"), list):
                    return parsed["findings"]
                return [parsed]
            if isinstance(parsed, list):
                return parsed
        except json.JSONDecodeError:
            pass
        # 2. JSONL: one object per line
        objs: list = []
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                objs.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return objs
