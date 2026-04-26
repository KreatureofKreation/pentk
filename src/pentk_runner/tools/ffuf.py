"""ffuf tool wrapper - URL FUZZ-substitution mode only (Plan 2 scope)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import (
    validate_target_address,
    validate_wordlist_path,
)
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_EXT_RE = re.compile(r"^[a-z0-9,]{1,64}$")
_CODES_RE = re.compile(r"^[0-9,]{1,64}$")


@dataclass(frozen=True)
class FfufArgs:
    target_url: str
    wordlist: str
    extensions: str | None = None
    match_codes: str = "200,204,301,302,307,401,403"
    threads: int = 50

    def __post_init__(self) -> None:
        if not 1 <= self.threads <= 200:
            raise ValueError(f"threads out of range 1-200: {self.threads}")


class FfufWrapper:
    name = "ffuf"

    def build_command(self, args: FfufArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if "FUZZ" not in args.target_url:
            raise ValueError("ffuf target_url must contain 'FUZZ' substring")
        host = urlparse(args.target_url).hostname or ""
        validate_target_address(host)

        validate_wordlist_path(args.wordlist)

        if args.extensions is not None and not _EXT_RE.match(args.extensions):
            raise ValueError(f"invalid extensions {args.extensions!r}")
        if not _CODES_RE.match(args.match_codes):
            raise ValueError(f"invalid match_codes {args.match_codes!r}")

        cmd: list[str] = [
            "ffuf",
            "-u", args.target_url,
            "-w", args.wordlist,
            "-mc", args.match_codes,
            "-t", str(args.threads),
            "-of", "json",
            "-o", "/dev/stdout",
            "-s",
        ]
        if args.extensions:
            cmd.extend(["-e", args.extensions])

        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        try:
            data = json.loads(raw_stdout)
        except json.JSONDecodeError:
            return []
        results = data.get("results")
        if not isinstance(results, list):
            return []
        findings: list[Finding] = []
        for r in results:
            if not isinstance(r, dict):
                continue
            url = r.get("url")
            if not isinstance(url, str):
                continue
            findings.append(Finding(
                kind="http_endpoint",
                data={
                    "url": url,
                    "status": int(r.get("status", 0)),
                    "length": int(r.get("length", 0)),
                    "words": int(r.get("words", 0)),
                    "content_type": r.get("content-type"),
                },
                host_address=r.get("host"),
            ))
        return findings
