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

# Extensions/codes: non-empty comma-separated tokens, no leading/trailing/double commas.
# Length cap is enforced separately so the regex stays simple to read.
_EXT_RE = re.compile(r"^[a-z0-9]+(,[a-z0-9]+)*$")
_CODES_RE = re.compile(r"^[0-9]+(,[0-9]+)*$")
_MAX_LIST_LEN = 64

# Mirrors validate_target_address's blocked set: NUL, whitespace, shell metachars,
# quotes, redirection, backslash. ffuf will splat the URL into log lines / request
# paths so smuggled control chars or extra params change tool behavior even though
# we use create_subprocess_exec (no shell).
_URL_BLOCKED_CHARS = "\x00\n\r\t ;&|`$<>\"'\\"
_ALLOWED_URL_SCHEMES = {"http", "https"}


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
        if not isinstance(args.target_url, str):
            raise ValueError("target_url must be a string")
        if any(c in args.target_url for c in _URL_BLOCKED_CHARS):
            raise ValueError(f"target_url contains invalid characters: {args.target_url!r}")
        if "FUZZ" not in args.target_url:
            raise ValueError("ffuf target_url must contain 'FUZZ' substring")
        parsed = urlparse(args.target_url)
        if parsed.scheme not in _ALLOWED_URL_SCHEMES:
            raise ValueError(
                f"target_url scheme must be http or https, got {parsed.scheme!r}"
            )
        host = parsed.hostname or ""
        validate_target_address(host)

        validate_wordlist_path(args.wordlist)

        if args.extensions is not None and (
            len(args.extensions) > _MAX_LIST_LEN or not _EXT_RE.match(args.extensions)
        ):
            raise ValueError(f"invalid extensions {args.extensions!r}")
        if len(args.match_codes) > _MAX_LIST_LEN or not _CODES_RE.match(args.match_codes):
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
            host = r.get("host")
            findings.append(Finding(
                kind="http_endpoint",
                data={
                    "url": url,
                    "status": _safe_int(r.get("status")),
                    "length": _safe_int(r.get("length")),
                    "words": _safe_int(r.get("words")),
                    "content_type": r.get("content-type"),
                },
                host_address=host if isinstance(host, str) else None,
            ))
        return findings


def _safe_int(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
