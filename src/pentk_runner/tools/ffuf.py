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
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

# Extensions/codes: non-empty comma-separated tokens, no leading/trailing/double commas.
# Length cap is enforced separately so the regex stays simple to read.
_EXT_RE = re.compile(r"^[a-z0-9]+(,[a-z0-9]+)*$")
_CODES_RE = re.compile(r"^[0-9]+(,[0-9]+)*$")
_MAX_LIST_LEN = 64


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
        url = validate_http_url(args.target_url)
        if "FUZZ" not in url:
            raise ValueError("ffuf target_url must contain 'FUZZ' substring")
        host = urlparse(url).hostname or ""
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
            "-u", url,
            "-w", args.wordlist,
            "-mc", args.match_codes,
            "-t", str(args.threads),
            "-of", "json",
            "-o", "/dev/stdout",
            "-s",
        ]
        if args.extensions:
            # ffuf's -e appends each extension verbatim to the FUZZ word, so it
            # needs a leading dot ("login" + ".php" = "login.php"). Users type
            # bare extensions ("php,html"); normalize to dotted form here.
            exts = ",".join("." + e.lstrip(".") for e in args.extensions.split(",") if e.strip())
            cmd.extend(["-e", exts])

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
