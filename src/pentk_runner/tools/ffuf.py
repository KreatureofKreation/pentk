"""ffuf tool wrapper - URL FUZZ-substitution mode only (Plan 2 scope)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import (
    validate_cookie,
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

# ffuf's default (non-tty) stdout is one result per line:
#   "admin/                  [Status: 200, Size: 1234, Words: 56, Lines: 7, Duration: 3ms]"
# Banner + progress go to stderr, so stdout is clean. (We can't use ffuf's JSON
# output because -o /dev/stdout collides with the interactive result lines, and
# -s suppresses the JSON entirely — so we parse the text, like the gobuster
# wrapper does.)
# Strip ALL CSI sequences, not just SGR colour (ending in 'm'): ffuf in
# non-tty mode prefixes result lines with an erase-line code (\x1b[2K, ends
# in 'K') that would otherwise leak into the parsed path as "[2Kadmin".
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
_RESULT_RE = re.compile(
    r"^(?P<path>\S+)\s+\[Status:\s*(?P<status>\d+),\s*Size:\s*(?P<size>\d+)"
)


@dataclass(frozen=True)
class FfufArgs:
    target_url: str
    wordlist: str
    extensions: str | None = None
    match_codes: str = "200,204,301,302,307,401,403"
    threads: int = 50
    cookie: str | None = None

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
        ]
        if args.extensions:
            # ffuf's -e appends each extension verbatim to the FUZZ word, so it
            # needs a leading dot ("login" + ".php" = "login.php"). Users type
            # bare extensions ("php,html"); normalize to dotted form here.
            exts = ",".join("." + e.lstrip(".") for e in args.extensions.split(",") if e.strip())
            cmd.extend(["-e", exts])

        if args.cookie:
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            clean = _ANSI_RE.sub("", line).strip()
            m = _RESULT_RE.match(clean)
            if not m:
                continue
            findings.append(Finding(
                kind="http_endpoint",
                data={
                    "path": m.group("path"),
                    "status": int(m.group("status")),
                    "length": int(m.group("size")),
                },
            ))
        return findings
