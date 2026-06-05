"""gobuster tool wrapper - dir / dns / vhost modes (Plan 2 scope)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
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

_VALID_MODES = {"dir", "dns", "vhost"}

# Extensions: non-empty comma-separated tokens, no leading/trailing/double commas.
# Length cap is enforced separately so the regex stays simple to read.
_EXT_RE = re.compile(r"^[a-z0-9]+(,[a-z0-9]+)*$")
_MAX_EXT_LEN = 64

# Output line patterns
# gobuster <3.6 printed "/admin (Status: 301) ..."; v3.6+ dropped the leading
# slash ("admin (Status: 301) ..."). Accept both — slash optional.
_DIR_LINE_RE = re.compile(
    r"^(?P<path>/?\S+)\s+\(Status:\s*(?P<status>\d+)\)\s*\[Size:\s*(?P<size>\d+)\]"
)
_DNS_LINE_RE = re.compile(r"^Found:\s+(?P<name>\S+)\s*$")
_VHOST_LINE_RE = re.compile(
    r"^Found:\s+(?P<name>\S+)\s+Status:\s*(?P<status>\d+)(?:\s+\[Size:\s*(?P<size>\d+)\])?"
)


@dataclass(frozen=True)
class GobusterArgs:
    mode: Literal["dir", "dns", "vhost"]
    target: str
    wordlist: str
    extensions: str | None = None
    threads: int = 50
    cookie: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in _VALID_MODES:
            raise ValueError(
                f"invalid mode {self.mode!r}; must be one of {sorted(_VALID_MODES)}"
            )
        if not 1 <= self.threads <= 200:
            raise ValueError(f"threads out of range 1-200: {self.threads}")


class GobusterWrapper:
    name = "gobuster"

    def build_command(
        self, args: GobusterArgs, egress: str, proxy: ProxyConfig | None
    ) -> list[str]:
        if not isinstance(args.target, str):
            raise ValueError("target must be a string")

        if args.mode == "dns":
            # dns target is a bare hostname/IP; URL-shaped input would bypass
            # the proper URL validation path entirely.
            if "/" in args.target or "://" in args.target:
                raise ValueError(
                    f"dns target must be a bare hostname/IP, not a URL: {args.target!r}"
                )
            validate_target_address(args.target)
            target = args.target
        else:
            # dir / vhost: target is a URL.
            target = validate_http_url(args.target)
            host = urlparse(target).hostname or ""
            validate_target_address(host)

        validate_wordlist_path(args.wordlist)

        if args.extensions is not None and (
            len(args.extensions) > _MAX_EXT_LEN or not _EXT_RE.match(args.extensions)
        ):
            raise ValueError(f"invalid extensions {args.extensions!r}")

        cmd: list[str] = ["gobuster", args.mode]
        if args.mode == "dns":
            cmd.extend(["-d", target])
        else:
            cmd.extend(["-u", target])
        cmd.extend([
            "-w", args.wordlist,
            "-t", str(args.threads),
            "-q",
            "-o", "/dev/stdout",
        ])
        if args.mode == "dir" and args.extensions:
            cmd.extend(["-x", args.extensions])

        if args.cookie and args.mode != "dns":
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(
        self, raw_stdout: str, raw_stderr: str, *, mode: str = "dir"
    ) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        for line in raw_stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            if mode == "dir":
                m = _DIR_LINE_RE.match(line)
                if not m:
                    continue
                findings.append(Finding(
                    kind="http_endpoint",
                    data={
                        "path": m.group("path"),
                        "status": int(m.group("status")),
                        "size": int(m.group("size")),
                    },
                ))
            elif mode == "dns":
                m = _DNS_LINE_RE.match(line)
                if not m:
                    continue
                findings.append(Finding(
                    kind="subdomain",
                    data={"name": m.group("name")},
                ))
            elif mode == "vhost":
                m = _VHOST_LINE_RE.match(line)
                if not m:
                    continue
                size = m.group("size")
                findings.append(Finding(
                    kind="vhost",
                    data={
                        "name": m.group("name"),
                        "status": int(m.group("status")),
                        "size": int(size) if size else None,
                    },
                ))
        return findings
