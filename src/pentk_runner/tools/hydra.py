"""hydra wrapper - online login brute-forcer. ADVERSARIAL: actively attempts
logins against the target and CAN LOCK ACCOUNTS.

Services: ssh, ftp, http-get-form, http-post-form. Credentials come from a
single value (-l/-p) or a wordlist (-L/-P). Web-form services assemble hydra's
module-args string "<path>:<body>:F=<fail>" with an optional escaped Cookie
header (needed to brute authenticated pages like DVWA's Brute Force module).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal, Optional

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import (
    validate_port,
    validate_target_address,
    validate_wordlist_path,
)
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_SERVICES = {"ssh", "ftp", "http-get-form", "http-post-form"}
_FORM_SERVICES = {"http-get-form", "http-post-form"}
_CTRL = "\x00\n\r"
# http-form hits insert a "misc: <modstring>" field between host and login,
# which ssh/ftp hits don't have -> allow any text (non-greedy) between them.
_HIT_RE = re.compile(
    r"^\[(?P<port>\d+)\]\[(?P<svc>[\w-]+)\]\s+host:\s*(?P<host>\S+)"
    r".*?\blogin:\s*(?P<user>\S+)\s+password:\s*(?P<passwd>\S*)"
)


def _clean(label: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"hydra {label} must be a string")
    if any(c in value for c in _CTRL):
        raise ValueError(f"hydra {label} contains control characters")
    return value


@dataclass(frozen=True)
class HydraArgs:
    service: Literal["ssh", "ftp", "http-get-form", "http-post-form"]
    host: str
    port: Optional[int] = None
    username: Optional[str] = None
    userlist: Optional[str] = None
    password: Optional[str] = None
    passlist: Optional[str] = None
    form_path: Optional[str] = None
    form_body: Optional[str] = None
    form_fail: Optional[str] = None
    cookie: Optional[str] = None


class HydraWrapper:
    name = "hydra"

    def build_command(self, args: HydraArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if args.service not in _SERVICES:
            raise ValueError(f"hydra service must be one of {sorted(_SERVICES)}")
        validate_target_address(args.host)

        # exactly one user source and one password source
        if bool(args.username) == bool(args.userlist):
            raise ValueError("provide exactly one of username or userlist")
        if bool(args.password) == bool(args.passlist):
            raise ValueError("provide exactly one of password or passlist")

        auth: list[str] = []
        if args.username:
            auth += ["-l", _clean("username", args.username)]
        else:
            validate_wordlist_path(args.userlist)
            auth += ["-L", args.userlist]
        if args.password:
            auth += ["-p", _clean("password", args.password)]
        else:
            validate_wordlist_path(args.passlist)
            auth += ["-P", args.passlist]

        cmd: list[str] = ["hydra", *auth, "-t", "4", "-f", "-I"]
        if args.port is not None:
            cmd += ["-s", str(validate_port(args.port))]
        cmd += [args.host, args.service]

        if args.service in _FORM_SERVICES:
            for field in ("form_path", "form_body", "form_fail"):
                if not getattr(args, field):
                    raise ValueError(f"{args.service} requires {field}")
            path = _clean("form_path", args.form_path)
            body = _clean("form_body", args.form_body)
            fail = _clean("form_fail", args.form_fail)
            # hydra requires the condition (F=) to be the LAST module field;
            # optional headers (H=) must come before it, or hydra errors with
            # "no valid optional parameter type given: F".
            modstr = f"{path}:{body}"
            if args.cookie:
                # Escape the colon in "Cookie:" so hydra doesn't split the field.
                modstr += f":H=Cookie\\: {_clean('cookie', args.cookie)}"
            modstr += f":F={fail}"
            cmd += [modstr]

        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        seen: set[tuple] = set()
        for line in raw_stdout.splitlines():
            m = _HIT_RE.match(line.strip())
            if not m:
                continue
            key = (m.group("host"), m.group("svc"), m.group("user"), m.group("passwd"))
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                kind="credential",
                data={
                    "service": m.group("svc"),
                    "host": m.group("host"),
                    "port": int(m.group("port")),
                    "username": m.group("user"),
                    "password": m.group("passwd"),
                },
                host_address=m.group("host"),
            ))
        return findings
