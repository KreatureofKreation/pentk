"""sqlmap wrapper - automated SQL-injection detection, enumeration, and
(optional) data extraction. ADVERSARIAL: actively attacks the target.

Baseline is non-interactive (--batch) and deterministic (--flush-session):
fingerprint the DBMS, list databases/tables. When dump=True, also extract
table rows (--dump); findings record only a SUMMARY (db.table -> N rows) -
the raw rows stay in the scan stdout log, never copied into findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.config import _resolve_home
from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_CTRL = "\x00\n\r"
# Like the shared URL guard, but ALLOWS '&' - sqlmap GET targets carry multi-param
# query strings (?id=1&Submit=Submit). '&' is a shell metachar but harmless here:
# the URL is passed as a single argv element (subprocess list, never a shell).
_URL_BLOCKED = "\x00\n\r\t ;|`$<>\"'\\"


def _validate_sql_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("sqlmap target_url must be a string")
    if any(c in url for c in _URL_BLOCKED):
        raise ValueError(f"sqlmap target_url contains blocked character: {url!r}")
    scheme = urlparse(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"sqlmap target_url scheme must be http/https: {url!r}")
    return url
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_PARAM_RE = re.compile(r"^Parameter:\s*(?P<name>.+?)\s*\((?P<place>[^)]+)\)\s*$")
_TYPE_RE = re.compile(r"^Type:\s*(?P<t>.+?)\s*$")
_DBMS_RE = re.compile(r"^back-end DBMS:\s*(?P<dbms>.+?)\s*$")
_DBS_HDR_RE = re.compile(r"^available databases\s*\[\d+\]:\s*$")
_STAR_RE = re.compile(r"^\[\*\]\s*(?P<name>.+?)\s*$")
_DB_RE = re.compile(r"^Database:\s*(?P<db>.+?)\s*$")
_TBL_RE = re.compile(r"^Table:\s*(?P<tbl>.+?)\s*$")
_ENTRIES_RE = re.compile(r"^\[(?P<n>\d+)\s+entr(?:y|ies)\]\s*$")


def _clean(label: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"sqlmap {label} must be a string")
    if any(c in value for c in _CTRL):
        raise ValueError(f"sqlmap {label} contains control characters")
    return value


@dataclass(frozen=True)
class SqlmapArgs:
    target_url: str
    data: str | None = None
    cookie: str | None = None
    dump: bool = False


class SqlmapWrapper:
    name = "sqlmap"

    def build_command(self, args: SqlmapArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = _validate_sql_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        out_dir = _resolve_home() / "sqlmap"
        cmd: list[str] = [
            "sqlmap", "-u", url,
            "--batch", "--flush-session",
            "--output-dir", str(out_dir),
            "--banner", "--current-user", "--current-db", "--dbs", "--tables",
        ]
        if args.data is not None:
            cmd += ["--data", _clean("data", args.data)]
        if args.cookie is not None:
            cmd += ["--cookie", _clean("cookie", args.cookie)]
        if args.dump:
            cmd += ["--dump"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        params: list[dict] = []
        cur: dict | None = None
        dbms: str | None = None
        dbs: list[str] = []
        in_dbs = False
        dumped: list[str] = []
        cur_db: str | None = None
        cur_tbl: str | None = None
        for raw in raw_stdout.splitlines():
            line = _ANSI_RE.sub("", raw).strip()
            m = _PARAM_RE.match(line)
            if m:
                cur = {"param": m.group("name"), "place": m.group("place"), "types": []}
                params.append(cur)
                in_dbs = False
                continue
            m = _TYPE_RE.match(line)
            if m and cur is not None:
                cur["types"].append(m.group("t"))
                continue
            m = _DBMS_RE.match(line)
            if m:
                dbms = m.group("dbms")
                in_dbs = False
                continue
            if _DBS_HDR_RE.match(line):
                in_dbs = True
                continue
            if in_dbs:
                sm = _STAR_RE.match(line)
                if sm:
                    dbs.append(sm.group("name"))
                    continue
                if line:
                    in_dbs = False  # fall through; non-[*] line ends the list
            m = _DB_RE.match(line)
            if m:
                cur_db = m.group("db")
                cur_tbl = None
                continue
            m = _TBL_RE.match(line)
            if m:
                cur_tbl = m.group("tbl")
                continue
            m = _ENTRIES_RE.match(line)
            if m and cur_db and cur_tbl:
                dumped.append(f"{cur_db}.{cur_tbl} ({m.group('n')} rows)")
                continue
        if not params:
            return []
        return [
            Finding(kind="sql_injection", data={
                "param": p["param"], "place": p["place"], "types": p["types"],
                "dbms": dbms, "dbs": dbs, "dumped": dumped,
            })
            for p in params
        ]
