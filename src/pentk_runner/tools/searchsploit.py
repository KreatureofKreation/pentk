"""searchsploit wrapper - offline Exploit-DB search. Always direct (no network)."""
from __future__ import annotations

import json
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_BAD_CHARS = set("\x00\n\r\t;&|`$<>\"'\\")
_MAX_QUERY_LEN = 256


@dataclass(frozen=True)
class SearchsploitArgs:
    query: str


class SearchsploitWrapper:
    name = "searchsploit"

    def build_command(self, args: SearchsploitArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        q = args.query
        if not isinstance(q, str) or not q.strip():
            raise ValueError("searchsploit query must be a non-empty string")
        if len(q) > _MAX_QUERY_LEN:
            raise ValueError(f"searchsploit query too long (>{_MAX_QUERY_LEN})")
        if any(c in _BAD_CHARS for c in q):
            raise ValueError(f"searchsploit query contains invalid characters: {q!r}")
        # --json: machine output. -- terminates options so a query starting with
        # '-' can't be read as a flag. Always direct (offline DB, no egress).
        cmd = ["searchsploit", "--json", "--", *q.split()]
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        try:
            data = json.loads(raw_stdout)
        except json.JSONDecodeError:
            return []
        results = data.get("RESULTS_EXPLOIT")
        if not isinstance(results, list):
            return []
        findings: list[Finding] = []
        for e in results:
            if not isinstance(e, dict):
                continue
            findings.append(Finding(
                kind="exploit_ref",
                data={
                    "title": e.get("Title"),
                    "edb_id": e.get("EDB-ID"),
                    "path": e.get("Path"),
                },
            ))
        return findings
