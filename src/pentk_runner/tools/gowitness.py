"""gowitness wrapper - headless-browser screenshot of a URL (visual triage).

Drives chromium (v3, chromedp driver) to screenshot a page. PNGs are written
under <PENTK_HOME>/screenshots/gowitness/<engagement_id>/ and served back to
the GUI as a thumbnail grid. Results (incl. the screenshot file name) are read
from gowitness's JSONL output on stdout.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse

from pentk_core.config import _resolve_home
from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools._url_guard import validate_http_url
from pentk_runner.tools.base import Finding

_CHROME = "/usr/bin/chromium"


@dataclass(frozen=True)
class GowitnessArgs:
    target_url: str
    engagement_id: int


class GowitnessWrapper:
    name = "gowitness"

    def build_command(self, args: GowitnessArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        url = validate_http_url(args.target_url)
        host = urlparse(url).hostname or ""
        validate_target_address(host)
        if not isinstance(args.engagement_id, int):
            raise ValueError("gowitness requires an integer engagement_id")
        out_dir = _resolve_home() / "screenshots" / "gowitness" / str(args.engagement_id)
        cmd: list[str] = [
            "gowitness", "scan", "single",
            "-u", url,
            "-s", str(out_dir),
            "--screenshot-format", "png",
            "--chrome-path", _CHROME,
            "--write-jsonl", "--write-jsonl-file", "/dev/stdout",
            "-q", "-T", "45",
        ]
        # Headless chrome can't be wrapped with proxychains; gowitness has a
        # native SOCKS5/HTTP proxy flag. Use it for privado, run direct otherwise.
        if egress == "privado":
            if proxy is None:
                raise ValueError("egress=privado requires a proxy")
            cmd += ["--chrome-proxy", proxy.url()]
        # Never proxychains-wrap (would break chrome); proxy handled natively above.
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw_stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(o, dict):
                continue
            fname = o.get("file_name")
            if not fname or o.get("failed"):
                continue
            if fname in seen:
                continue
            seen.add(fname)
            findings.append(Finding(
                kind="screenshot",
                data={
                    "url": o.get("final_url") or o.get("url"),
                    "file": fname,
                    "status": o.get("response_code"),
                    "title": o.get("title"),
                },
            ))
        return findings
