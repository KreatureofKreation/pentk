"""InternetDB wrapper - free Shodan host intel (no API key).

Queries Shodan's free InternetDB endpoint (https://internetdb.shodan.io/<ip>)
for what Shodan already knows about a PUBLIC IP: open ports, hostnames, CPEs,
tags, and known CVEs. Passive - we query Shodan's cache, never the target.
Public IPs only; private/lab IPs return a 404 'detail' body (no findings).

No dedicated binary: shells out to curl (already in the image and in
NATIVE_SOCKS_TOOLS, so apply_egress gives us Tor for free on privado).
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding

_ENDPOINT = "https://internetdb.shodan.io"


@dataclass(frozen=True)
class InternetdbArgs:
    ip: str


class InternetdbWrapper:
    name = "internetdb"

    def build_command(self, args: InternetdbArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        if not isinstance(args.ip, str):
            raise ValueError("internetdb ip must be a string")
        raw = args.ip.strip()
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError as e:
            raise ValueError(f"internetdb requires a valid IP address: {args.ip!r}") from e
        if not parsed.is_global:
            raise ValueError(
                "InternetDB only indexes public IPs - lab/private targets return nothing."
            )
        ip = str(parsed)  # canonical form
        # curl is in NATIVE_SOCKS_TOOLS -> apply_egress injects --socks5-hostname on privado.
        cmd: list[str] = ["curl", "-s", "-m", "20", f"{_ENDPOINT}/{ip}"]
        return apply_egress(cmd, egress, proxy)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        body = raw_stdout.strip()
        if not body:
            return []
        try:
            o = json.loads(body)
        except json.JSONDecodeError:
            return []
        if not isinstance(o, dict) or "detail" in o:
            # 404 body: {"detail": "No information available for that IP."}
            return []
        ip = o.get("ip")
        findings: list[Finding] = []
        for port in o.get("ports", []) or []:
            if isinstance(port, int):
                findings.append(Finding(
                    kind="open_port",
                    data={"port": port, "protocol": "tcp", "service_name": "", "source": "shodan"},
                    host_address=ip,
                ))
        for cve in o.get("vulns", []) or []:
            if isinstance(cve, str):
                findings.append(Finding(
                    kind="vulnerability",
                    data={"name": cve, "severity": "unknown", "matched_at": ip, "source": "shodan"},
                    host_address=ip,
                ))
        for name in o.get("hostnames", []) or []:
            if isinstance(name, str):
                findings.append(Finding(kind="subdomain", data={"name": name}))
        for cpe in o.get("cpes", []) or []:
            if isinstance(cpe, str):
                findings.append(Finding(kind="web_technology", data={"plugin": cpe, "source": "shodan"}))
        tags = [t for t in (o.get("tags", []) or []) if isinstance(t, str)]
        if tags:
            findings.append(Finding(
                kind="web_finding",
                data={"message": "Shodan tags: " + ", ".join(tags)},
            ))
        return findings
