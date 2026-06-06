"""lansweep wrapper - nmap -sn host discovery on a subnet/host (no port scan).

Discovery (ICMP/ARP/TCP-ping) can't traverse a SOCKS proxy and the LAN is local,
so egress is always direct. Non-root in the container = TCP/ICMP ping discovery
(no ARP); it finds most hosts.
"""
from __future__ import annotations

from dataclasses import dataclass

from pentk_core.proxy import ProxyConfig
from pentk_core.validators import validate_target_address
from pentk_runner.egress import apply_egress
from pentk_runner.tools.base import Finding


@dataclass(frozen=True)
class LansweepArgs:
    target: str


class LansweepWrapper:
    name = "lansweep"

    def build_command(self, args: LansweepArgs, egress: str, proxy: ProxyConfig | None) -> list[str]:
        validate_target_address(args.target)
        cmd = ["nmap", "-sn", "-oX", "-", args.target]
        return apply_egress(cmd, "direct", None)

    def parse_output(self, raw_stdout: str, raw_stderr: str) -> list[Finding]:
        if not raw_stdout.strip():
            return []
        try:
            from lxml import etree
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("lxml required for lansweep parsing") from e
        try:
            root = etree.fromstring(raw_stdout.encode("utf-8"))
        except etree.XMLSyntaxError:
            return []
        findings: list[Finding] = []
        for host_el in root.iter("host"):
            st = host_el.find("status")
            if st is None or st.get("state") != "up":
                continue
            ip_el = host_el.find("address[@addrtype='ipv4']")
            if ip_el is None:
                continue
            ip = ip_el.get("addr")
            mac_el = host_el.find("address[@addrtype='mac']")
            mac = mac_el.get("addr") if mac_el is not None else ""
            vendor = mac_el.get("vendor", "") if mac_el is not None else ""
            hn_el = host_el.find("hostnames/hostname")
            hostname = hn_el.get("name") if hn_el is not None else ""
            findings.append(Finding(kind="live_host", data={
                "ip": ip, "hostname": hostname or "", "mac": mac or "", "vendor": vendor or "",
            }, host_address=ip))
        return findings
