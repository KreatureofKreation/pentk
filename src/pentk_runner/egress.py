"""Egress profile application. Single source of truth for how a command is
wrapped/transformed for direct vs proxied execution."""
from __future__ import annotations

from pentk_core.proxy import ProxyConfig

NATIVE_SOCKS_TOOLS: set[str] = {"ffuf", "gobuster", "curl", "wget"}


class EgressError(ValueError):
    pass


def supports_native_socks(tool: str) -> bool:
    return tool in NATIVE_SOCKS_TOOLS


def apply_egress(cmd: list[str], egress: str, proxy: ProxyConfig | None) -> list[str]:
    """Return a command list adjusted for `egress`.

    direct  -> unchanged
    privado -> for tools with native SOCKS support, inject the right flag.
               For others, prepend `proxychains4 -q`.
    """
    if not cmd:
        raise EgressError("cmd must be non-empty")
    if egress == "direct":
        return list(cmd)
    if egress == "privado":
        if proxy is None:
            raise EgressError("egress=privado requires a ProxyConfig")
        tool = cmd[0]
        if supports_native_socks(tool):
            return _inject_native_socks(cmd, proxy)
        return ["proxychains4", "-q", *cmd]
    raise EgressError(f"unknown egress: {egress!r}")


def _inject_native_socks(cmd: list[str], proxy: ProxyConfig) -> list[str]:
    tool = cmd[0]
    rest = cmd[1:]
    url = proxy.url()
    if tool == "ffuf":
        return [tool, "-x", url, *rest]
    if tool == "gobuster":
        # gobuster expects --proxy AFTER the mode subcommand (dir/dns/vhost)
        if not rest:
            raise EgressError("gobuster requires a mode (dir|dns|vhost)")
        mode = rest[0]
        return [tool, mode, "--proxy", url, *rest[1:]]
    if tool == "curl":
        return [tool, "--socks5-hostname", url.removeprefix("socks5://"), *rest]
    if tool == "wget":
        # wget uses env var; here we just prepend an env shim. Simplest: fall back to proxychains.
        return ["proxychains4", "-q", *cmd]
    raise EgressError(f"native SOCKS injection not implemented for tool {tool!r}")  # pragma: no cover
