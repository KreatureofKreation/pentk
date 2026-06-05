"""Input validators. Every user-supplied value MUST pass through here before
reaching subprocess or filesystem operations."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from pentk_core.config import _resolve_home


class InvalidInputError(ValueError):
    """Raised when user input fails validation. Always safe to surface to user."""


# A target is one of:
#   - bare IPv4 address
#   - IPv4 with /CIDR suffix
#   - hostname (RFC 1123, may contain dots and hyphens)
# No spaces, shell metacharacters, control chars, traversal.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.(?!-)[A-Za-z0-9-]{1,63})*$"
)
_IPV4_CIDR_RE = re.compile(r"^/(?:[0-9]|[12][0-9]|3[0-2])$")
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_RFC1918 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]
_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")


def _is_lab_ip(ip: ipaddress.IPv4Address) -> bool:
    """Lab = RFC1918 ∪ loopback ∪ Tailscale CGNAT. Excludes documentation
    ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) that Python's
    is_private flag would accept."""
    return any(ip in n for n in _RFC1918) or ip in _LOOPBACK or ip in _TAILSCALE_CGNAT


def validate_target_address(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidInputError("target must be a string")
    v = value.strip()
    if not v or v != value or any(c in v for c in "\x00\n\r\t ;&|`$<>\"'\\"):
        raise InvalidInputError(f"target contains invalid characters: {value!r}")
    if ".." in v or v.startswith("/"):
        raise InvalidInputError(f"target looks like a path: {value!r}")

    # Try IPv4 first (with optional CIDR)
    if "/" in v:
        ip_part, cidr_part = v.split("/", 1)
        if not _IPV4_CIDR_RE.match("/" + cidr_part):
            raise InvalidInputError(f"invalid CIDR: {value!r}")
        try:
            ipaddress.IPv4Address(ip_part)
            return v
        except ValueError as e:
            raise InvalidInputError(f"invalid IPv4 in CIDR: {value!r}") from e

    try:
        ipaddress.IPv4Address(v)
        return v
    except ValueError:
        pass

    if _HOSTNAME_RE.match(v) and not all(label.isdigit() for label in v.split(".")):
        return v

    raise InvalidInputError(f"target is neither valid IPv4/CIDR nor hostname: {value!r}")


def is_lab_address(value: str) -> bool:
    """True if value is RFC1918, loopback, or Tailscale CGNAT. Hostnames return False."""
    try:
        validate_target_address(value)
    except InvalidInputError:
        return False
    # Strip CIDR for classification
    ip_str = value.split("/", 1)[0]
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return _is_lab_ip(ip)


def validate_lhost(value: str) -> str:
    """lhost (reverse-shell callback) MUST be RFC1918, loopback, or Tailscale CGNAT.
    Refuses public IPs to avoid accidental real-world callback."""
    if not isinstance(value, str):
        raise InvalidInputError("lhost must be a string")
    v = value.strip()
    if v != value or any(c in v for c in "\x00\n\r\t ;&|`$<>\"'\\"):
        raise InvalidInputError(f"lhost contains invalid characters: {value!r}")
    try:
        ip = ipaddress.IPv4Address(v)
    except ValueError as e:
        raise InvalidInputError(f"lhost must be an IPv4 address: {value!r}") from e
    if not _is_lab_ip(ip):
        raise InvalidInputError(
            f"lhost {value!r} is public; refusing to build a payload that calls home from a real-world IP"
        )
    return v


def validate_port(value: int | str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError) as e:
        raise InvalidInputError(f"port must be an integer: {value!r}") from e
    if not 1 <= n <= 65535:
        raise InvalidInputError(f"port out of range 1-65535: {n}")
    return n


def validate_cookie(value: str) -> str:
    """HTTP Cookie header value. Passed as a single argv element, so the only
    real risk is header/log injection via CR/LF (or NUL)."""
    if not isinstance(value, str):
        raise InvalidInputError("cookie must be a string")
    if any(c in value for c in "\x00\n\r"):
        raise InvalidInputError(f"cookie contains control characters: {value!r}")
    return value


_WORDLIST_ROOTS = [
    Path("/usr/share/wordlists"),
    # Kali's seclists package installs here (apt install seclists).
    Path("/usr/share/seclists"),
    # seclists installed via snap (snap install seclists) mounts here.
    # Pen-test wordlists from PortSwigger / projectdiscovery curated lists.
    Path("/snap/seclists/current"),
]


def validate_wordlist_path(value: str) -> Path:
    """Wordlist must exist and resolve under PENTK_HOME/wordlists, /usr/share/wordlists,
    /usr/share/seclists, or the seclists snap root."""
    if not isinstance(value, str) or not value:
        raise InvalidInputError("wordlist path must be a non-empty string")
    p = Path(value).expanduser().resolve()
    if not p.exists() or not p.is_file():
        raise InvalidInputError(f"wordlist not found: {value!r}")
    home = _resolve_home().resolve()
    allowed_roots = [home / "wordlists", *_WORDLIST_ROOTS]
    if not any(_is_under(p, root) for root in allowed_roots):
        raise InvalidInputError(
            f"wordlist {value!r} is outside allowed roots {[str(r) for r in allowed_roots]}"
        )
    return p


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False
