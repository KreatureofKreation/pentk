"""Shared URL prefilter used by every wrapper that takes an HTTP target URL.

Runs BEFORE urlparse and BEFORE any host-level validation. Catches
shell-meta / control chars and rejects non-http(s) schemes - the things
that wouldn't be caught by validate_target_address (which only sees the
hostname, never the URL as a whole)."""
from __future__ import annotations

from urllib.parse import urlparse

URL_BLOCKED_CHARS = "\x00\n\r\t ;&|`$<>\"'\\"
ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


def validate_http_url(url: str) -> str:
    """Validate that `url` is safe to pass through argv to a tool that
    will write it into log lines and HTTP request paths."""
    if not isinstance(url, str):
        raise ValueError(f"url must be a string, got {type(url).__name__}")
    if any(c in url for c in URL_BLOCKED_CHARS):
        raise ValueError(f"url contains blocked character: {url!r}")
    scheme = urlparse(url).scheme.lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise ValueError(f"url scheme must be http or https, got {scheme!r}: {url!r}")
    return url
