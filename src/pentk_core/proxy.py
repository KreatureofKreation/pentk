"""Proxy URL construction with cred redaction for safe display/logging."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote


@dataclass(frozen=True)
class ProxyConfig:
    host: str
    port: int
    user: str | None
    password: str | None

    def url(self) -> str:
        if self.user and self.password:
            u = quote(self.user, safe="")
            p = quote(self.password, safe="")
            return f"socks5://{u}:{p}@{self.host}:{self.port}"
        return f"socks5://{self.host}:{self.port}"

    def url_redacted(self) -> str:
        if self.user and self.password:
            return f"socks5://***:***@{self.host}:{self.port}"
        return f"socks5://{self.host}:{self.port}"


# Matches socks5://user:pass@host:port (URL-encoded chars allowed in user/pass)
_SOCKS_CREDS_RE = re.compile(r"socks5://([^:@\s/]+):([^@\s/]+)@")


def redact_proxy_url(text: str) -> str:
    """Replace any socks5://user:pass@... with socks5://***:***@... in `text`."""
    return _SOCKS_CREDS_RE.sub("socks5://***:***@", text)
