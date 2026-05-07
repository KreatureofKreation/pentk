"""GET /api/lhost/suggest — returns Tailscale IPv4 if available, else null."""
from __future__ import annotations

import subprocess

from fastapi import APIRouter

from pentk_api.schemas import LhostSuggestOut
from pentk_core.validators import InvalidInputError, validate_lhost

router = APIRouter()


def _suggest() -> str | None:
    try:
        r = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True, text=True, timeout=2.0,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if r.returncode != 0:
        return None
    candidate = r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""
    if not candidate:
        return None
    try:
        validate_lhost(candidate)
    except InvalidInputError:
        return None
    return candidate


@router.get("/lhost/suggest", response_model=LhostSuggestOut)
def lhost_suggest() -> LhostSuggestOut:
    return LhostSuggestOut(lhost=_suggest())
