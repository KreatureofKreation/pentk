"""Login helper endpoint: obtain a session cookie from creds."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from pentk_api.deps import get_proxy, get_session
from pentk_api.schemas import LoginIn, LoginOut
from pentk_core.models import Engagement
from pentk_core.proxy import ProxyConfig
from pentk_core.validators import InvalidInputError
from pentk_runner.login import do_login

router = APIRouter()


@router.post("/engagements/{eid}/login", response_model=LoginOut)
def engagement_login(
    eid: int,
    body: LoginIn,
    session: Session = Depends(get_session),
    proxy: ProxyConfig | None = Depends(get_proxy),
) -> LoginOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    try:
        res = do_login(
            login_url=body.login_url, username=body.username, password=body.password,
            username_field=body.username_field, password_field=body.password_field,
            csrf_field=body.csrf_field, extra=body.extra, proxy=proxy, egress=body.egress,
        )
    except (InvalidInputError, ValueError) as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    return LoginOut(ok=res.ok, cookie=res.cookie, status=res.status, error=res.error)
