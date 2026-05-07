from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import HostIn, HostOut
from pentk_core.models import Engagement, Host
from pentk_core.validators import InvalidInputError, validate_target_address

router = APIRouter()


def _to_out(h: Host) -> HostOut:
    return HostOut(
        id=h.id, engagement_id=h.engagement_id, address=h.address,
        hostname=h.hostname, os_guess=h.os_guess, notes=h.notes, created_at=h.created_at,
    )


@router.post("/engagements/{eid}/hosts", response_model=HostOut, status_code=status.HTTP_201_CREATED)
def create_host(eid: int, body: HostIn, session: Session = Depends(get_session)) -> HostOut:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    try:
        validate_target_address(body.address)
    except InvalidInputError as ex:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(ex))
    h = Host(
        engagement_id=eid, address=body.address,
        hostname=body.hostname, notes=body.notes,
    )
    session.add(h)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"host {body.address!r} already exists in this engagement")
    session.refresh(h)
    return _to_out(h)


@router.get("/engagements/{eid}/hosts", response_model=list[HostOut])
def list_hosts(eid: int, session: Session = Depends(get_session)) -> list[HostOut]:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    rows = session.scalars(
        select(Host).where(Host.engagement_id == eid).order_by(Host.created_at.desc())
    ).all()
    return [_to_out(h) for h in rows]
