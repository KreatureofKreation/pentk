from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import EngagementIn, EngagementOut
from pentk_core.models import Engagement

router = APIRouter()


def _to_out(e: Engagement) -> EngagementOut:
    return EngagementOut(
        id=e.id, name=e.name, notes=e.notes,
        created_at=e.created_at, updated_at=e.updated_at,
    )


@router.post("/engagements", response_model=EngagementOut, status_code=status.HTTP_201_CREATED)
def create_engagement(body: EngagementIn, session: Session = Depends(get_session)) -> EngagementOut:
    e = Engagement(name=body.name, notes=body.notes)
    session.add(e)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"engagement name {body.name!r} already exists")
    session.refresh(e)
    return _to_out(e)


@router.get("/engagements", response_model=list[EngagementOut])
def list_engagements(session: Session = Depends(get_session)) -> list[EngagementOut]:
    rows = session.scalars(select(Engagement).order_by(Engagement.created_at.desc())).all()
    return [_to_out(e) for e in rows]


@router.get("/engagements/{eid}", response_model=EngagementOut)
def get_engagement(eid: int, session: Session = Depends(get_session)) -> EngagementOut:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    return _to_out(e)


@router.delete("/engagements/{eid}", status_code=status.HTTP_204_NO_CONTENT)
def delete_engagement(eid: int, session: Session = Depends(get_session)) -> Response:
    e = session.get(Engagement, eid)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    session.delete(e)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
