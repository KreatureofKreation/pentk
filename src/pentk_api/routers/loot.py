import json

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import LootIn, LootOut
from pentk_core.models import Engagement, Loot

router = APIRouter()


def _to_out(l: Loot) -> LootOut:
    return LootOut(
        id=l.id, engagement_id=l.engagement_id, host_id=l.host_id,
        kind=l.kind, label=l.label,
        data=json.loads(l.data_json) if l.data_json else None,
        file_path=l.file_path, created_at=l.created_at,
    )


@router.post("/engagements/{eid}/loot", response_model=LootOut, status_code=status.HTTP_201_CREATED)
def create_loot(eid: int, body: LootIn, session: Session = Depends(get_session)) -> LootOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    l = Loot(
        engagement_id=eid,
        host_id=body.host_id,
        kind=body.kind,
        label=body.label,
        data_json=json.dumps(body.data) if body.data is not None else None,
    )
    session.add(l)
    session.commit()
    session.refresh(l)
    return _to_out(l)


@router.get("/engagements/{eid}/loot", response_model=list[LootOut])
def list_loot(eid: int, session: Session = Depends(get_session)) -> list[LootOut]:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"engagement {eid} not found")
    rows = session.scalars(
        select(Loot).where(Loot.engagement_id == eid).order_by(Loot.created_at.desc())
    ).all()
    return [_to_out(l) for l in rows]


@router.delete("/engagements/{eid}/loot/{lid}", status_code=status.HTTP_204_NO_CONTENT)
def delete_loot(eid: int, lid: int, session: Session = Depends(get_session)) -> Response:
    l = session.get(Loot, lid)
    if l is None or l.engagement_id != eid:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "loot not found")
    session.delete(l)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
