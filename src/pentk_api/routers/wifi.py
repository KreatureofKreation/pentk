"""WiFi scan import: ingest an airodump-ng CSV as findings."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from pentk_api.deps import get_session
from pentk_api.schemas import WifiImportIn, WifiImportOut
from pentk_core.db import utcnow
from pentk_core.models import Engagement, Finding, Scan
from pentk_runner.wifi import parse_airodump_csv

router = APIRouter()


@router.post("/engagements/{eid}/wifi-import", response_model=WifiImportOut)
def wifi_import(eid: int, body: WifiImportIn,
                session: Session = Depends(get_session)) -> WifiImportOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    findings = parse_airodump_csv(body.csv)
    now = utcnow()
    scan = Scan(
        engagement_id=eid, host_id=None, tool="wifi-import",
        args_json="{}", command="(imported airodump CSV)", egress="direct",
        status="done", started_at=now, finished_at=now,
    )
    session.add(scan)
    session.flush()  # assign scan.id
    ap = cl = 0
    for f in findings:
        session.add(Finding(scan_id=scan.id, kind=f.kind, data_json=json.dumps(f.data)))
        if f.kind == "wifi_ap":
            ap += 1
        elif f.kind == "wifi_client":
            cl += 1
    session.commit()
    return WifiImportOut(scan_id=scan.id, ap_count=ap, client_count=cl)
