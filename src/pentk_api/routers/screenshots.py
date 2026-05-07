"""Screenshot upload + gallery endpoints.

Files land at ``$PENTK_HOME/screenshots/<engagement_id>/<uuid>.<ext>``. The
original client-supplied filename is discarded on upload — we always generate
our own UUID — to defend against path-traversal payloads (``../../etc/...``)
and overlong / control-char filenames.

Content type is sniffed from magic bytes, NOT trusted from the request header,
so a renamed ``evil.exe`` claiming ``image/png`` is rejected.
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentk_api.deps import get_config, get_session
from pentk_api.schemas import ScreenshotOut
from pentk_core.config import Config
from pentk_core.models import Engagement, Screenshot

router = APIRouter()

MAX_BYTES = 10 * 1024 * 1024  # 10 MB


def _sniff(data: bytes) -> Optional[str]:
    """Return the file extension for a known image type, else None.

    Magic-byte check (not content-type header) — prevents a renamed ``.exe``
    from sneaking past with a forged ``image/png`` content type.
    """
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    return None


def _to_out(s: Screenshot) -> ScreenshotOut:
    return ScreenshotOut(
        id=s.id,
        engagement_id=s.engagement_id,
        host_id=s.host_id,
        file_path=s.file_path,
        caption=s.caption,
        created_at=s.created_at,
    )


@router.post(
    "/engagements/{eid}/screenshots",
    response_model=ScreenshotOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_screenshot(
    eid: int,
    file: UploadFile = File(...),
    caption: Optional[str] = Form(None),
    host_id: Optional[int] = Form(None),
    session: Session = Depends(get_session),
    cfg: Config = Depends(get_config),
) -> ScreenshotOut:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")

    # Read up to MAX_BYTES + 1 so we can detect oversize without buffering arbitrarily.
    data = await file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            "file too large (max 10MB)",
        )
    ext = _sniff(data)
    if ext is None:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "file is not a supported image (PNG/JPG/WEBP)",
        )

    # Always generate our own filename — never trust file.filename from the client.
    target_dir = cfg.home / "screenshots" / str(eid)
    target_dir.mkdir(parents=True, exist_ok=True)
    name = f"{uuid.uuid4().hex}{ext}"
    target = target_dir / name
    target.write_bytes(data)

    rel = str(Path("screenshots") / str(eid) / name)
    s = Screenshot(engagement_id=eid, host_id=host_id, file_path=rel, caption=caption)
    session.add(s)
    session.commit()
    session.refresh(s)
    return _to_out(s)


@router.get("/engagements/{eid}/screenshots", response_model=list[ScreenshotOut])
def list_screenshots(eid: int, session: Session = Depends(get_session)) -> list[ScreenshotOut]:
    if session.get(Engagement, eid) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    rows = session.scalars(
        select(Screenshot)
        .where(Screenshot.engagement_id == eid)
        .order_by(Screenshot.created_at.desc())
    ).all()
    return [_to_out(s) for s in rows]


@router.get("/engagements/{eid}/screenshots/{sid}/raw")
def get_screenshot_raw(
    eid: int,
    sid: int,
    session: Session = Depends(get_session),
    cfg: Config = Depends(get_config),
) -> FileResponse:
    s = session.get(Screenshot, sid)
    if s is None or s.engagement_id != eid:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "screenshot not found")

    # Defence in depth: stored paths are server-generated, but we still verify
    # the resolved target sits under PENTK_HOME/screenshots before serving.
    root = (cfg.home / "screenshots").resolve()
    full = (cfg.home / s.file_path).resolve()
    try:
        full.relative_to(root)
    except ValueError:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "path escape")
    if not full.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "file missing")
    return FileResponse(str(full))
