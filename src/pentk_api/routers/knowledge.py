"""Knowledge / Learn endpoint — renders markdown explainers to safe HTML."""
from __future__ import annotations

import re
from pathlib import Path

import bleach
import markdown as md
from fastapi import APIRouter, HTTPException, status

from pentk_api.schemas import KnowledgeOut

router = APIRouter()

# resolve() once at import — used as the safety boundary for path-traversal checks
KNOWLEDGE_DIR = (
    Path(__file__).resolve().parent.parent.parent / "pentk_web" / "knowledge"
).resolve()

# Permits at most ONE "/" so flat slugs (nmap) and one-level nested slugs
# (services/port-22) both work. Path traversal is double-guarded by the
# Path.resolve().relative_to(KNOWLEDGE_DIR) check below.
KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}(/[a-z][a-z0-9_-]{0,63})?$")

ALLOWED_TAGS = [
    "h1", "h2", "h3", "h4", "p", "ul", "ol", "li", "strong", "em",
    "code", "pre", "blockquote", "a", "br", "hr",
]
ALLOWED_ATTRS = {"a": ["href", "title"]}


def _render(text: str) -> str:
    raw_html = md.markdown(text, extensions=["fenced_code", "tables"])
    return bleach.clean(
        raw_html,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRS,
        strip=True,
    )


def _title_from_md(text: str, default: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("# "):
            return s[2:].strip()
    return default


@router.get("/knowledge/{key:path}", response_model=KnowledgeOut)
def get_knowledge(key: str) -> KnowledgeOut:
    if not KEY_RE.match(key):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid key")
    candidate = (KNOWLEDGE_DIR / f"{key}.md").resolve()
    # defense-in-depth: ensure resolved path is still inside KNOWLEDGE_DIR.
    # use relative_to() rather than str.startswith() to avoid the
    # "/foo/knowledge" vs "/foo/knowledge-evil" prefix-match bug.
    try:
        candidate.relative_to(KNOWLEDGE_DIR)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid key")
    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"no knowledge entry for {key!r}"
        )
    text = candidate.read_text(encoding="utf-8")
    return KnowledgeOut(key=key, title=_title_from_md(text, key), html=_render(text))
