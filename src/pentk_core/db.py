"""Database engine + session factory."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def make_engine(url_or_path: str | Path) -> Engine:
    """Create a SQLite engine. Accepts a SQLAlchemy URL or a filesystem path."""
    if isinstance(url_or_path, Path) or "://" not in str(url_or_path):
        url = f"sqlite+pysqlite:///{url_or_path}"
    else:
        url = str(url_or_path)
    engine = create_engine(url, echo=False, future=True)

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys = ON")
        cur.execute("PRAGMA journal_mode = WAL")
        cur.execute("PRAGMA synchronous = NORMAL")
        cur.close()

    return engine


def make_session(engine: Engine):
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
