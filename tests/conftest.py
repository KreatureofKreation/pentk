"""Shared fixtures."""
from __future__ import annotations

import pytest

from pentk_core.db import Base, make_engine, make_session


@pytest.fixture
def tmp_home(tmp_path, monkeypatch):
    """PENTK_HOME pointed at a tmp dir for the duration of the test."""
    monkeypatch.setenv("PENTK_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def db_session(tmp_home):
    """In-memory SQLite session bound to a fresh schema."""
    engine = make_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = make_session(engine)
    with Session() as s:
        yield s
