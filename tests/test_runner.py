import asyncio
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from pentk_core.models import Engagement, Scan, ScanOutput
from pentk_runner.runner import ScanRunner, SubscriberQueue


@pytest.fixture
def engagement_id(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    return e.id


@pytest.fixture
def queued_scan(db_session, engagement_id):
    s = Scan(
        engagement_id=engagement_id,
        tool="echo",
        args_json='{}',
        command='echo hi',
        egress="direct",
        status="queued",
    )
    db_session.add(s)
    db_session.commit()
    return s


def test_runner_executes_and_streams(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    sub = SubscriberQueue()
    asyncio.run(runner.run(scan_id=queued_scan.id, cmd=["echo", "hello"], subscriber=sub))

    db_session.refresh(queued_scan)
    assert queued_scan.status == "done"
    assert queued_scan.exit_code == 0

    rows = db_session.scalars(select(ScanOutput).where(ScanOutput.scan_id == queued_scan.id)).all()
    chunks = [r.chunk for r in rows]
    assert any("hello" in c for c in chunks)


def test_runner_marks_error_on_nonzero_exit(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(scan_id=queued_scan.id, cmd=["sh", "-c", "exit 42"], subscriber=SubscriberQueue()))
    db_session.refresh(queued_scan)
    assert queued_scan.status == "error"
    assert queued_scan.exit_code == 42


def test_runner_handles_missing_binary(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(
        scan_id=queued_scan.id,
        cmd=["this-binary-does-not-exist-xyzzy"],
        subscriber=SubscriberQueue(),
    ))
    db_session.refresh(queued_scan)
    assert queued_scan.status == "error"


def test_runner_publishes_to_subscriber(db_session, queued_scan):
    runner = ScanRunner(session_factory=lambda: db_session)
    sub = SubscriberQueue()
    asyncio.run(runner.run(scan_id=queued_scan.id, cmd=["echo", "from-runner"], subscriber=sub))
    drained = sub.drain_nowait()
    assert any("from-runner" in line.chunk for line in drained)
    # Final sentinel should be present
    assert any(line.is_done for line in drained)
