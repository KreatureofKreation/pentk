import asyncio
import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from pentk_core.models import Engagement, Finding, Scan, ScanOutput
from pentk_runner.runner import ScanRunner, SubscriberQueue
from pentk_runner.tools.base import Finding as RunnerFinding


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


def test_runner_respects_wrapper_ok_exit_codes(db_session, queued_scan):
    """A wrapper can declare non-zero exit codes that still mean success
    (e.g. dalfox exits 1 when it finds XSS)."""

    class FakeWrapper:
        name = "fake"
        ok_exit_codes = (0, 1)
        def build_command(self, args, egress, proxy):
            return ["sh", "-c", "exit 1"]
        def parse_output(self, raw_stdout, raw_stderr):
            return []

    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(
        scan_id=queued_scan.id,
        cmd=["sh", "-c", "exit 1"],
        subscriber=SubscriberQueue(),
        wrapper=FakeWrapper(),
        wrapper_args=None,
    ))
    db_session.refresh(queued_scan)
    assert queued_scan.exit_code == 1
    assert queued_scan.status == "done"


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


def test_runner_persists_findings_from_parse_output(db_session, queued_scan):
    """When the runner is given a wrapper + args, it calls parse_output after
    the subprocess exits and persists each Finding to the finding table."""

    class FakeWrapper:
        name = "fake"
        def build_command(self, args, egress, proxy):
            return ["echo", "x"]
        def parse_output(self, raw_stdout, raw_stderr, *, _args=None):
            return [
                RunnerFinding(kind="open_port", data={"port": 22}),
                RunnerFinding(kind="open_port", data={"port": 80}),
            ]

    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(
        scan_id=queued_scan.id,
        cmd=["echo", "x"],
        subscriber=SubscriberQueue(),
        wrapper=FakeWrapper(),
        wrapper_args=None,
    ))

    rows = db_session.scalars(
        select(Finding).where(Finding.scan_id == queued_scan.id)
    ).all()
    assert len(rows) == 2
    kinds = {r.kind for r in rows}
    assert kinds == {"open_port"}
    ports = sorted(json.loads(r.data_json)["port"] for r in rows)
    assert ports == [22, 80]


def test_runner_skips_parse_output_when_no_wrapper(db_session, queued_scan):
    """Backward compat — runner.run can be called without wrapper kwargs."""
    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(
        scan_id=queued_scan.id,
        cmd=["echo", "x"],
        subscriber=SubscriberQueue(),
    ))
    rows = db_session.scalars(select(Finding).where(Finding.scan_id == queued_scan.id)).all()
    assert rows == []
