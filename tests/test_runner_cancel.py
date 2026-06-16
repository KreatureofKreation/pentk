import asyncio
import json

from sqlalchemy import select

import pentk_runner.runner as runner_mod
from pentk_core.models import Engagement, Finding, Scan
from pentk_runner.runner import ScanRunner, SubscriberQueue, cancel_scan
from pentk_runner.tools.base import Finding as RunnerFinding


def _make_scan(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    s = Scan(engagement_id=e.id, tool="sleep", args_json="{}",
             command="sleep 30", egress="direct", status="queued")
    db_session.add(s)
    db_session.commit()
    return s


def test_cancel_kills_running_scan(db_session):
    scan = _make_scan(db_session)
    runner = ScanRunner(session_factory=lambda: db_session)

    async def scenario():
        task = asyncio.create_task(runner.run(
            scan_id=scan.id, cmd=["sleep", "30"], subscriber=SubscriberQueue()))
        await asyncio.sleep(0.5)            # let it spawn + register
        assert cancel_scan(scan.id) is True
        await asyncio.wait_for(task, timeout=10)

    asyncio.run(scenario())
    db_session.refresh(scan)
    assert scan.status == "cancelled"
    assert scan.finished_at is not None


def test_cancel_before_spawn_is_honoured(db_session):
    scan = _make_scan(db_session)
    runner = ScanRunner(session_factory=lambda: db_session)
    cancel_scan(scan.id)                    # flag it BEFORE run starts
    asyncio.run(asyncio.wait_for(
        runner.run(scan_id=scan.id, cmd=["sleep", "30"], subscriber=SubscriberQueue()),
        timeout=10))
    db_session.refresh(scan)
    assert scan.status == "cancelled"


def test_partial_findings_kept_on_cancel(db_session):
    scan = _make_scan(db_session)

    class FakeWrapper:
        name = "fake"
        def build_command(self, args, egress, proxy):
            return ["sh", "-c", "echo partial; sleep 30"]
        def parse_output(self, raw_stdout, raw_stderr, *, _args=None):
            if "partial" in raw_stdout:
                return [RunnerFinding(kind="web_finding", data={"message": "seen"})]
            return []

    runner = ScanRunner(session_factory=lambda: db_session)

    async def scenario():
        task = asyncio.create_task(runner.run(
            scan_id=scan.id, cmd=["sh", "-c", "echo partial; sleep 30"],
            subscriber=SubscriberQueue(), wrapper=FakeWrapper(), wrapper_args=None))
        await asyncio.sleep(0.5)
        cancel_scan(scan.id)
        await asyncio.wait_for(task, timeout=10)

    asyncio.run(scenario())
    db_session.refresh(scan)
    assert scan.status == "cancelled"
    rows = db_session.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
    assert len(rows) == 1
    assert rows[0].kind == "web_finding"


def test_registry_clean_after_run(db_session):
    scan = _make_scan(db_session)
    runner = ScanRunner(session_factory=lambda: db_session)
    asyncio.run(runner.run(scan_id=scan.id, cmd=["echo", "hi"], subscriber=SubscriberQueue()))
    assert scan.id not in runner_mod._RUNNING
    assert scan.id not in runner_mod._CANCELLED
