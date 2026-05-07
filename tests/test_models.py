import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from pentk_core.models import Engagement, Finding, Host, Loot, Scan, ScanOutput, Screenshot, Service


def test_create_engagement(db_session):
    e = Engagement(name="HTB-Lame", notes="easy box")
    db_session.add(e)
    db_session.commit()
    fetched = db_session.scalar(select(Engagement).where(Engagement.name == "HTB-Lame"))
    assert fetched is not None
    assert fetched.notes == "easy box"
    assert isinstance(fetched.created_at, datetime)


def test_engagement_name_unique(db_session):
    db_session.add(Engagement(name="dup"))
    db_session.commit()
    db_session.add(Engagement(name="dup"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_host_unique_per_engagement(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Host(engagement_id=e.id, address="10.0.0.1"))
    db_session.commit()
    db_session.add(Host(engagement_id=e.id, address="10.0.0.1"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_service_uniqueness(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    h = Host(engagement_id=e.id, address="10.0.0.1")
    db_session.add(h)
    db_session.commit()
    db_session.add(Service(host_id=h.id, port=22, protocol="tcp", state="open"))
    db_session.commit()
    db_session.add(Service(host_id=h.id, port=22, protocol="tcp", state="open"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_scan_status_check(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Scan(
        engagement_id=e.id, tool="nmap",
        args_json='{"target":"10.0.0.1"}',
        command="nmap 10.0.0.1",
        egress="privado",
        status="bogus",
    ))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_scan_output_cascade(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    s = Scan(
        engagement_id=e.id, tool="nmap",
        args_json='{}', command="nmap", egress="direct", status="queued",
    )
    db_session.add(s)
    db_session.commit()
    db_session.add(ScanOutput(scan_id=s.id, stream="stdout", chunk="hi", ts=datetime.now(timezone.utc)))
    db_session.commit()
    db_session.delete(s)
    db_session.commit()
    rows = db_session.scalars(select(ScanOutput)).all()
    assert rows == []


def test_finding_attached_to_scan(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    s = Scan(
        engagement_id=e.id, tool="nmap",
        args_json='{}', command="nmap", egress="direct", status="done",
    )
    db_session.add(s)
    db_session.commit()
    db_session.add(Finding(scan_id=s.id, kind="open_port", data_json='{"port":22}'))
    db_session.commit()
    f = db_session.scalars(select(Finding)).one()
    assert f.kind == "open_port"


def test_create_loot_cred(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    payload = {"username": "admin", "password": "P@ss!", "service": "ssh"}
    db_session.add(Loot(
        engagement_id=e.id, kind="cred", label="ssh-admin",
        data_json=json.dumps(payload),
    ))
    db_session.commit()
    row = db_session.scalars(select(Loot)).one()
    assert row.kind == "cred"
    assert json.loads(row.data_json)["username"] == "admin"


def test_loot_cascade_on_engagement_delete(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Loot(engagement_id=e.id, kind="note", data_json='{"text":"hi"}'))
    db_session.commit()
    db_session.delete(e)
    db_session.commit()
    assert db_session.scalars(select(Loot)).all() == []


def test_screenshot_create(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Screenshot(
        engagement_id=e.id,
        file_path=f"screenshots/e1/abc.png",
        caption="login page",
    ))
    db_session.commit()
    row = db_session.scalars(select(Screenshot)).one()
    assert row.file_path.endswith("abc.png")
    assert row.caption == "login page"


def test_screenshot_cascade_on_engagement_delete(db_session):
    e = Engagement(name="e1")
    db_session.add(e)
    db_session.commit()
    db_session.add(Screenshot(engagement_id=e.id, file_path="screenshots/e1/x.png"))
    db_session.commit()
    db_session.delete(e)
    db_session.commit()
    assert db_session.scalars(select(Screenshot)).all() == []
