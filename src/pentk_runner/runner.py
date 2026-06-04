"""Subprocess runner: spawns the tool, streams stdout/stderr to DB and to a queue."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable

from sqlalchemy.orm import Session

from pentk_core.db import utcnow
from pentk_core.models import Scan, ScanOutput


@dataclass
class OutputLine:
    stream: str           # "stdout" | "stderr" | "system"
    chunk: str
    is_done: bool = False


class SubscriberQueue:
    """Thin wrapper around asyncio.Queue with a sync drain for tests."""

    def __init__(self) -> None:
        self._q: asyncio.Queue[OutputLine] = asyncio.Queue()

    async def put(self, line: OutputLine) -> None:
        await self._q.put(line)

    async def get(self) -> OutputLine:
        return await self._q.get()

    def drain_nowait(self) -> list[OutputLine]:
        out: list[OutputLine] = []
        while not self._q.empty():
            out.append(self._q.get_nowait())
        return out


class ScanRunner:
    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    async def run(
        self,
        *,
        scan_id: int,
        cmd: list[str],
        subscriber: SubscriberQueue | None = None,
        wrapper=None,
        wrapper_args=None,
    ) -> None:
        sub = subscriber or SubscriberQueue()
        session = self._session_factory()

        scan = session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "running"
        scan.started_at = utcnow()
        session.commit()

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError, OSError) as e:
            scan.status = "error"
            scan.exit_code = -1
            scan.finished_at = utcnow()
            session.add(ScanOutput(scan_id=scan.id, stream="stderr", chunk=str(e), ts=utcnow()))
            session.commit()
            await sub.put(OutputLine(stream="system", chunk=f"failed to start: {e}", is_done=True))
            return

        stdout_buf: list[str] = []
        stderr_buf: list[str] = []

        async def pump(stream_name: str, reader: asyncio.StreamReader, buf: list[str]) -> None:
            while True:
                raw = await reader.readline()
                if not raw:
                    return
                text = raw.decode("utf-8", errors="replace").rstrip("\n")
                buf.append(text)
                session.add(ScanOutput(scan_id=scan.id, stream=stream_name, chunk=text, ts=utcnow()))
                session.commit()
                await sub.put(OutputLine(stream=stream_name, chunk=text))

        await asyncio.gather(
            pump("stdout", proc.stdout, stdout_buf),
            pump("stderr", proc.stderr, stderr_buf),
        )
        rc = await proc.wait()
        scan.exit_code = rc
        # Some scanners (e.g. dalfox) exit non-zero to signal "findings present",
        # not failure. A wrapper may declare which exit codes count as success.
        ok_codes = getattr(wrapper, "ok_exit_codes", (0,))
        scan.status = "done" if rc in ok_codes else "error"
        scan.finished_at = utcnow()
        session.commit()

        # Plan 3 addition: invoke wrapper.parse_output and persist Finding rows.
        if wrapper is not None:
            full_stdout = "\n".join(stdout_buf)
            full_stderr = "\n".join(stderr_buf)
            try:
                # parse_output may or may not accept _args kwarg depending on wrapper.
                try:
                    findings = wrapper.parse_output(full_stdout, full_stderr, _args=wrapper_args)
                except TypeError:
                    findings = wrapper.parse_output(full_stdout, full_stderr)
            except Exception:
                findings = []
            from pentk_core.models import Finding as DbFinding  # local import — avoids cycle
            import json as _json
            for f in findings:
                session.add(DbFinding(
                    scan_id=scan.id,
                    kind=f.kind,
                    data_json=_json.dumps(f.data),
                ))
            if findings:
                session.commit()

        await sub.put(OutputLine(stream="system", chunk=f"exit {rc}", is_done=True))
