"""Scan jobs: background asyncio scans with a live per-subscriber event feed.
Last updated: 2026-12-31 19:18

What it is for:
    Runs one validated ScanPlan as a background asyncio task on uvicorn's own
    loop and turns its execution into a live event feed for the SPA:
    progress, per-probe findings published as they complete (finer-grained
    than the GUI's post-run batch), status changes, and a final done event.
    A _LiveModule wrapper captures each probe's findings and timing without
    touching ScanRunner or the modules themselves.

Flow:
    JobManager.start(plan) -> ScanJob (status "running"). The job's task runs
    ScanRunner over _LiveModule-wrapped modules; when it returns, history is
    recorded best-effort before the done event is published — so done implies
    history_id is set, and cancelled (partial) scans are recorded too,
    mirroring the GUI's unconditional post-run record. Stop is cooperative:
    ctx.cancel() makes the runner return a partial report and the job end
    "cancelled". JobManager bounds active jobs (max_concurrent) and keeps the
    newest `retention` finished ones.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any

from stegolinopy.core.models import Finding, ScanContext, ScanReport, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.engine import ScanRunner
from stegolinopy.history import HistoryStore

logger = logging.getLogger(__name__)

#: Bound per subscriber queue: a slow client loses events (its seq gap says
#: so) instead of the producer ever blocking; REST stays the authoritative
#: fallback.
SUBSCRIBER_QUEUE = 256


@dataclass(slots=True)
class ScanPlan:
    """One validated scan request: user inputs plus the parsed execution plan."""

    spec: str
    ports: list[str] | None
    timeout: float
    concurrency: int
    modules: list[ScanModule]
    targets: list[Target]


def finding_summary(finding: Finding) -> dict[str, Any]:
    """The live-feed view of a finding: Finding.to_json() minus the capture.

    Captures are served on demand (GET .../findings/{index}); streaming
    capture hex for every finding would bloat the WS feed. The self-test
    result reuses this shape, so the SPA renders both with one table.
    """
    layer = finding.osi_layer()
    return {
        "module": finding.module,
        "target": {"host": finding.target.host, "port": finding.target.port},
        "severity": finding.severity,
        "summary": finding.summary,
        "key": finding.key,
        "data": finding.data,
        "frames": [{"direction": dirn, "size": size} for dirn, size in finding.frames],
        "osi_layer": layer.number if layer else None,
    }


class ScanJob:
    """One scan job: its state, findings, and event feed."""

    def __init__(self, plan: ScanPlan) -> None:
        self.id = uuid.uuid4().hex
        self.plan = plan
        self.status = "running"
        self.ctx = ScanContext(timeout=plan.timeout)
        self.findings: list[Finding] = []
        self.probe_timing: dict[tuple[str, str], float] = {}
        self.progress: dict[str, Any] = {"done": 0, "total": 0, "elapsed": 0.0}
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.history_id: int | None = None
        self.error: str | None = None
        self.report: ScanReport | None = None
        self.seq = 0
        self._subscribers: list[asyncio.Queue[dict[str, Any]]] = []
        self._task: asyncio.Task[None] | None = None

    @property
    def is_active(self) -> bool:
        """True while the job still runs or is winding down."""
        return self.status in ("running", "cancelling")

    def cancel(self) -> None:
        """Cooperative stop; idempotent, so POST /cancel is safe to repeat."""
        if not self.is_active:
            return
        if self.status == "running":
            self.status = "cancelling"
            self._publish({"type": "status", "status": "cancelling"})
        self.ctx.cancel()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """A fresh bounded queue that receives this job's events from now on."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=SUBSCRIBER_QUEUE)
        self._subscribers.append(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with contextlib.suppress(ValueError):
            self._subscribers.remove(queue)

    def record_probe(
        self, module: str, target: Target, duration: float, findings: list[Finding]
    ) -> None:
        """Called by _LiveModule after every probe: timing plus live findings."""
        self.probe_timing[(module, str(target))] = duration
        for finding in findings:
            self.findings.append(finding)
            self._publish(
                {
                    "type": "finding",
                    "finding": finding_summary(finding),
                    "duration": duration,
                }
            )

    def on_progress(self, done: int, total: int, elapsed: float) -> None:
        """The runner's throttled progress callback."""
        self.progress = {"done": done, "total": total, "elapsed": elapsed}
        self._publish(
            {"type": "progress", "done": done, "total": total, "elapsed": elapsed}
        )

    def _publish(self, event: dict[str, Any]) -> None:
        """Stamp one event with its monotonic seq and fan it out, dropping on full."""
        self.seq += 1
        event["seq"] = self.seq
        for queue in self._subscribers:
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.debug("job %s: subscriber queue full, event dropped", self.id)

    def to_dict(self) -> dict[str, Any]:
        """The REST view of this job — what the list and detail endpoints return."""
        return {
            "id": self.id,
            "status": self.status,
            "spec": self.plan.spec,
            "ports": self.plan.ports,
            "timeout": self.plan.timeout,
            "concurrency": self.plan.concurrency,
            "modules": [m.name for m in self.plan.modules],
            "n_targets": len(self.plan.targets),
            "n_findings": len(self.findings),
            "progress": dict(self.progress),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "history_id": self.history_id,
            "error": self.error,
        }

    def finding_summaries(self) -> list[dict[str, Any]]:
        """Findings plus per-probe duration — the findings-table source."""
        summaries: list[dict[str, Any]] = []
        for finding in self.findings:
            entry = finding_summary(finding)
            entry["duration_s"] = self.probe_timing.get(
                (finding.module, str(finding.target)), 0.0
            )
            summaries.append(entry)
        return summaries

    def snapshot_report(self) -> ScanReport:
        """A ScanReport of everything found so far — for mid-run exports."""
        targets: list[Target] = []
        seen: set[tuple[str, int | None]] = set()
        for finding in self.findings:
            key = (finding.target.host, finding.target.port)
            if key not in seen:
                seen.add(key)
                targets.append(finding.target)
        return ScanReport(targets=targets, findings=list(self.findings))


class _LiveModule(ScanModule):
    """Wraps a module to time every probe and publish its findings live."""

    def __init__(self, inner: ScanModule, job: ScanJob) -> None:
        self._inner = inner
        self._job = job
        # name and timeout_floor are plain attributes on ScanModule; forward
        # them so the runner's logging and timing floors stay identical.
        self.name = inner.name
        self.timeout_floor = inner.timeout_floor

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        started = time.monotonic()
        try:
            findings = await self._inner.run(target, ctx)
            return findings
        finally:
            self._job.record_probe(self.name, target, time.monotonic() - started, findings)


class JobManager:
    """Starts scan jobs, tracks them, bounds concurrency, and prunes history."""

    def __init__(self, *, max_concurrent: int = 4, retention: int = 8) -> None:
        self._max_concurrent = max_concurrent
        self._retention = retention
        self._jobs: dict[str, ScanJob] = {}

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    @property
    def active_count(self) -> int:
        return sum(1 for job in self._jobs.values() if job.is_active)

    def get(self, job_id: str) -> ScanJob | None:
        return self._jobs.get(job_id)

    def list_jobs(self) -> list[ScanJob]:
        """Jobs newest-first — the order the job list endpoint returns."""
        return list(reversed(list(self._jobs.values())))

    def start(self, plan: ScanPlan) -> ScanJob:
        """Create and launch a job as a background task on the running loop."""
        job = ScanJob(plan)
        self._jobs[job.id] = job
        job._task = asyncio.create_task(self._run(job))
        return job

    def delete(self, job: ScanJob) -> None:
        """Forget a job (a still-running task keeps winding down, detached)."""
        self._jobs.pop(job.id, None)

    async def shutdown(self) -> None:
        """Hard-stop every active job — called from the app's lifespan exit.

        ctx.cancel() first so cooperative modules wind down honestly, then
        task.cancel() so a misbehaving one cannot hang the shutdown; the
        gather absorbs whatever each task's exit path raises.
        """
        tasks: list[asyncio.Task[None]] = []
        for job in self._jobs.values():
            if not job.is_active:
                continue
            job.ctx.cancel()
            if job._task is not None and not job._task.done():
                tasks.append(job._task)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(self, job: ScanJob) -> None:
        wrapped = [_LiveModule(module, job) for module in job.plan.modules]
        runner = ScanRunner(
            wrapped, concurrency=job.plan.concurrency, on_progress=job.on_progress
        )
        try:
            report = await runner.run(job.plan.targets, ctx=job.ctx)
        except asyncio.CancelledError:
            # The task itself was cancelled (app shutdown), not a cooperative
            # ctx.cancel(): the job dies with the app, so no history record.
            job.status = "cancelled"
            job.finished_at = time.time()
            raise
        except Exception as exc:
            # The client gets the machine key, never the exception text;
            # the full error is logged server-side.
            logger.error("job %s failed: %s", job.id, exc, exc_info=True)
            job.status = "error"
            job.error = "web_scan_failed"
            job.finished_at = time.time()
            job._publish({"type": "error", "message": "web_scan_failed"})
            self._prune()
            return
        job.report = report
        try:
            job.history_id = await asyncio.to_thread(self._record, report, job.started_at)
        except asyncio.CancelledError:
            job.status = "cancelled"
            job.finished_at = time.time()
            raise
        except Exception:
            # History is a convenience, not a contract: a failed record must
            # not turn a finished scan into an error (the GUI degrades the
            # same way — gui.py's _record_history is best-effort too).
            logger.debug("job %s: history recording failed", job.id, exc_info=True)
        job.status = "cancelled" if job.ctx.cancelled else "done"
        job.finished_at = time.time()
        job._publish(
            {
                "type": "done",
                "status": job.status,
                "history_id": job.history_id,
                "n_findings": len(job.findings),
            }
        )
        self._prune()

    def _record(self, report: ScanReport, started_at: float) -> int:
        with HistoryStore() as store:
            return store.record(report, started_at=started_at)

    def _prune(self) -> None:
        """Keep the newest `retention` finished jobs; forget older ones."""
        finished = [job for job in self._jobs.values() if not job.is_active]
        excess = len(finished) - self._retention
        if excess > 0:
            for job in finished[:excess]:
                del self._jobs[job.id]
