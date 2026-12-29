"""Scan REST and WebSocket routes: the command surface and the live event feed.
Last updated: 2026-12-29 21:22

What it is for:
    The command surface over the scan engine. POST /api/scans/validate is
    the dry-run behind the public-scan confirm dialog (target count plus
    the first public hosts, mirroring the GUI's _confirm_public_scan);
    POST /api/scans starts a job (201, or a keyed 409 at the concurrency
    ceiling); the remaining routes list, inspect findings, cancel, delete,
    and export jobs — the export renders the finished (or mid-run
    snapshot) report as json, csv, html, or pcap. Every failure leaves
    through the app's one error envelope, keyed for client-side
    translation. The WebSocket feed (/ws/scans/{id}) is the live
    counterpart: a snapshot on connect, then every event the job
    publishes until a terminal one — a finished job replays its terminal
    event, an unknown job is denied pre-accept with close 4404.

Flow:
    _build_plan() validates a ScanRequest in the GUI's order — target,
    timing bounds, module selection, policy — and expands it through
    parse_targets, mapping each engine error onto its i18n key. Job state
    lives in JobManager (jobs.py); the feed reads it through the job's
    subscriber queues.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, WebSocket

from stegolinopy.analysis.parser import Layer, hexdump, parse_bytes, parse_frames
from stegolinopy.core.models import (
    CONCURRENCY_MAX,
    CONCURRENCY_MIN,
    TIMEOUT_MAX,
    TIMEOUT_MIN,
)
from stegolinopy.core.module import ScanModule
from stegolinopy.engine import (
    RestrictionPolicy,
    ScanInputError,
    ScanPolicyError,
    is_private,
    parse_targets,
)
from stegolinopy.modules import default_registry
from stegolinopy.output.csvhtml import findings_to_csv, findings_to_html
from stegolinopy.output.pcap import findings_to_pcap
from stegolinopy.web.jobs import JobManager, ScanJob, ScanPlan
from stegolinopy.web.schemas import ScanRequest, error_detail

router = APIRouter(prefix="/api/scans", tags=["scans"])
ws_router = APIRouter(prefix="/ws/scans", tags=["scans"])


def _manager(request: Request) -> JobManager:
    manager: JobManager = request.app.state.jobs
    return manager


def _job_or_404(manager: JobManager, job_id: str) -> ScanJob:
    job = manager.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=error_detail("not_found"))
    return job


def _networks(
    items: list[str], field: str
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse CIDR strings into networks; a bad one is a keyed invalid_request 400."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in items:
        try:
            networks.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=error_detail("invalid_request", {"field": field, "reason": str(exc)}),
            ) from None
    return networks


def _build_plan(body: ScanRequest) -> ScanPlan:
    """Validate one ScanRequest and expand it into an executable plan.

    Check order mirrors the GUI's scan-start validation: target, then the
    timing bounds, then the module selection, then the policy — every
    failure a keyed 400 the SPA translates.
    """
    spec = body.spec.strip()
    if not spec:
        raise HTTPException(status_code=400, detail=error_detail("enter_target"))
    if not TIMEOUT_MIN <= body.timeout <= TIMEOUT_MAX:
        raise HTTPException(
            status_code=400,
            detail=error_detail("invalid_timeout", {"lo": TIMEOUT_MIN, "hi": TIMEOUT_MAX}),
        )
    if not CONCURRENCY_MIN <= body.concurrency <= CONCURRENCY_MAX:
        raise HTTPException(
            status_code=400,
            detail=error_detail(
                "invalid_concurrency", {"lo": CONCURRENCY_MIN, "hi": CONCURRENCY_MAX}
            ),
        )
    if not body.modules:
        raise HTTPException(status_code=400, detail=error_detail("select_module"))

    registry = default_registry()
    modules: list[ScanModule] = []
    seen: set[str] = set()
    for name in body.modules:
        if name in seen:
            continue
        seen.add(name)
        try:
            modules.append(registry.get(name))
        except KeyError:
            raise HTTPException(
                status_code=400,
                detail=error_detail("web_unknown_module", {"name": name}),
            ) from None

    mode = body.policy.mode
    if mode not in ("private", "public", "any"):
        raise HTTPException(
            status_code=400,
            detail=error_detail("unknown_restriction_mode", {"mode": mode}),
        )
    policy = RestrictionPolicy(
        mode=mode,
        allow=_networks(body.policy.allow, "policy.allow"),
        deny=_networks(body.policy.deny, "policy.deny"),
    )

    try:
        targets = parse_targets(spec, body.ports, policy=policy)
    except (ScanPolicyError, ScanInputError) as exc:
        raise HTTPException(
            status_code=400, detail=error_detail(exc.key, exc.params)
        ) from None
    except ValueError as exc:
        # The engine's only bare ValueError source is int() of a malformed
        # port spec; every other input failure already carries a key.
        raise HTTPException(
            status_code=400,
            detail=error_detail("invalid_request", {"field": "ports", "reason": str(exc)}),
        ) from None
    return ScanPlan(
        spec=spec,
        ports=body.ports,
        timeout=body.timeout,
        concurrency=body.concurrency,
        modules=modules,
        targets=targets,
    )


def _layer_dict(layer: Layer) -> dict[str, Any]:
    """JSON-serializable view of a parser Layer tree."""
    return {
        "name": layer.name,
        "fields": [
            {"name": f.name, "value": f.value, "offset": f.offset, "length": f.length}
            for f in layer.fields
        ],
        "children": [_layer_dict(child) for child in layer.children],
    }


@router.post("/validate")
async def validate_scan(body: ScanRequest) -> dict[str, Any]:
    """Dry-run a scan request: the confirm dialog's numbers, no job started."""
    plan = _build_plan(body)
    # Hosts are always IP literals (the engine rejects hostnames outright),
    # so no hostname branch is needed — unlike the GUI's confirm dialog.
    public = list(
        dict.fromkeys(
            t.host for t in plan.targets if not is_private(ipaddress.ip_address(t.host))
        )
    )
    return {
        "n_targets": len(plan.targets),
        "public_hosts": public[:6],
        "public_count": len(public),
        "truncated": len(public) > 6,
    }


@router.post("", status_code=201)
async def create_scan(body: ScanRequest, request: Request) -> dict[str, Any]:
    """Start a job; a keyed 409 when the concurrency ceiling is reached."""
    plan = _build_plan(body)
    manager = _manager(request)
    if manager.active_count >= manager.max_concurrent:
        raise HTTPException(
            status_code=409,
            detail=error_detail("web_too_many_scans", {"max": manager.max_concurrent}),
        )
    job = manager.start(plan)
    return {"job": job.to_dict()}


@router.get("")
async def list_scans(request: Request) -> dict[str, Any]:
    """All known jobs, newest first."""
    manager = _manager(request)
    return {"jobs": [job.to_dict() for job in manager.list_jobs()]}


@router.get("/{job_id}")
async def get_scan(job_id: str, request: Request) -> dict[str, Any]:
    """One job's current state."""
    manager = _manager(request)
    job = _job_or_404(manager, job_id)
    return {"job": job.to_dict()}


@router.get("/{job_id}/findings")
async def get_findings(job_id: str, request: Request) -> dict[str, Any]:
    """The job's findings so far, with per-probe durations."""
    manager = _manager(request)
    job = _job_or_404(manager, job_id)
    return {"findings": job.finding_summaries()}


@router.get("/{job_id}/findings/{index}")
async def get_finding_detail(job_id: str, index: int, request: Request) -> dict[str, Any]:
    """Full detail of one finding: JSON, hexdump, OSI tree, frame summary."""
    manager = _manager(request)
    job = _job_or_404(manager, job_id)
    if not 0 <= index < len(job.findings):
        raise HTTPException(status_code=404, detail=error_detail("not_found"))
    finding = job.findings[index]
    capture = finding.capture
    return {
        "finding": finding.to_json(),
        "hexdump": hexdump(capture) if capture else "",
        "osi": _layer_dict(parse_bytes(capture)) if capture else None,
        "frames": _layer_dict(parse_frames(finding.frames)) if finding.frames else None,
    }


@router.get("/{job_id}/export")
async def export_scan(job_id: str, request: Request, format: str) -> Response:
    """The report as json, csv, html, or pcap; allowed mid-run.

    A finished job exports its final report; a live one exports the
    snapshot so far (like the GUI's export during a scan). JSON goes out
    as ScanReport.to_json()'s own string, never re-encoded; pcap
    serialises the findings' captures. An unknown format is a keyed
    invalid_request 400.
    """
    manager = _manager(request)
    job = _job_or_404(manager, job_id)
    report = job.report if job.report is not None else job.snapshot_report()
    if format == "json":
        body: str | bytes = report.to_json()
        media_type = "application/json"
    elif format == "csv":
        body = findings_to_csv(report)
        media_type = "text/csv"
    elif format == "html":
        body = findings_to_html(report)
        media_type = "text/html"
    elif format == "pcap":
        body = findings_to_pcap(job.findings)
        media_type = "application/vnd.tcpdump.pcap"
    else:
        raise HTTPException(
            status_code=400,
            detail=error_detail(
                "invalid_request",
                {"field": "format", "reason": "must be one of: json, csv, html, pcap"},
            ),
        )
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="scan-{job_id}.{format}"'},
    )


@router.post("/{job_id}/cancel", status_code=202)
async def cancel_scan(job_id: str, request: Request) -> Response:
    """Cooperative stop; idempotent — 202 even when the job already ended."""
    manager = _manager(request)
    job = _job_or_404(manager, job_id)
    job.cancel()
    return Response(status_code=202)


@router.delete("/{job_id}", status_code=204)
async def delete_scan(job_id: str, request: Request) -> Response:
    """Stop a live job and forget it; 204 even when nothing was running."""
    manager = _manager(request)
    job = _job_or_404(manager, job_id)
    job.cancel()
    manager.delete(job)
    return Response(status_code=204)


def _terminal_event(job: ScanJob) -> dict[str, Any]:
    """The done/error event a finished job's feed ends with, replayed on reconnect."""
    if job.status == "error":
        return {"type": "error", "message": job.error, "seq": job.seq}
    return {
        "type": "done",
        "status": job.status,
        "history_id": job.history_id,
        "n_findings": len(job.findings),
        "seq": job.seq,
    }


@ws_router.websocket("/{job_id}")
async def ws_scan(websocket: WebSocket, job_id: str) -> None:
    """The live feed for one job: a snapshot, then every event until the end.

    The seq snapshot and the subscription are taken back-to-back with no
    await between, so every queued event is newer than the snapshot — the
    stream is strictly seq-monotonic, and a client that ever sees a gap
    resyncs over REST. A finished job replays its terminal event instead of
    streaming; an unknown job is denied pre-accept with close code 4404.
    """
    manager: JobManager = websocket.scope["app"].state.jobs
    job = manager.get(job_id)
    if job is None:
        await websocket.close(code=4404, reason="unknown job")
        return
    await websocket.accept()
    seq = job.seq
    queue = job.subscribe()
    try:
        await websocket.send_json({"type": "snapshot", "seq": seq, "job": job.to_dict()})
        if not job.is_active:
            await websocket.send_json(_terminal_event(job))
            return
        while True:
            event = await queue.get()
            await websocket.send_json(event)
            if event["type"] in ("done", "error"):
                return
    finally:
        job.unsubscribe(queue)
