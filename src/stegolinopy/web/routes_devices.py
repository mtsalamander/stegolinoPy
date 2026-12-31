"""Device-discovery REST + WebSocket routes (/api/devices, /ws/devices).
Last updated: 2026-12-30 22:07

What it is for:
    The web surface of the Devices tab: start a network discovery, list and
    inspect the jobs, forget one, and watch a running discovery stream its
    device book live. Same discipline as routes_scans — REST is authoritative,
    the WS feed is a convenience, every failure is a keyed error the SPA
    translates.

Flow:
    POST "" validates the CIDR cover and the timing bounds, then hands the
    DeviceManager a job (201). GET "/{id}" returns the job plus its device
    book in network order; an unknown id is a 404 web_device_missing — not
    the scans router's generic not_found — because the SPA shows this one
    verbatim. WS /{id} closes pre-accept with 4404 for an unknown id, then
    sends the snapshot and, for a finished job, its terminal event; for a
    running one it forwards every device event until the feed ends.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, HTTPException, Request, WebSocket

from stegolinopy.core.models import (
    CONCURRENCY_MAX,
    CONCURRENCY_MIN,
    TIMEOUT_MAX,
    TIMEOUT_MIN,
)
from stegolinopy.web.devices import DeviceJob, DeviceManager
from stegolinopy.web.schemas import DevicesIn, error_detail

router = APIRouter(prefix="/api/devices", tags=["devices"])
ws_router = APIRouter(prefix="/ws/devices", tags=["devices"])


def _manager(request: Request) -> DeviceManager:
    manager: DeviceManager = request.app.state.devices
    return manager


def _job_or_404(manager: DeviceManager, job_id: str) -> DeviceJob:
    job = manager.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=error_detail("web_device_missing"))
    return job


def _validated_networks(items: list[str]) -> list[str]:
    """The CIDR strings, each proven parseable; a bad one is a keyed 400."""
    nets = [item.strip() for item in items]
    for item in nets:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=error_detail("invalid_request", {"field": "networks", "reason": str(exc)}),
            ) from None
    return nets


def _build_request(body: DevicesIn) -> tuple[list[str], float, int]:
    """Validate one DevicesIn into (networks, timeout, concurrency).

    The CIDR cover is checked first and the timing bounds after, the order
    the GUI's Discover button validates in; every failure is a keyed 400.
    """
    if not body.networks:
        raise HTTPException(
            status_code=400,
            detail=error_detail("invalid_request", {"field": "networks", "reason": "at least one network"}),
        )
    nets = _validated_networks(body.networks)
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
    return nets, body.timeout, body.concurrency


def _terminal_event(job: DeviceJob) -> dict[str, Any]:
    """The done/error event a finished job's feed ends with, replayed on reconnect."""
    if job.status == "error":
        return {"type": "error", "message": job.error, "seq": job.seq}
    return {
        "type": "done",
        "status": job.status,
        "live": job.live,
        "blocked": job.blocked,
        "n_devices": len(job.devices),
        "seq": job.seq,
    }


@router.post("", status_code=201)
async def start_devices(body: DevicesIn, request: Request) -> dict[str, Any]:
    """Start a discovery; any running one is superseded (cancelled cooperatively)."""
    nets, timeout, concurrency = _build_request(body)
    job = _manager(request).start(nets, timeout, concurrency)
    return {"job": job.to_dict()}


@router.get("")
async def list_devices(request: Request) -> dict[str, Any]:
    """Every tracked discovery job, newest-first."""
    jobs = _manager(request).list_jobs()
    return {"jobs": [job.to_dict() for job in jobs]}


@router.get("/{job_id}")
async def get_device_job(job_id: str, request: Request) -> dict[str, Any]:
    """One job plus its device book, in network order."""
    job = _job_or_404(_manager(request), job_id)
    return {"job": job.to_dict(), "devices": job.device_dicts()}


@router.delete("/{job_id}", status_code=204)
async def delete_device_job(job_id: str, request: Request) -> None:
    """Forget a job; a running one is cancelled and winds down."""
    _manager(request).delete(_job_or_404(_manager(request), job_id))


@ws_router.websocket("/{job_id}")
async def ws_devices(websocket: WebSocket, job_id: str) -> None:
    """Stream one discovery: snapshot, then every device until the feed ends."""
    manager: DeviceManager = websocket.scope["app"].state.devices
    job = manager.get(job_id)
    if job is None:
        await websocket.close(code=4404, reason="unknown job")
        return
    await websocket.accept()
    seq = job.seq
    queue = job.subscribe()
    try:
        await websocket.send_json(
            {"type": "snapshot", "seq": seq, "job": job.to_dict(), "devices": job.device_dicts()}
        )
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
