"""Flow and pipeline routes: the animation knowledge as JSON.
Last updated: 2026-12-31 19:55

What it is for:
    The protocol-step and pipeline-stage payloads the two animators need, so
    the SPA animates exactly what the tkinter GUI animates from the same
    source of truth (flow.py, pipeline.py). GET /api/flow/modules lists the
    modules with an explicit protocol branch; GET /api/flow/steps returns one
    module/host's step tree as i18n keys and params — never translated
    strings, so this frontend and the GUI translate identically; GET
    /api/pipeline/stages returns a live scan job's seven stages with the raw
    token params computed from its findings and targets.

Flow:
    The flow routes are pure functions of their query parameters: no state, no
    store, nothing that can fail beyond an unknown module name or a host that
    is neither an IP literal nor a valid hostname — both keyed errors raised
    before the step builder runs. The pipeline route reads a job's findings
    and plan targets and 404s for an unknown or pruned job id, so a stale
    client link simply stops working.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from stegolinopy.flow import build_flow_steps, supported_modules
from stegolinopy.pipeline import STAGE_ICONS, STAGE_TOKEN_KEYS, STAGES, stage_token_params
from stegolinopy.web.jobs import JobManager, ScanJob
from stegolinopy.web.schemas import error_detail

router = APIRouter(prefix="/api/flow", tags=["flow"])
pipeline_router = APIRouter(prefix="/api/pipeline", tags=["pipeline"])


def _manager(request: Request) -> JobManager:
    manager: JobManager = request.app.state.jobs
    return manager


def _job_or_404(manager: JobManager, job_id: str) -> ScanJob:
    job = manager.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=error_detail("not_found"))
    return job


#: RFC 1123 host limits: 253 characters total, one label of 1-63 characters
#: made of letters, digits and interior hyphens.
_MAX_HOST_LEN = 253
_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _valid_host(host: str) -> bool:
    """An IP literal or an RFC 1123 hostname; anything else is rejected.

    The check lives at the web boundary, not in flow.py: the GUI's host
    input is free text by design, but an unbounded query parameter feeding
    a rendered payload is exactly what this route should not accept.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return True
    if len(host) > _MAX_HOST_LEN:
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in host.split("."))


@router.get("/modules")
async def flow_modules() -> dict[str, Any]:
    """The modules with an explicit protocol branch — the picker's option set."""
    return {"modules": supported_modules()}


@router.get("/steps")
async def flow_steps(
    module: str,
    host: str = "127.0.0.1",
    port: int | None = None,
) -> dict[str, Any]:
    """One module's protocol steps as keys and params; the client translates.

    The accepted set is `supported_modules()`, exactly what the picker offers,
    rather than the scan registry: `wol` has a protocol branch but is
    deliberately not registered, so registry validation would refuse a module
    this endpoint can animate and the picker can list. The host must be an IP
    literal or a valid RFC 1123 hostname — a keyed 400 otherwise. A hostname
    host grows the leading DNS resolution exchange the real module would
    perform.
    """
    if module not in supported_modules():
        raise HTTPException(status_code=404, detail=error_detail("not_found"))
    if not _valid_host(host):
        raise HTTPException(
            status_code=400,
            detail=error_detail(
                "invalid_request",
                {"field": "host", "reason": "must be an IP address or a valid hostname"},
            ),
        )
    steps = [
        {
            "lane": step.lane,
            "direction": step.direction,
            "direction_key": step.direction_key,
            "label": {"key": step.label_key, "params": step.label_params},
            "detail": {"key": step.detail_key, "params": step.detail_params},
        }
        for step in build_flow_steps(module, host, port)
    ]
    return {"steps": steps}


@pipeline_router.get("/stages")
async def pipeline_stages(request: Request, job_id: str) -> dict[str, Any]:
    """The seven pipeline stages of a job, with the raw token params.

    List params stay lists here — the GUI joins them at render time and the
    SPA joins them the same way, so one payload serves both.
    """
    job = _job_or_404(_manager(request), job_id)
    findings = job.findings
    targets = job.plan.targets
    stages = [
        {
            "id": stage,
            "label_key": label_key,
            "icon": STAGE_ICONS[stage],
            "token": {
                "key": STAGE_TOKEN_KEYS[stage],
                "params": stage_token_params(stage, findings, targets),
            },
        }
        for stage, label_key in STAGES
    ]
    return {"stages": stages}
