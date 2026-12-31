"""Self-test route: the built-in loopback probe, awaited inline.
Last updated: 2026-12-31 19:18

What it is for:
    The self-test the CLI and the GUI run, as one endpoint: POST /api/selftest
    starts the loopback banner server, exercises the module set against it,
    and returns the findings it produced. The outcome is a resource with a
    pass/fail field rather than a request error — a failing self-test is
    still a successful call (200, ok=false), because the caller asked for
    the result, not for a scan. Never recorded in history: this probes
    127.0.0.1 as a diagnostic, not the network as reconnaissance (the CLI
    and GUI stay out of the history for the same run).

Flow:
    run_selftest() is fully async and bounded (~2 s), so the route awaits it
    inline; no other request waits on it. Module names are resolved before
    anything starts, so an unknown name leaves as a keyed 400 and the
    loopback server is never opened for a request that cannot run. A probe
    that itself fails answers ok=false with the machine key
    web_selftest_failed; the exception is logged server-side, never echoed.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException

from stegolinopy.core.module import ScanModule
from stegolinopy.engine.selftest import run_selftest
from stegolinopy.modules import default_registry
from stegolinopy.web.jobs import finding_summary
from stegolinopy.web.schemas import SelfTestIn, error_detail

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["selftest"])


@router.post("/selftest")
async def selftest(body: SelfTestIn) -> dict[str, Any]:
    """Run the built-in self-test and report its outcome, pass or fail."""
    registry = default_registry()
    if body.modules is None:
        selected: list[ScanModule] = registry.all()
    else:
        selected = []
        for name in dict.fromkeys(body.modules):
            try:
                selected.append(registry.get(name))
            except KeyError:
                raise HTTPException(
                    status_code=400,
                    detail=error_detail("web_unknown_module", {"name": name}),
                ) from None
    try:
        findings = await run_selftest(selected)
    except Exception as exc:
        # The probe itself failed (no loopback bind, a module blew up): the
        # request still succeeded, so the failure travels in the body — as
        # the machine key, with the full exception logged server-side.
        logger.error("self-test probe failed: %s", exc, exc_info=True)
        return {"ok": False, "count": 0, "error": "web_selftest_failed", "findings": []}
    return {
        "ok": True,
        "count": len(findings),
        "error": None,
        "findings": [finding_summary(finding) for finding in findings],
    }
