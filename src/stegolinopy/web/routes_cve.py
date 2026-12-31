"""CVE dashboard route: the cross-scan aggregate of recorded NVD hits.
Last updated: 2026-12-30 19:30

What it is for:
    GET /api/cve answers the CVE dashboard's data question — not "what did
    this scan find" but "which CVEs has this installation ever recorded". It
    reads every stored finding of the cve module out of the history database
    and returns the ones that carry a real NVD hit, newest scan first, so the
    dashboard still has content after a reload (a live-only view would go
    empty) and so a recorded run's CVEs can be re-read without re-scanning.

Flow:
    HistoryStore.findings_for_module("cve") returns the rows with their data
    still unparsed; this route parses each one and keeps only the per-hit
    rows — the module's own bookkeeping rows (no product, query, lookup
    failed) carry no "cve" dict and are skipped, exactly as the GUI's
    cve_detail_fields() renders them. The service name is re-derived from the
    port rather than read out of the row, so rows the module wrote before it
    carried one still resolve; "cpe" comes from the row and stays empty for
    per-hit rows, which is what the GUI renders for them too. An empty
    database is {"hits": []}.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request

from stegolinopy.history import HistoryStore
from stegolinopy.services import lookup

router = APIRouter(prefix="/api", tags=["cve"])


def _store(request: Request) -> HistoryStore:
    store: HistoryStore = request.app.state.history
    return store


@router.get("/cve")
async def cve_hits(request: Request) -> dict[str, Any]:
    """Every recorded CVE hit, newest scan first, as renderable dashboard rows."""
    hits: list[dict[str, Any]] = []
    for row in _store(request).findings_for_module("cve"):
        try:
            data = json.loads(row.data_json)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        hit = data.get("cve")
        # A hit without an id has no record to show; the GUI treats the same
        # row as "recorded facts only" rather than a CVE entry.
        if not isinstance(hit, dict) or not hit.get("id"):
            continue
        hits.append(
            {
                "scan_id": row.scan_id,
                "host": row.host,
                "port": row.port,
                "service": lookup(row.port).name if row.port is not None else "",
                "severity": row.severity,
                "summary": row.summary,
                "product": str(data.get("product") or ""),
                "version": str(data.get("version") or ""),
                "cpe": str(data.get("cpe") or ""),
                "cve": hit,
            }
        )
    return {"hits": hits}
