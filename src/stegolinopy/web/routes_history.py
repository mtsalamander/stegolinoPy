"""History routes: list, inspect, delete, export, and diff recorded scan runs.
Last updated: 2026-12-30 14:33

What it is for:
    The read-and-remove surface over the scan history database
    (history.py): GET /api/history lists the recorded runs newest-first,
    GET /api/history/{scan_id} returns one run's findings, GET
    /api/history/{scan_id}/export?format=json|csv|html re-renders a run as a
    downloadable report, DELETE /api/history/{scan_id} removes a run, and
    GET /api/history/diff ?old=&new= compares two runs into what appeared
    and what got resolved. Every miss leaves through the app's one error
    envelope, keyed history_scan_missing.

Flow:
    The app's lifespan owns a single HistoryStore (app.state.history)
    and the routes only read through it. /diff is registered before
    /{scan_id} so the literal path wins over the id pattern; the int
    path/query types make a malformed id a keyed 422, never a 500.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response

from stegolinopy.core.models import ScanReport
from stegolinopy.history import HistoryStore
from stegolinopy.output.csvhtml import findings_to_csv, findings_to_html
from stegolinopy.web.schemas import error_detail

router = APIRouter(prefix="/api/history", tags=["history"])


def _store(request: Request) -> HistoryStore:
    store: HistoryStore = request.app.state.history
    return store


def _scan_or_404(store: HistoryStore, scan_id: int) -> None:
    if not store.scan_exists(scan_id):
        raise HTTPException(
            status_code=404, detail=error_detail("history_scan_missing", {"id": scan_id})
        )


@router.get("")
async def list_scans(request: Request) -> dict[str, Any]:
    """The recorded scans, newest first."""
    return {"scans": [asdict(record) for record in _store(request).list_scans()]}


@router.get("/diff")
async def diff_scans(old: int, new: int, request: Request) -> dict[str, Any]:
    """What appeared between two runs, and what got resolved."""
    store = _store(request)
    _scan_or_404(store, old)
    _scan_or_404(store, new)
    diff = store.diff(old, new)
    return {
        "new": [finding.to_json() for finding in diff.new],
        "resolved": [finding.to_json() for finding in diff.resolved],
    }


@router.get("/{scan_id}")
async def get_scan(scan_id: int, request: Request) -> dict[str, Any]:
    """The findings of one recorded scan (capture bytes are not persisted)."""
    store = _store(request)
    _scan_or_404(store, scan_id)
    findings = [finding.to_json() for finding in store.load_findings(scan_id)]
    return {"scan_id": scan_id, "findings": findings}


@router.get("/{scan_id}/export")
async def export_scan(scan_id: int, format: str, request: Request) -> Response:
    """A recorded scan as json, csv, or html — pcap is deliberately absent.

    The history schema stores the findings' facts but not their captures, so
    there are no packet bytes to serialise; the three text formats are
    everything a recorded run can still say.
    """
    store = _store(request)
    _scan_or_404(store, scan_id)
    report = ScanReport(targets=[], findings=store.load_findings(scan_id))
    if format == "json":
        body: str | bytes = report.to_json()
        media_type = "application/json"
    elif format == "csv":
        body = findings_to_csv(report)
        media_type = "text/csv"
    elif format == "html":
        body = findings_to_html(report)
        media_type = "text/html"
    else:
        raise HTTPException(
            status_code=400,
            detail=error_detail(
                "invalid_request",
                {"field": "format", "reason": "must be one of: json, csv, html"},
            ),
        )
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="history-{scan_id}.{format}"'
        },
    )


@router.delete("/{scan_id}", status_code=204)
async def delete_scan(scan_id: int, request: Request) -> Response:
    """Remove one recorded scan; 404 when the id is unknown."""
    store = _store(request)
    _scan_or_404(store, scan_id)
    store.delete_scan(scan_id)
    return Response(status_code=204)
