"""Import routes: load a saved report (JSON) or capture (PCAP) into the history.
Last updated: 2026-12-31 19:18

What it is for:
    The two file-import buttons of the GUI as endpoints. POST /api/import/json
    takes an exported report and POST /api/import/pcap a classic libpcap
    capture; both bodies arrive as raw bytes (no multipart, so no extra
    dependency) and both are persisted as a history scan tagged origin
    "import" — so an imported run survives a reload, shows up in the history
    list with its provenance, and is diffable and exportable like any scan.
    This is a deliberate departure from the tkinter GUI, whose import only
    extends the current session's model.

Flow:
    _read_capped() drains the ASGI stream and refuses the moment the body
    passes MAX_USER_FILE_BYTES, so a giant upload cannot exhaust memory
    before any parser runs (the same bound the GUI applies to a file read).
    The bytes then go through importer.findings_from_json() or
    analysis.pcapreader.read_pcap().to_findings(); every failure is a
    ValueError, which becomes a keyed 400 carrying only the machine key —
    the parser's own message is logged server-side, never echoed — and an
    empty result becomes the existing 422 import_empty. Only a non-empty
    import reaches the store.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from stegolinopy.analysis.pcapreader import read_pcap
from stegolinopy.core.models import Finding, ScanReport, Target
from stegolinopy.core.netio import MAX_USER_FILE_BYTES
from stegolinopy.history import HistoryStore
from stegolinopy.importer import findings_from_json
from stegolinopy.web.schemas import error_detail

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/import", tags=["import"])


def _store(request: Request) -> HistoryStore:
    store: HistoryStore = request.app.state.history
    return store


async def _read_capped(request: Request) -> bytes:
    """The request body, refused as soon as it passes the user-file cap.

    Reading stops at the first chunk that crosses MAX_USER_FILE_BYTES rather
    than buffering whatever the client sends, so the bound is on memory and
    not merely on what gets parsed.
    """
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        chunks.append(chunk)
        total += len(chunk)
        if total > MAX_USER_FILE_BYTES:
            raise HTTPException(
                status_code=400,
                detail=error_detail(
                    "web_import_too_large",
                    {"limit_mb": MAX_USER_FILE_BYTES // (1024 * 1024)},
                ),
            )
    return b"".join(chunks)


def _record(store: HistoryStore, findings: list[Finding]) -> dict[str, Any]:
    """Persist the findings as an origin="import" scan; the 201 body.

    Targets are derived from the findings — neither importer carries the
    file's own target list through — and deduped by (host, port), so the
    recorded n_targets means what it means for a real scan.
    """
    targets: list[Target] = []
    seen: set[tuple[str, int | None]] = set()
    for finding in findings:
        key = (finding.target.host, finding.target.port)
        if key not in seen:
            seen.add(key)
            targets.append(finding.target)
    scan_id = store.record(
        ScanReport(targets=targets, findings=findings), origin="import"
    )
    return {"history_id": scan_id, "n_findings": len(findings), "origin": "import"}


def _invalid(exc: ValueError) -> HTTPException:
    """The keyed 400 every parse failure leaves through.

    The parser's own message is logged, never sent: the body carries only
    the machine key, so no exception text reaches a client.
    """
    logger.warning("import rejected by the parser: %s", exc)
    return HTTPException(status_code=400, detail=error_detail("web_import_invalid"))


@router.post("/json", status_code=201)
async def import_json(request: Request) -> dict[str, Any]:
    """Import an exported report JSON file as an origin="import" history entry."""
    raw = await _read_capped(request)
    try:
        # UnicodeDecodeError is a ValueError, so a binary body that is not
        # UTF-8 leaves through the same keyed 400 as malformed JSON.
        findings = findings_from_json(raw.decode("utf-8"))
    except ValueError as exc:
        raise _invalid(exc) from None
    if not findings:
        raise HTTPException(status_code=422, detail=error_detail("import_empty"))
    return _record(_store(request), findings)


@router.post("/pcap", status_code=201)
async def import_pcap(request: Request) -> dict[str, Any]:
    """Import a classic libpcap capture as an origin="import" history entry."""
    raw = await _read_capped(request)
    try:
        findings = read_pcap(raw).to_findings()
    except ValueError as exc:
        raise _invalid(exc) from None
    if not findings:
        raise HTTPException(status_code=422, detail=error_detail("import_empty"))
    return _record(_store(request), findings)
