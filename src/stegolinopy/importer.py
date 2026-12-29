"""Import findings from the JSON report format stegolinopy exports.
Last updated: 2026-12-29 18:55

What it is for:
    The GUI's Export JSON writes ScanReport.to_json(); this module reads
    that file (or a bare findings list) back into Finding objects so a
    saved report can be re-opened for byte-level analysis later.

Flow:
    findings_from_json(text) parses the payload and rebuilds each finding:
    capture hex -> bytes (size-capped), frames objects -> (direction, size) tuples,
    target object -> Target, optional machine-readable key -> str.
    Unknown extra keys are ignored (forward compatibility); malformed
    input raises ValueError with a message that names the offending
    finding index.

Scope:
    Pure function, no I/O — the caller opens the file. The report's
    top-level "targets" list is not needed: every finding carries its own
    target, which is what the tables display.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
from typing import Any

from stegolinopy.core.models import Finding, Severity, Target
from stegolinopy.core.netio import MAX_USER_FILE_BYTES

#: The severity levels Finding accepts (the Severity literal's values).
_SEVERITIES: tuple[Severity, ...] = ("info", "low", "medium", "high")

#: Upper bound for the hex-encoded capture of one finding. File-based
#: imports are already capped at MAX_USER_FILE_BYTES; this second bound
#: keeps findings_from_json() itself safe for programmatic callers that
#: pass an arbitrarily long string.
_MAX_CAPTURE_HEX = 2 * MAX_USER_FILE_BYTES


def findings_from_json(text: str) -> list[Finding]:
    """Parse exported report JSON into Finding objects.

    Accepts the documented export shape {"targets": [...], "findings": [...]}
    as well as a bare list of finding objects. Raises ValueError with a
    human-readable message (including the finding index) on malformed input.
    """
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not valid JSON: {exc}") from exc
    if isinstance(payload, dict):
        payload = payload.get("findings")
    if not isinstance(payload, list):
        raise ValueError('expected {"findings": [...]} or a bare list of findings')
    return [_finding_from_json(item, index) for index, item in enumerate(payload)]


def _finding_from_json(item: Any, index: int) -> Finding:
    """Rebuild one finding object; item is one element of the findings list."""
    if not isinstance(item, dict):
        raise ValueError(f"findings[{index}]: expected an object, got {type(item).__name__}")
    module = item.get("module")
    if not isinstance(module, str) or not module:
        raise ValueError(f"findings[{index}]: missing non-empty 'module'")
    severity = item.get("severity")
    if severity not in _SEVERITIES:
        raise ValueError(f"findings[{index}]: severity must be one of {_SEVERITIES}")
    summary = item.get("summary")
    key = item.get("key")
    data = item.get("data")
    return Finding(
        module=module,
        target=_target_from_json(item.get("target"), index),
        severity=severity,
        summary=summary if isinstance(summary, str) else "",
        key=key if isinstance(key, str) else "",
        data=data if isinstance(data, dict) else {},
        capture=_capture_from_json(item.get("capture"), index),
        frames=_frames_from_json(item.get("frames"), index),
    )


def _target_from_json(raw: Any, index: int) -> Target:
    if not isinstance(raw, dict):
        raise ValueError(f"findings[{index}]: missing 'target' object")
    host = raw.get("host")
    if not isinstance(host, str) or not host:
        raise ValueError(f"findings[{index}]: target missing non-empty 'host'")
    port = raw.get("port")
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535):
        raise ValueError(f"findings[{index}]: target 'port' must be an integer 0-65535 or null")
    return Target(host=host, port=port)


def _capture_from_json(raw: Any, index: int) -> bytes | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"findings[{index}]: 'capture' must be a hex string or null")
    if len(raw) > _MAX_CAPTURE_HEX:
        limit_mib = _MAX_CAPTURE_HEX // (1024 * 1024)
        raise ValueError(f"findings[{index}]: 'capture' hex exceeds the {limit_mib} MiB limit")
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"findings[{index}]: 'capture' is not valid hex ({exc})") from exc


def _frames_from_json(raw: Any, index: int) -> list[tuple[str, int]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"findings[{index}]: 'frames' must be a list or null")
    frames: list[tuple[str, int]] = []
    for j, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"findings[{index}].frames[{j}]: expected an object")
        direction = item.get("direction")
        size = item.get("size")
        if not isinstance(direction, str) or not isinstance(size, int) or isinstance(size, bool):
            raise ValueError(f"findings[{index}].frames[{j}]: needs 'direction' (str) and 'size' (int)")
        frames.append((direction, size))
    return frames
