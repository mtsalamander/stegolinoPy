"""Tests for the JSON report importer (importer.py).
Last updated: 2026-12-29 18:55

What it is for:
    Regression coverage for the export->import round trip: findings survive
    ScanReport.to_json() -> findings_from_json() unchanged (including hex
    capture bytes, frame records and the machine-readable key), bare-list
    payloads work, unknown keys are ignored, and every malformed shape
    raises a ValueError that names the offending finding index.

Flow:
    Pure-function tests only; the GUI-side import button is covered in
    tests/test_gui.py. The round-trip test uses the real Finding.to_json()
    serialization so a format change on either side breaks a test here.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json

import pytest

from stegolinopy import importer
from stegolinopy.core.models import Finding, ScanReport, Target
from stegolinopy.importer import findings_from_json


def _finding(module: str = "bannerprobe", host: str = "10.0.0.1", port: int | None = 22,
             severity: str = "info", summary: str = "ok", key: str = "",
             data: dict | None = None, capture: bytes | None = None,
             frames: list[tuple[str, int]] | None = None) -> Finding:
    return Finding(
        module=module,
        target=Target(host=host, port=port),
        severity=severity,  # type: ignore[arg-type]
        summary=summary,
        key=key,
        data=data or {},
        capture=capture,
        frames=frames or [],
    )


# ---------------------------------------------------------------------------
# Round trips
# ---------------------------------------------------------------------------


def test_full_report_round_trip() -> None:
    findings = [
        _finding(summary="one", data={"version": "1.2"}, capture=b"220 test ESMTP\r\n",
                 frames=[("c2s", 10), ("s2c", 20)]),
        _finding(module="portscan", host="10.0.0.2", port=None, severity="high", summary="open"),
    ]
    report = ScanReport(targets=[Target(host="10.0.0.1", port=22)], findings=findings)
    imported = findings_from_json(report.to_json())
    assert imported == findings


def test_bare_findings_list_is_accepted() -> None:
    payload = json.dumps([_finding(summary="bare").to_json()])
    imported = findings_from_json(payload)
    assert len(imported) == 1
    assert imported[0].summary == "bare"


def test_empty_findings_list_imports_nothing() -> None:
    assert findings_from_json(json.dumps({"targets": [], "findings": []})) == []


def test_unknown_extra_keys_are_ignored() -> None:
    raw = _finding(summary="x").to_json()
    raw["future_field"] = {"nested": True}
    imported = findings_from_json(json.dumps({"findings": [raw]}))
    assert len(imported) == 1
    assert imported[0].summary == "x"


def test_capture_and_frames_round_trip_exactly() -> None:
    raw_blob = bytes(range(256))
    finding = _finding(capture=raw_blob, frames=[("c2s", 5), ("s2c", 0)])
    imported = findings_from_json(json.dumps({"findings": [finding.to_json()]}))
    (restored,) = imported
    assert restored.capture == raw_blob
    assert restored.frames == [("c2s", 5), ("s2c", 0)]


def test_key_round_trips_and_defaults_to_empty() -> None:
    keyed = _finding(summary="CVE hit", key="cve:CVE-2024-1234")
    (restored,) = findings_from_json(json.dumps({"findings": [keyed.to_json()]}))
    assert restored == keyed
    # An export without a key (or with a non-string one) imports as key "".
    raw = keyed.to_json()
    raw.pop("key")
    (no_key,) = findings_from_json(json.dumps({"findings": [raw]}))
    assert no_key.key == ""
    raw["key"] = 42
    (bad_key,) = findings_from_json(json.dumps({"findings": [raw]}))
    assert bad_key.key == ""


# ---------------------------------------------------------------------------
# Malformed input
# ---------------------------------------------------------------------------


def test_invalid_json_raises_value_error() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        findings_from_json("{not json")


def test_wrong_top_level_shape_raises() -> None:
    with pytest.raises(ValueError, match="expected"):
        findings_from_json(json.dumps({"targets": []}))


@pytest.mark.parametrize("payload, match", [
    (json.dumps({"findings": [{"severity": "info", "summary": "s", "target": {"host": "h"}}]}),
     "missing non-empty 'module'"),
    (json.dumps({"findings": [{"module": "m", "severity": "critical", "target": {"host": "h"}}]}),
     "severity must be one of"),
    (json.dumps({"findings": [{"module": "m", "severity": "info"}]}),
     "missing 'target' object"),
    (json.dumps({"findings": [{"module": "m", "severity": "info", "target": {"port": 22}}]}),
     "non-empty 'host'"),
    (json.dumps({"findings": [{"module": "m", "severity": "info",
                                "target": {"host": "h", "port": True}}]}),
     "'port' must be an integer"),
    (json.dumps({"findings": [{"module": "m", "severity": "info",
                                "target": {"host": "h", "port": 70000}}]}),
     "'port' must be an integer"),
    (json.dumps({"findings": [{"module": "m", "severity": "info", "target": {"host": "h"},
                                "capture": "zz"}]}),
     "not valid hex"),
    (json.dumps({"findings": [{"module": "m", "severity": "info", "target": {"host": "h"},
                                "frames": [{"direction": "c2s"}]}]}),
     r"'direction' \(str\) and 'size' \(int\)"),
])
def test_malformed_finding_raises_with_index(payload: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        findings_from_json(payload)


def test_error_message_names_the_finding_index() -> None:
    good = _finding(summary="good").to_json()
    bad = {"module": "", "severity": "info", "target": {"host": "h"}}
    payload = json.dumps({"findings": [good, bad]})
    with pytest.raises(ValueError, match=r"findings\[1\]"):
        findings_from_json(payload)


def test_capture_hex_beyond_the_cap_is_rejected(monkeypatch) -> None:
    """An oversized 'capture' hex string is rejected before bytes.fromhex()."""
    monkeypatch.setattr(importer, "_MAX_CAPTURE_HEX", 8)
    base = {"module": "m", "severity": "info", "target": {"host": "h"}}
    over = json.dumps({"findings": [{**base, "capture": "414243444546474849"}]})
    with pytest.raises(ValueError, match="exceeds"):
        findings_from_json(over)
    at_cap = json.dumps({"findings": [{**base, "capture": "41424344"}]})
    imported = findings_from_json(at_cap)
    assert imported[0].capture == b"ABCD"
