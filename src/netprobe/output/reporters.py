"""Text and JSON report formatters.

What it is for:
    Turns a ScanReport into the two output shapes netprobe supports:
    human-readable text (CLI default) and JSON (for scripts/CI artifacts).

Flow:
    format_text: summary line ("Scanned N targets, M findings") followed by
    one "[severity] module: summary (target)" line per finding.
    format_json: delegates to ScanReport.to_json(); binary captures are
    hex-encoded so the output stays valid JSON.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

from netprobe.core.models import ScanReport


def format_text(report: ScanReport) -> str:
    """Human-readable text output."""
    lines: list[str] = []
    lines.append(f"Scanned {len(report.targets)} targets, {len(report.findings)} findings")
    lines.append("")

    for finding in report.findings:
        lines.append(f"[{finding.severity}] {finding.module}: {finding.summary} ({finding.target})")

    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    """JSON output for machine processing."""
    return report.to_json()