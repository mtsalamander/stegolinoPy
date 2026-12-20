"""Text and JSON report formatters.
Last updated: 2026-12-20 09:45

What it is for:
    Turns a ScanReport into the two output shapes stegolinopy supports:
    human-readable text (CLI default) and JSON (for scripts/CI artifacts).

Flow:
    format_text: summary line ("Scanned N targets, M findings") followed by
    one "[severity] module: summary (target)" line per finding.
    format_json: delegates to ScanReport.to_json(); binary captures are
    hex-encoded so the output stays valid JSON.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from stegolinopy.core.models import ScanReport
from stegolinopy.i18n import tr


def format_text(report: ScanReport) -> str:
    """Human-readable text output."""
    lines: list[str] = []
    lines.append(tr("scanned_summary", targets=len(report.targets), findings=len(report.findings)))
    lines.append("")

    for finding in report.findings:
        layer = finding.osi_layer()
        osi = f" [L{layer.number} {tr('osi.layer.' + str(layer.number) + '.name')}]" if layer else ""
        lines.append(f"[{finding.severity}] {finding.module}: {finding.summary} ({finding.target}){osi}")

    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    """JSON output for machine processing."""
    return report.to_json()
