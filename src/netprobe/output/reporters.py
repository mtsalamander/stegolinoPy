"""Text and JSON report formatters.

Output formatters for scan reports.
"""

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