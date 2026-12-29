"""CSV and HTML report export.
Last updated: 2026-12-29 16:52

What it is for:
    Renders a ScanReport for spreadsheets (CSV) and web browsers (HTML),
    the two remaining portable report shapes next to JSON and text. Both
    forms carry the same finding columns as the GUI findings table; the
    HTML form additionally groups rows by module and tints severity cells.

Flow:
    findings_to_csv(findings) -> RFC-4180 CSV text (Excel/spreadsheet).
    findings_to_html(findings, title=...) -> self-contained HTML document.
    Cell values are passed through csv/html escaping; CSV cells whose first
    character is a formula trigger (=, +, -, @, tab, CR) are apostrophe-
    prefixed so a spreadsheet cannot execute server-supplied text (OWASP
    CSV injection guidance). Severity is rendered untranslated (raw key)
    so downstream tooling can group on it.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import csv
import html
import io

from stegolinopy.core.models import Finding, ScanReport, Target

_CSV_HEADER = ("severity", "module", "host", "port", "summary")
_SEVERITY_ORDER = ("high", "medium", "low", "info")


def findings_to_csv(report: ScanReport) -> str:
    """Render the report's findings as RFC-4180 CSV text.

    Returns:
        CSV with header row and one row per finding, in the order the
        findings appear on the report. Cells starting with a formula
        trigger carry an apostrophe prefix so spreadsheets read them as
        plain text.

    Raises:
        ValueError: if the report's severity is not a known level.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_CSV_HEADER)
    for finding in report.findings:
        _check_severity(finding)
        writer.writerow([_neutralize(cell) for cell in _csv_row(finding)])
    return buf.getvalue()


def findings_to_html(report: ScanReport, title: str = "stegolinopy report") -> str:
    """Render the report's findings as a self-contained HTML document.

    Returns:
        An HTML string (inline CSS, no external assets): severity cells are
        tinted with the same palette as the GUI table, rows are grouped by
        module, and a header line gives the severity counts.

    Raises:
        ValueError: if the report's severity is not a known level.
    """
    counts: dict[str, int] = {}
    for finding in report.findings:
        _check_severity(finding)
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>{html.escape(title)}</title>",
        "<style>",
        _HTML_CSS,
        "</style>",
        "</head>",
        "<body>",
        f"<h1>{html.escape(title)}</h1>",
        f"<p class=\"summary\">{html.escape(_severity_summary(counts))}</p>",
        "<table>",
        "<thead><tr>"
        + "".join(f"<th>{html.escape(col)}</th>" for col in _CSV_HEADER)
        + "</tr></thead>",
        "<tbody>",
    ]
    for finding in sorted(report.findings, key=_severity_rank):
        parts.append(_html_row(finding))
    parts.append("</tbody>")
    parts.append("</table>")
    parts.append("</body>")
    parts.append("</html>")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _check_severity(finding: Finding) -> None:
    if finding.severity not in _SEVERITY_ORDER:
        raise ValueError(f"unknown severity {finding.severity!r} on finding {finding.module!r}")


def _severity_rank(finding: Finding) -> tuple[int, str]:
    return (_SEVERITY_ORDER.index(finding.severity), finding.module)


def _csv_row(finding: Finding) -> tuple[str, str, str, str, str]:
    target: Target = finding.target
    return (
        finding.severity,
        finding.module,
        target.host,
        "" if target.port is None else str(target.port),
        finding.summary,
    )


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _neutralize(value: str) -> str:
    """Apostrophe-prefix a cell so spreadsheets read it as plain text.

    Excel and LibreOffice execute cells whose first character is =, +, -,
    @, tab or CR; server-supplied text must never become a formula.
    """
    if value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _severity_summary(counts: dict[str, int]) -> str:
    if not counts:
        return "no findings"
    return ", ".join(f"{sev}: {counts[sev]}" for sev in _SEVERITY_ORDER if sev in counts)


def _html_row(finding: Finding) -> str:
    severity = finding.severity
    cells = "".join(
        f'<td class="sev">{html.escape(severity)}</td>'
        if index == 0
        else f"<td>{html.escape(value)}</td>"
        for index, value in enumerate(_csv_row(finding))
    )
    return f'<tr class="{html.escape(severity)}">{cells}</tr>'


_HTML_CSS = """
body { font-family: system-ui, sans-serif; margin: 2rem; color: #0f172a; }
h1 { font-size: 1.4rem; }
p.summary { color: #475569; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #cbd5e1; padding: 0.35rem 0.6rem; text-align: left; }
th { background: #e2e8f0; }
tr.high td.sev { background: #dc2626; color: #ffffff; }
tr.medium td.sev { background: #ea580c; color: #ffffff; }
tr.low td.sev { background: #d97706; color: #ffffff; }
tr.info td.sev { background: #16a34a; color: #ffffff; }
"""
