"""Tests for the CSV/HTML report export (output/csvhtml.py).
Last updated: 2026-12-29 16:52

What it is for:
    Regression coverage for the two portable export shapes: CSV parses back
    with the stdlib csv reader (round trip against the finding model),
    HTML parses back with html.parser, both escape hostile content, formula-
    leading CSV cells are apostrophe-prefixed (HTML cells are not), and an
    unknown severity raises ValueError instead of being silently rendered.

Flow:
    Pure-function tests only; the CLI --format csv/html dispatch is covered
    in tests/test_cli.py.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import csv
import io
from html.parser import HTMLParser

import pytest

from stegolinopy.core.models import Finding, ScanReport, Target
from stegolinopy.output.csvhtml import findings_to_csv, findings_to_html


def _finding(module: str = "bannerprobe", host: str = "10.0.0.1", port: int | None = 22,
             severity: str = "info", summary: str = "ok") -> Finding:
    return Finding(
        module=module,
        target=Target(host=host, port=port),
        severity=severity,  # type: ignore[arg-type]
        summary=summary,
    )


def _report(*findings: Finding) -> ScanReport:
    return ScanReport(targets=[], findings=list(findings))


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------


def test_csv_has_header_and_one_row_per_finding() -> None:
    report = _report(_finding(summary="one"), _finding(module="portscan", severity="high",
                                                        summary="two", port=None))
    rows = list(csv.reader(io.StringIO(findings_to_csv(report))))
    assert rows[0] == ["severity", "module", "host", "port", "summary"]
    assert len(rows) == 3
    assert rows[1] == ["info", "bannerprobe", "10.0.0.1", "22", "one"]
    assert rows[2] == ["high", "portscan", "10.0.0.1", "", "two"]  # port None -> empty cell


def test_csv_escapes_commas_quotes_and_newlines() -> None:
    finding = _finding(summary='weird, "quoted"\nvalue')
    rows = list(csv.reader(io.StringIO(findings_to_csv(_report(finding)))))
    assert rows[1][4] == 'weird, "quoted"\nvalue'


def test_csv_neutralizes_formula_leading_cells() -> None:
    """A server-supplied summary must not become a spreadsheet formula."""
    hostile = _finding(module="httpprobe", summary="=cmd|'/C calc'!A0")
    rows = list(csv.reader(io.StringIO(findings_to_csv(_report(hostile)))))
    assert rows[1][4] == "'=cmd|'/C calc'!A0"
    mention = _finding(summary="score @SUM(A1:A9) stays plain")
    rows = list(csv.reader(io.StringIO(findings_to_csv(_report(mention)))))
    assert rows[1][4] == "score @SUM(A1:A9) stays plain"  # only a leading trigger counts
    dash = _finding(summary="-5 dBm margin")
    rows = list(csv.reader(io.StringIO(findings_to_csv(_report(dash)))))
    assert rows[1][4] == "'-5 dBm margin"


def test_csv_rejects_unknown_severity() -> None:
    report = _report(_finding(severity="critical"))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown severity 'critical'"):
        findings_to_csv(report)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------


class _RowParser(HTMLParser):
    """Collects (row class, cell texts) from the exported document."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[tuple[str, list[str]]] = []
        self._cells: list[str] = []
        self._row_class: str | None = None
        self._in_cell = False
        self._buffer = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self._cells = []
            self._row_class = dict(attrs).get("class")
        elif tag in ("td", "th"):
            self._in_cell = True
            self._buffer = ""

    def handle_endtag(self, tag: str) -> None:
        if tag in ("td", "th"):
            self._in_cell = False
            self._cells.append(self._buffer)
        elif tag == "tr" and self._cells and self._row_class:
            # Only severity-tinted body rows carry a class attribute;
            # the header row (plain <th>) is skipped on purpose.
            self.rows.append((self._row_class, self._cells))
            self._cells = []

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._buffer += data


def test_html_rows_carry_severity_class_and_all_columns() -> None:
    report = _report(_finding(severity="high", summary="top"), _finding(summary="base"))
    parser = _RowParser()
    parser.feed(findings_to_html(report))
    classes = [row[0] for row in parser.rows]
    assert classes == ["high", "info"]  # sorted by severity rank
    assert parser.rows[0][1] == ["high", "bannerprobe", "10.0.0.1", "22", "top"]


def test_html_escapes_hostile_content() -> None:
    finding = _finding(host="<script>alert(1)</script>", summary="a & b <c>")
    doc = findings_to_html(_report(finding))
    assert "<script>" not in doc
    assert "&lt;script&gt;" in doc
    assert "a &amp; b &lt;c&gt;" in doc


def test_html_keeps_formula_cells_as_escaped_text() -> None:
    """HTML escaping already neutralizes formulas; the display stays faithful."""
    doc = findings_to_html(_report(_finding(module="httpprobe", summary="=1+1")))
    assert "<td>=1+1</td>" in doc


def test_html_rejects_unknown_severity() -> None:
    report = _report(_finding(severity="critical"))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown severity 'critical'"):
        findings_to_html(report)


def test_html_empty_report_renders_summary_placeholder() -> None:
    doc = findings_to_html(_report(), title="empty")
    assert "no findings" in doc
    assert "<title>empty</title>" in doc
