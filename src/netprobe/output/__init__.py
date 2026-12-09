"""Report formatters.

What it is for:
    Rendering a ScanReport for humans (text) and machines (JSON).

Flow:
    format_text(report) -> one line per finding plus a summary line.
    format_json(report) -> report.to_json() (captures hex-encoded).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from .reporters import format_json, format_text

__all__ = ["format_json", "format_text"]