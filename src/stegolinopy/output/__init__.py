"""Report formatters.
Last updated: 2026-12-25 23:55

What it is for:
    Rendering a ScanReport for humans (text) and machines (JSON, CSV,
    HTML), and writing the collected wire captures to a libpcap file.

Flow:
    format_text(report) -> one line per finding plus a summary line.
    format_json(report) -> report.to_json() (captures hex-encoded).
    findings_to_csv(report) / findings_to_html(report) -> portable files
    (see output.csvhtml).
    findings_to_pcap(findings) -> libpcap bytes (see output.pcap).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from .csvhtml import findings_to_csv, findings_to_html
from .pcap import count_pcap_packets, findings_to_pcap
from .reporters import format_json, format_text

__all__ = [
    "count_pcap_packets",
    "findings_to_csv",
    "findings_to_html",
    "findings_to_pcap",
    "format_json",
    "format_text",
]
