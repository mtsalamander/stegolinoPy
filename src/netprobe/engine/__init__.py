"""Orchestration: target parsing and the scan runner.

What it is for:
    The engine layer: turns user input into Targets (targets.py) and executes
    modules against them with bounded concurrency and error isolation
    (runner.py).

Flow:
    parse_targets() -> list[Target]; ScanRunner(modules).run(targets, ctx)
    -> ScanReport.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from .runner import ScanRunner
from .targets import parse_targets

__all__ = ["ScanRunner", "parse_targets"]