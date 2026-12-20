"""Orchestration: target parsing and the scan runner.
Last updated: 2026-12-20 09:45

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
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from .restriction import (
    PRIVATE_RANGES,
    RestrictionPolicy,
    ScanPolicyError,
    default_policy,
    is_private,
    parse_cidr_list,
)
from .runner import ScanRunner
from .targets import parse_targets

__all__ = [
    "PRIVATE_RANGES",
    "RestrictionPolicy",
    "ScanPolicyError",
    "ScanRunner",
    "default_policy",
    "is_private",
    "parse_cidr_list",
    "parse_targets",
]
