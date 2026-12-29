"""Orchestration: target parsing and the scan runner.
Last updated: 2026-12-28 21:40

What it is for:
    The engine layer: turns one user range spec (start-end range, CIDR, or
    bare IP) into Targets (targets.py) and executes modules against them with
    bounded concurrency and error isolation (runner.py).

Flow:
    parse_targets(spec) -> list[Target]; ScanRunner(modules).run(targets, ctx)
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
from .targets import ScanInputError, covering_networks, parse_range_spec, parse_targets

__all__ = [
    "PRIVATE_RANGES",
    "RestrictionPolicy",
    "ScanInputError",
    "ScanPolicyError",
    "ScanRunner",
    "covering_networks",
    "default_policy",
    "is_private",
    "parse_cidr_list",
    "parse_range_spec",
    "parse_targets",
]
