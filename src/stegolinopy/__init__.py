"""Public API of stegolinopy: a modular network scanner (stdlib only).
Last updated: 2026-12-28 21:40

What it is for:
    The package entry point: exposes the pieces external users need
    (parse_targets, ScanRunner, default_registry, format_text, format_json)
    so `import stegolinopy` gives you a working scanner without reaching into
    subpackages.

Flow:
    parse_targets(spec) turns one range spec (start-end IPs, a CIDR, or a
    single IP) into Target objects, ScanRunner fans them out to modules with
    bounded concurrency, and the format_* functions render the resulting
    ScanReport as text or JSON.

    This module is also the single source of truth for the package version
    (read by pyproject.toml via dynamic metadata).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

# Importing the translation modules registers the language tables.
from stegolinopy import translations_de as _translations_de  # noqa: F401
from stegolinopy import translations_en as _translations_en  # noqa: F401
from stegolinopy import translations_fr as _translations_fr  # noqa: F401
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.engine.targets import parse_targets
from stegolinopy.modules import default_registry
from stegolinopy.output.reporters import format_json, format_text

__version__ = "0.4.0"
__author__ = "mtsalamander"

__all__ = [
    "parse_targets",
    "ScanRunner",
    "default_registry",
    "format_json",
    "format_text",
]
