"""Public API of netprobe: a modular network scanner (stdlib only).

What it is for:
    The package entry point: exposes the pieces external users need
    (parse_targets, ScanRunner, default_registry, format_text, format_json)
    so `import netprobe` gives you a working scanner without reaching into
    subpackages.

Flow:
    parse_targets() turns user input into Target objects, ScanRunner fans
    them out to modules with bounded concurrency, and the format_* functions
    render the resulting ScanReport as text or JSON.

    This module is also the single source of truth for the package version
    (read by pyproject.toml via dynamic metadata).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

# Importing the translation modules registers the language tables.
from netprobe import translations_de as _translations_de  # noqa: F401
from netprobe import translations_en as _translations_en  # noqa: F401
from netprobe.engine.runner import ScanRunner
from netprobe.engine.targets import parse_targets
from netprobe.modules import default_registry
from netprobe.output.reporters import format_json, format_text

__version__ = "0.1.0"
__author__ = "mtsalamander"

__all__ = [
    "parse_targets",
    "ScanRunner",
    "default_registry",
    "format_json",
    "format_text",
]
