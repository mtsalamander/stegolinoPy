"""Console logging setup for all stegolinopy entry points (CLI and GUIs).
Last updated: 2026-12-20 09:45

What it is for:
    One place that configures the root logger so every entry point writes
    comprehensive logs to the console: timestamps, level, logger name, and
    message. Without this, GUI processes emit nothing (no basicConfig call)
    and CLI --verbose only shows DEBUG.

Flow:
    setup_logging(level) configures the root logger with a stderr handler
    and forces every stegolinopy.* logger to the given level. Entry points call
    it once at startup: CLI passes DEBUG with --verbose, INFO otherwise;
    GUIs pass INFO. Level can be overridden with STEGOLINOPYPY_LOG_LEVEL.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import logging
import os
import sys

_LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
_DATE_FORMAT = "%H:%M:%S"


_LEVEL_NAMES = {
    "critical": logging.CRITICAL,
    "error": logging.ERROR,
    "warning": logging.WARNING,
    "info": logging.INFO,
    "debug": logging.DEBUG,
    "notset": logging.NOTSET,
}


def _level_from_env(default: int) -> int:
    """STEGOLINOPYPY_LOG_LEVEL overrides the level (e.g. 'debug', '10')."""
    raw = os.environ.get("STEGOLINOPYPY_LOG_LEVEL", "").strip().lower()
    if not raw:
        return default
    if raw.isdigit():
        return int(raw)
    return _LEVEL_NAMES.get(raw, default)


def setup_logging(level: int = logging.INFO, stream=sys.stderr) -> logging.Logger:
    """Configure the root logger for console output; return the stegolinopy logger.

    Idempotent: repeated calls reconfigure the same handler instead of adding
    duplicates. Level is clamped to at least DEBUG so module-level debug logs
    are always available when the root logger is set to DEBUG.
    """
    level = _level_from_env(level)
    root = logging.getLogger()
    root.setLevel(level)

    handler = next((h for h in root.handlers if getattr(h, "_stegolinopy", False)), None)
    if handler is None:
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT))
        handler._stegolinopy = True  # type: ignore[attr-defined]
        root.addHandler(handler)
    handler.setLevel(level)

    # Keep stegolinopy's own loggers from being silenced by a higher root level.
    np = logging.getLogger("stegolinopy")
    np.setLevel(level)
    np.propagate = True
    return np
