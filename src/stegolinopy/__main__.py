"""Run the CLI scanner with `python -m stegolinopy` (and the zipapp entry).
Last updated: 2026-12-28 18:37

What it is for:
    The package-level entry point: `python -m stegolinopy` lands in the
    same cli.main() as the `stegolinopy` console script, so a checkout, an
    installed package and the single-file zipapp built by
    scripts/build_pyz.py all behave identically. The zipapp build copies
    this very module to the archive root as the pyz's __main__.py.

Flow:
    Import cli.main() and hand it the process exit code — nothing else.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import sys

from stegolinopy.cli import main

if __name__ == "__main__":
    sys.exit(main())
