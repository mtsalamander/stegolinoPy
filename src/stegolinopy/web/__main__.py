"""Run the web app: python -m stegolinopy.web [--host H] [--port P].
Last updated: 2026-12-29 19:42
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from stegolinopy.web.server import main

if __name__ == "__main__":
    raise SystemExit(main())
