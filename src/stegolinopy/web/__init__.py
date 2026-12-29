"""Web app: FastAPI backend + bundled React SPA (the optional [web] extra).
Last updated: 2026-12-29 19:42

What it is for:
    A local web front end for the scan engine, living in parallel with the
    tkinter GUI. This package deliberately does NOT import FastAPI at import
    time, so `import stegolinopy` and the stdlib-only core stay free of web
    dependencies; only the server/app/route modules pull in the [web] extra.

Flow:
    server.py (CLI entry) -> app.py (FastAPI factory) -> routes_*.py (REST)
    and the WebSocket feed in routes_scans.py -> jobs.py (scan lifecycle on
    the server's own asyncio loop) -> the shared, Tk-free engine (engine/,
    core/, modules/, analysis/, history.py, profiles.py, output/, i18n.py).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------
