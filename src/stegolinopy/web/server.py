"""Web app entry point: stegolinopy-web / python -m stegolinopy.web.
Last updated: 2026-12-29 19:42

What it is for:
    Parses --host/--port and starts uvicorn with the FastAPI app.

Flow:
    main(argv) -> create_app() -> uvicorn.run(). The default binds
    127.0.0.1 — Phase 1 ships no auth, so only this machine can reach the
    app. The Docker image overrides with --host 0.0.0.0; binding to a
    network interface without a firewall/reverse proxy in front is not
    supported.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import argparse

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stegolinopy-web",
        description="Run the stegolinopy web app (local scan dashboard).",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=(
            f"interface to bind (default: {DEFAULT_HOST}, loopback only; "
            "0.0.0.0 exposes the unauthenticated app to your network)"
        ),
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT,
        help=f"port to bind (default: {DEFAULT_PORT})",
    )
    args = parser.parse_args(argv)
    try:
        import uvicorn

        from stegolinopy.web.app import create_app
    except ImportError:
        parser.error("the web app needs the [web] extra: pip install 'stegolinopy[web]'")
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
