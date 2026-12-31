"""Web app entry point: stegolinopy-web / python -m stegolinopy.web.
Last updated: 2026-12-31 20:33

What it is for:
    Parses --host/--port/--insecure, reads the shared password from the
    environment, and starts uvicorn with the FastAPI app.

Flow:
    main(argv) -> parse args -> resolve the password -> enforce the bind
    policy -> create_app(password=...) -> uvicorn.run(). The password comes
    from STEGOLINOPYPY_WEB_PASSWORD (empty or unset = none). Policy: a
    non-loopback --host with no password and no --insecure refuses to start
    (SystemExit via parser.error) — an unauthenticated app must never be
    exposed to a network interface by accident. The default binds 127.0.0.1,
    which stays auth-free so a single-user local run needs no setup; the
    Docker image binds 0.0.0.0 and so requires the password or --insecure.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import argparse
import ipaddress
import os

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765


def _is_loopback_bind(host: str) -> bool:
    """True for a loopback IP or the localhost name — the auth-free binds."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in {"localhost", "localhost.localdomain"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stegolinopy-web",
        description="Run the stegolinopy web app (local scan dashboard).",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=(
            f"interface to bind (default: {DEFAULT_HOST}). A non-loopback host "
            "needs STEGOLINOPYPY_WEB_PASSWORD set, or --insecure to run without "
            "authentication."
        ),
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT,
        help=f"port to bind (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help=(
            "allow a non-loopback bind without a password; exposes the "
            "unauthenticated app to your network (not recommended)"
        ),
    )
    args = parser.parse_args(argv)

    password = os.environ.get("STEGOLINOPYPY_WEB_PASSWORD") or None
    if not _is_loopback_bind(args.host) and password is None and not args.insecure:
        parser.error(
            "a non-loopback --host needs STEGOLINOPYPY_WEB_PASSWORD set, "
            "or --insecure to run without authentication"
        )

    try:
        import uvicorn

        from stegolinopy.web.app import create_app
    except ImportError:
        parser.error("the web app needs the [web] extra: pip install 'stegolinopy[web]'")
    uvicorn.run(create_app(password=password), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
