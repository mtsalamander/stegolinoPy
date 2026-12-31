"""FastAPI app factory for the stegolinopy web app.
Last updated: 2026-12-31 20:33

What it is for:
    Builds the ASGI app: the REST routers and the bundled React SPA. Every
    error leaves through one envelope so the SPA has a single shape to
    handle: {"error": {key, params, message}} — key/params are the engine's
    i18n coordinates, message the English fallback.

Flow:
    create_app() builds the app with a lifespan that owns the three stores:
    the JobManager and the DeviceManager (live scans and live device
    discovery are hard-stopped) and the HistoryStore (closed). It seeds the
    auth state — the shared password (None until one is configured) and the
    login throttle — and, when a password is set, attaches
    SessionAuthMiddleware so every /api and /ws route outside the public
    allowlist demands a valid session. Neither needs a shutdown. It
    registers the routers — meta, scans and its WS feed, devices and its WS
    feed, import, self-test, CVE, flow/pipeline, history, auth — then the
    error handlers (an HTTPException leaves as the envelope; a pydantic
    RequestValidationError becomes a keyed 422 envelope), then a catch-all
    route that serves the built SPA from static/ (FileResponse for real
    files, index.html for unknown page paths — the SPA's client-side router
    takes it from there). When the built assets are missing (a source
    checkout that never ran npm run build), the app still starts and
    answers "/" with a translated web_static_missing hint instead of
    crashing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from stegolinopy import __version__
from stegolinopy.history import HistoryStore
from stegolinopy.i18n import tr
from stegolinopy.web import (
    routes_auth,
    routes_cve,
    routes_devices,
    routes_flow,
    routes_history,
    routes_import,
    routes_meta,
    routes_scans,
    routes_selftest,
)
from stegolinopy.web.auth import LoginThrottle, SessionAuthMiddleware
from stegolinopy.web.devices import DeviceManager
from stegolinopy.web.jobs import JobManager

#: Directory holding the built SPA, shipped inside the package.
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _envelope(key: str, params: dict[str, Any], message: str, status: int) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"key": key, "params": params, "message": message}},
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Own the stores for the app's lifetime: stop live work, close history."""
    app.state.jobs = JobManager()
    app.state.devices = DeviceManager()
    app.state.history = HistoryStore()
    yield
    await app.state.jobs.shutdown()
    await app.state.devices.shutdown()
    app.state.history.close()


def create_app(*, static_dir: Path | None = None, password: str | None = None) -> FastAPI:
    """Build the ASGI app; static_dir overrides the bundled SPA location, and
    a non-None password turns on session auth."""
    app = FastAPI(
        title="stegolinopy",
        version=__version__,
        description="A modular network scanner — local web app.",
        lifespan=lifespan,
    )
    app.state.password = password
    app.state.login_throttle = LoginThrottle()
    if password:
        # A configured password guards every route outside the public allowlist.
        app.add_middleware(SessionAuthMiddleware, password=password)
    app.include_router(routes_meta.router)
    app.include_router(routes_scans.router)
    app.include_router(routes_scans.ws_router)
    app.include_router(routes_devices.router)
    app.include_router(routes_devices.ws_router)
    app.include_router(routes_import.router)
    app.include_router(routes_selftest.router)
    app.include_router(routes_cve.router)
    app.include_router(routes_flow.router)
    app.include_router(routes_flow.pipeline_router)
    app.include_router(routes_history.router)
    app.include_router(routes_auth.router)

    static = static_dir if static_dir is not None else STATIC_DIR
    index = static / "index.html"

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        detail: Any = exc.detail
        if isinstance(detail, dict) and "key" in detail:
            return _envelope(
                str(detail.get("key", "")),
                dict(detail.get("params", {})),
                str(detail.get("message", "")),
                exc.status_code,
            )
        return _envelope("", {}, str(detail), exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # A malformed body (wrong types, unparseable JSON) leaves as the same
        # envelope with status 422, keyed so the SPA can translate it.
        errors = exc.errors()
        first = errors[0] if errors else {}
        parts = [str(part) for part in first.get("loc", ()) if part != "body"]
        field = ".".join(parts) or "body"
        reason = str(first.get("msg", ""))
        return _envelope(
            "invalid_request",
            {"field": field, "reason": reason},
            tr("invalid_request", field=field, reason=reason),
            422,
        )

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str) -> Any:
        # API/WS paths never fall through to the SPA: they answer JSON 404.
        if full_path.startswith(("api/", "ws/")):
            return _envelope("not_found", {}, tr("not_found"), 404)
        candidate = (static / full_path).resolve()
        if not candidate.is_relative_to(static.resolve()):
            return _envelope("not_found", {}, tr("not_found"), 404)
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        if index.is_file():
            return FileResponse(index)
        return _envelope(
            "web_static_missing",
            {},
            tr("web_static_missing", static_dir=str(static)),
            503,
        )

    return app
