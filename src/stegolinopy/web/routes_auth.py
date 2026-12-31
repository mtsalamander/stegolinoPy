"""The auth routes: login, logout, and the session boot probe.
Last updated: 2026-12-31 20:33

What it is for:
    The web surface of session auth — the three endpoints the SPA talks to
    before anything else: prove the shared password and mint the session
    cookie, clear that cookie, and answer the boot probe that tells the SPA
    whether this browser is signed in. Enforcement deliberately lives
    elsewhere: once a password exists, the middleware in auth.py guards the
    rest of the app; these routes stay reachable while locked so the login
    overlay can work.

Flow:
    POST /login checks the configuration first, then the throttle (a locked
    client cannot probe further), then compares the passwords in constant
    time on bytes — compare_digest rejects non-ASCII str — and on success
    mints the cookie with the primitives' attributes; a wrong password
    records the failure and never clears the window. POST /logout always
    answers 204 with a cleared cookie: idempotent, no session required.
    GET /session answers the probe — authenticated when no password is
    configured or the cookie verifies, else the keyed 401.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import hmac
import math
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from stegolinopy.web import auth
from stegolinopy.web.schemas import LoginIn, error_detail

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
async def login(body: LoginIn, request: Request) -> Response:
    """Prove the shared password; on success, set the session cookie."""
    password: str | None = request.app.state.password
    if not password:
        raise HTTPException(status_code=400, detail=error_detail("web_auth_not_configured"))
    client = auth.client_of(request.scope)
    throttle: auth.LoginThrottle = request.app.state.login_throttle
    wait = throttle.retry_after(client)
    if wait is not None:
        # Retry-After cannot ride an HTTPException, so the throttled reply
        # is built by hand — the same envelope as every other error.
        seconds = max(1, math.ceil(wait))
        return JSONResponse(
            status_code=429,
            content={"error": error_detail("web_auth_throttled", {"seconds": seconds})},
            headers={"Retry-After": str(seconds)},
        )
    if not hmac.compare_digest(body.password.encode(), password.encode()):
        throttle.record_failure(client)
        raise HTTPException(status_code=401, detail=error_detail("web_auth_invalid"))
    response = JSONResponse({"authenticated": True})
    response.set_cookie(
        auth.COOKIE_NAME,
        auth.sign_session(password),
        max_age=auth.SESSION_TTL_SECONDS,
        path="/",
        httponly=True,
        samesite="strict",
    )
    return response


@router.post("/logout", status_code=204)
async def logout() -> Response:
    """Clear the session cookie; idempotent, always 204."""
    response = Response(status_code=204)
    response.set_cookie(auth.COOKIE_NAME, "", max_age=0, path="/", httponly=True, samesite="strict")
    return response


@router.get("/session")
async def session(request: Request) -> dict[str, Any]:
    """The SPA's boot probe: is this browser signed in?"""
    password: str | None = request.app.state.password
    if password and not auth.verify_request(request.scope, password):
        raise HTTPException(status_code=401, detail=error_detail("web_auth_required"))
    return {"authenticated": True}
