"""Pydantic request models and the shared error-envelope vocabulary.
Last updated: 2026-12-31 20:33

What it is for:
    The web layer's shared vocabulary: the request-body models (ProfileIn
    for timing templates; ScanRequest and PolicyIn for scans; DevicesIn for
    discovery; LoginIn for the auth handshake; SelfTestIn for the built-in
    self-test) and error_detail(), the one place that builds the
    {"key", "params", "message"} payload every HTTPException carries — so
    app.py's handler always emits the same envelope.

Flow:
    Routes raise HTTPException(status, detail=error_detail(key, params));
    app.py's exception handler turns that detail into the JSON error
    envelope. message is the tr()-formatted English fallback; the SPA
    translates from key + params. Params must be JSON-serializable.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from typing import Annotated, Any

from pydantic import BaseModel, Field, StringConstraints

from stegolinopy.core.models import DEFAULT_CONCURRENCY
from stegolinopy.i18n import tr


def error_detail(key: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """The HTTPException detail carrying one error's i18n coordinates."""
    resolved: dict[str, Any] = params or {}
    return {"key": key, "params": resolved, "message": tr(key, **resolved)}


class ProfileIn(BaseModel):
    """POST /api/profiles body: one timing template to save.

    Value bounds are deliberately not pydantic constraints — the route
    checks them and raises keyed 400s the SPA can translate; pydantic only
    guards the JSON shapes (types).
    """

    name: str
    timeout: float
    concurrency: int


class PolicyIn(BaseModel):
    """The scan-restriction part of a ScanRequest: mode + CIDR lists."""

    mode: str = "private"
    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    """POST /api/scans and POST /api/scans/validate body.

    Only JSON shapes are guarded here. Every semantic bound (timeout,
    concurrency, policy lists, module names) is checked by the route, which
    raises the keyed 400s the SPA translates — the same division of labour
    as ProfileIn. `spec` is the one required field (a missing key leaves as
    a 422 invalid_request with field "spec"); an empty `modules` stays
    empty so the route's select_module error — the GUI's — is what a
    module-less body hits.
    """

    spec: str
    ports: list[str] | None = None
    timeout: float = 2.0
    concurrency: int = DEFAULT_CONCURRENCY
    modules: list[str] = Field(default_factory=list)
    policy: PolicyIn = Field(default_factory=PolicyIn)


class DevicesIn(BaseModel):
    """POST /api/devices body: the CIDR cover plus the discovery's timing.

    One addition to ScanRequest's division of labour: the networks list is
    resource-capped here — 32 CIDRs of at most 64 characters each — so an
    oversized body is a keyed 422 from the app's validation handler before
    the route runs. The semantic bounds (an empty list, an unparseable CIDR,
    the timing ranges) stay route-side keyed 400s. The restriction policy is
    deliberately not a field: discovery always probes with a server-side
    private policy.
    """

    networks: Annotated[list[Annotated[str, StringConstraints(max_length=64)]], Field(max_length=32)]
    timeout: float = 2.0
    concurrency: int = DEFAULT_CONCURRENCY


class SelfTestIn(BaseModel):
    """POST /api/selftest body: an optional module subset to exercise.

    `modules` stays nullable rather than defaulting to the registry's list so
    "every module" and "the client did not say" are one and the same request.
    """

    modules: list[str] | None = None


class LoginIn(BaseModel):
    """POST /api/auth/login body: the shared password.

    The cap is the whole constraint here: a missing or over-long password is
    a keyed 422 from the app's validation handler, while every semantic
    outcome — not configured, throttled, wrong password — is a route-side
    keyed error the SPA translates.
    """

    password: Annotated[str, StringConstraints(max_length=1024)]
