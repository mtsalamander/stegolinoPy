"""Session auth primitives: the signed cookie, its gates, the throttle.
Last updated: 2026-12-31 20:33

What it is for:
    The web app's authentication building blocks: the HMAC-signed session
    cookie and its checks, the ASGI-scope credential readers, the
    enforcement middleware, and the login throttle. One module, so the auth
    routes and the middleware share a single source of truth.

Cookie:
    Value "<expires>.<mac>": the epoch expiry with one decimal, then the
    first 16 bytes (32 hex chars) of HMAC-SHA256 over that exact expiry
    string. The key is SHA-256 of a versioned prefix and the password, so
    rotating the password invalidates every live session — stateless by
    design. Sessions live 7 days; the cookie is set Path=/, HttpOnly,
    SameSite=Strict, Max-Age=604800 and deliberately without the Secure
    flag, because the default deployment is plain-HTTP loopback.

Flow:
    verify_session() never raises: garbage, wrong shapes, non-ASCII MACs and
    expired values are all False — the length caps keep hostile input away
    from the hash, and compare_digest (preconditioned on an ASCII MAC) is
    the real gate. The middleware denies HTTP with the standard keyed
    envelope (web_auth_required) and a WebSocket with a pre-accept close
    4401, the same shapes the route-level denials use. The throttle keeps a
    bounded sliding window of failure timestamps per client; no lock,
    because the event loop runs one task at a time and nothing between the
    check and the append awaits.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections import deque

from starlette.types import ASGIApp, Receive, Scope, Send

from stegolinopy.web.schemas import error_detail

COOKIE_NAME = "stegolinopy_session"
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60
_KEY_PREFIX = "stegolinopy-web-session-v1"
_MAC_HEX_LEN = 32
_EXPIRY_MAX_CHARS = 12

_THROTTLE_MAX_FAILURES = 5
_THROTTLE_WINDOW = 60.0
_THROTTLE_MAX_CLIENTS = 1024


def _session_key(password: str) -> bytes:
    """The HMAC key for one password: SHA-256 under a versioned prefix."""
    return hashlib.sha256(f"{_KEY_PREFIX}\0{password}".encode()).digest()


def sign_session(password: str, *, now: float | None = None, ttl: int = SESSION_TTL_SECONDS) -> str:
    """Mint a fresh cookie value: the expiry, a dot, and the MAC of both.

    `now` and `ttl` are injectable so tests can pin the expiry exactly.
    """
    expires = (time.time() if now is None else now) + ttl
    expiry = f"{expires:.1f}"
    mac = hmac.new(_session_key(password), expiry.encode(), hashlib.sha256).hexdigest()
    return f"{expiry}.{mac[:_MAC_HEX_LEN]}"


def verify_session(password: str, value: str, *, now: float | None = None) -> bool:
    """True iff `value` is a live, untampered cookie signed for this password.

    Anything else — garbage, wrong shapes, expiry — is False; nothing in
    here ever raises.
    """
    expiry, sep, mac = value.rpartition(".")
    if not sep or not 0 < len(expiry) <= _EXPIRY_MAX_CHARS:
        return False
    if len(mac) != _MAC_HEX_LEN or not mac.isascii():
        return False
    try:
        expires = float(expiry)
    except ValueError:
        return False
    if not (time.time() if now is None else now) < expires:
        return False
    expected = hmac.new(_session_key(password), expiry.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, expected[:_MAC_HEX_LEN])


def verify_request(scope: Scope, password: str) -> bool:
    """The session cookie of one ASGI scope, verified against the password."""
    for name, raw in scope.get("headers", []):
        if name.lower() != b"cookie":
            continue
        for piece in raw.decode("latin-1").split(";"):
            key, _, val = piece.strip().partition("=")
            if key == COOKIE_NAME:
                return verify_session(password, val)
    return False


def client_of(scope: Scope) -> str:
    """The throttle's key for one connection: the peer address, or a label."""
    client = scope.get("client")
    return client[0] if client else "unknown"


_PUBLIC_EXACT = frozenset(
    {"/api/health", "/api/i18n", "/api/auth/login", "/api/auth/logout", "/api/auth/session"}
)
_PUBLIC_PREFIXES = ("/api/i18n/",)


def _guards(path: str) -> bool:
    """True for every /api/ path minus the public allowlist, and every /ws/ path."""
    if path.startswith("/api/"):
        return not (path in _PUBLIC_EXACT or path.startswith(_PUBLIC_PREFIXES))
    return path.startswith("/ws/")


class SessionAuthMiddleware:
    """The enforcement gate — pure ASGI, so WebSocket scopes are guarded too.

    BaseHTTPMiddleware cannot do this job: it passes non-http scopes straight
    through, which would leave the live feeds open. Denials mirror the
    route-level ones — HTTP gets the keyed web_auth_required envelope, a
    WebSocket a pre-accept close 4401.
    """

    def __init__(self, app: ASGIApp, password: str) -> None:
        self.app = app
        self.password = password

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        guarded = scope["type"] in ("http", "websocket") and _guards(scope.get("path", ""))
        if guarded and not verify_request(scope, self.password):
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 4401, "reason": "unauthorized"})
            else:
                body = json.dumps({"error": error_detail("web_auth_required")}).encode()
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


class LoginThrottle:
    """A bounded sliding-window failure counter per client.

    No lock: the event loop runs one task at a time and nothing between the
    check and the append awaits, so the pair is atomic by construction.
    Only failures are counted — a successful login never touches the window.
    """

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = {}

    def retry_after(self, client: str) -> float | None:
        """Seconds until this client may try again, or None if it may now."""
        bucket = self._failures.get(client)
        if bucket is None:
            return None
        now = time.monotonic()
        while bucket and now - bucket[0] >= _THROTTLE_WINDOW:
            bucket.popleft()
        if not bucket:
            del self._failures[client]
            return None
        if len(bucket) < _THROTTLE_MAX_FAILURES:
            return None
        return max(0.0, _THROTTLE_WINDOW - (now - bucket[0]))

    def record_failure(self, client: str) -> None:
        """Log one failed login for this client, evicting the oldest over the bound."""
        self._failures.setdefault(client, deque()).append(time.monotonic())
        if len(self._failures) > _THROTTLE_MAX_CLIENTS:
            stale = min(self._failures, key=lambda c: self._failures[c][-1])
            del self._failures[stale]
