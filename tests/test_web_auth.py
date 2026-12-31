"""Session auth tests: the signed cookie, its gates, the throttle, the routes, and the enforcement.
Last updated: 2026-12-31 20:33

What it is for:
    Pins web/auth.py's contract and the app that now enforces it.
    sign_session mints a well-formed "<expiry>.<mac>" cookie; verify_session
    accepts a fresh one and rejects tampering, the wrong password, expiry,
    and every shape of garbage — always False, never an exception;
    verify_request and client_of read a connection out of an ASGI scope;
    LoginThrottle blocks a client after 5 failures in a 60-second window,
    slides that window, isolates clients, and evicts the oldest beyond its
    bound. The three auth routes are pinned end to end: login mints or
    rejects (with the throttle and the configuration in the way), logout
    clears, and the session probe answers 200 or the keyed 401. Finally the
    enforcement itself: with a password configured, SessionAuthMiddleware
    guards every /api and /ws route outside the public allowlist — gated
    REST and WebSocket connections are denied (401 envelope, pre-accept
    4401), the public routes and the SPA shell stay open, an unknown /api
    path 401s rather than 404s, and every bad cookie is rejected; and
    server.main() refuses a non-loopback bind without a password or
    --insecure.

Flow:
    The primitive cases need no server: the cookie tests inject the clock
    (now=), the throttle tests advance a hand-rolled fake over
    time.monotonic, and the eviction case shrinks the client bound via
    monkeypatch instead of recording 1025 clients. The route and enforcement
    cases drive the real ASGI app through TestClient — secured_client builds
    it with create_app(password=PASSWORD), so the middleware is genuinely
    attached — and the server-policy cases call server.main() with a
    monkeypatched argv, environment, and a stubbed uvicorn.run, so no socket
    is ever bound. Every case is deterministic.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import re
import time
from collections.abc import Iterator

import pytest

# The whole file pulls in the [web] stack (fastapi, starlette, pydantic via
# schemas) — the same guard the sibling web tests use.
pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from stegolinopy.web import auth, server  # noqa: E402
from stegolinopy.web.app import create_app  # noqa: E402

PASSWORD = "correct horse battery staple"

#: The cookie's exact wire shape: an epoch expiry of at most 12 characters
#: with one decimal, a dot, and 32 lowercase hex MAC characters.
_COOKIE_SHAPE = re.compile(r"^\d{1,12}\.\d\.[0-9a-f]{32}$")


def test_sign_session_mints_a_wellformed_cookie() -> None:
    value = auth.sign_session(PASSWORD, now=1_000_000.0, ttl=60)
    assert _COOKIE_SHAPE.match(value), value
    assert value.startswith("1000060.0.")


def test_verify_session_accepts_a_fresh_cookie() -> None:
    value = auth.sign_session(PASSWORD, now=1_000_000.0, ttl=60)
    assert auth.verify_session(PASSWORD, value, now=1_000_005.0)


def test_verify_session_accepts_a_default_ttl_cookie() -> None:
    """The production path: no injected clock, the real 7-day TTL."""
    assert auth.verify_session(PASSWORD, auth.sign_session(PASSWORD))


def test_verify_session_rejects_a_tampered_mac() -> None:
    value = auth.sign_session(PASSWORD, now=1_000_000.0, ttl=60)
    expiry, _, mac = value.rpartition(".")
    flipped = "0" if mac[0] != "0" else "1"
    assert not auth.verify_session(PASSWORD, f"{expiry}.{flipped}{mac[1:]}", now=1_000_005.0)


def test_verify_session_rejects_another_password() -> None:
    value = auth.sign_session(PASSWORD, now=1_000_000.0, ttl=60)
    assert not auth.verify_session(PASSWORD + "x", value, now=1_000_005.0)


def test_verify_session_rejects_an_expired_cookie() -> None:
    value = auth.sign_session(PASSWORD, now=1_000_000.0, ttl=10)
    assert auth.verify_session(PASSWORD, value, now=1_000_009.9)
    assert not auth.verify_session(PASSWORD, value, now=1_000_010.0)
    assert not auth.verify_session(PASSWORD, value, now=1_000_011.0)


GARBAGE = [
    ("empty", ""),
    ("bare dot", "."),
    ("digits only", "123"),
    ("no mac", "1000060.0."),
    ("short mac", "1000060.0." + "a" * 31),
    ("long mac", "1000060.0." + "a" * 33),
    ("non-ascii mac", "1000060.0." + "ä" * 32),
    ("long expiry", "1" * 13 + ".0." + "a" * 32),
    ("not a number", "abc.def." + "a" * 32),
    ("unicode expiry", "١٧٦٧٢٢٥٦٠٠.1." + "a" * 32),
]


@pytest.mark.parametrize(("label", "value"), GARBAGE, ids=[label for label, _ in GARBAGE])
def test_verify_session_rejects_garbage(label: str, value: str) -> None:
    """Every shape of garbage is False, and none of it ever raises."""
    assert not auth.verify_session(PASSWORD, value, now=1_000_000.0)


def test_verify_request_reads_the_session_cookie() -> None:
    value = auth.sign_session(PASSWORD)
    raw = f"{auth.COOKIE_NAME}={value}".encode()
    assert auth.verify_request({"headers": [(b"cookie", raw)]}, PASSWORD)
    assert auth.verify_request({"headers": [(b"Cookie", raw)]}, PASSWORD)
    assert auth.verify_request({"headers": [(b"cookie", b"other=1; " + raw)]}, PASSWORD)
    assert not auth.verify_request({"headers": []}, PASSWORD)
    assert not auth.verify_request({}, PASSWORD)
    assert not auth.verify_request({"headers": [(b"cookie", b"other=1")]}, PASSWORD)


def test_verify_request_rejects_a_tampered_cookie() -> None:
    value = auth.sign_session(PASSWORD)
    expiry, _, mac = value.rpartition(".")
    flipped = "0" if mac[-1] != "0" else "1"
    raw = f"{auth.COOKIE_NAME}={expiry}.{flipped}{mac[:-1]}".encode()
    assert not auth.verify_request({"headers": [(b"cookie", raw)]}, PASSWORD)


def test_client_of_reads_the_peer_or_labels_it() -> None:
    assert auth.client_of({"client": ("10.0.0.5", 51234)}) == "10.0.0.5"
    assert auth.client_of({}) == "unknown"
    assert auth.client_of({"client": None}) == "unknown"


class _FakeClock:
    """A time.monotonic stand-in the tests advance by hand."""

    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def test_throttle_allows_below_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    throttle = auth.LoginThrottle()
    for _ in range(4):
        throttle.record_failure("client")
        assert throttle.retry_after("client") is None


def test_throttle_blocks_at_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    throttle = auth.LoginThrottle()
    for _ in range(5):
        throttle.record_failure("client")
    wait = throttle.retry_after("client")
    assert wait is not None
    assert 0.0 < wait <= 60.0


def test_throttle_window_slides(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    throttle = auth.LoginThrottle()
    for _ in range(5):
        throttle.record_failure("client")
    assert throttle.retry_after("client") is not None
    clock.advance(59.0)
    assert throttle.retry_after("client") is not None
    clock.advance(2.0)
    assert throttle.retry_after("client") is None


def test_throttle_is_per_client(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    throttle = auth.LoginThrottle()
    for _ in range(5):
        throttle.record_failure("one")
    assert throttle.retry_after("one") is not None
    assert throttle.retry_after("two") is None
    throttle.record_failure("two")
    assert throttle.retry_after("two") is None


def test_throttle_evicts_the_oldest_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "_THROTTLE_MAX_CLIENTS", 3)
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock)
    throttle = auth.LoginThrottle()
    for client in ("old", "mid", "new"):
        for _ in range(5):
            throttle.record_failure(client)
        clock.advance(1.0)
    assert throttle.retry_after("old") is not None
    throttle.record_failure("extra")
    assert throttle.retry_after("old") is None, "the oldest client was evicted"
    assert throttle.retry_after("mid") is not None
    assert throttle.retry_after("new") is not None


@pytest.fixture()
def secured_client() -> Iterator[TestClient]:
    """A TestClient on the fully enforced app: a password is configured, so
    SessionAuthMiddleware guards every route outside the public allowlist."""
    with TestClient(create_app(password=PASSWORD)) as client:
        yield client


def test_login_without_a_password_reports_not_configured() -> None:
    with TestClient(create_app()) as client:
        resp = client.post("/api/auth/login", json={"password": PASSWORD})
    assert resp.status_code == 400
    assert resp.json()["error"]["key"] == "web_auth_not_configured"


def test_login_with_a_wrong_password_is_rejected(secured_client: TestClient) -> None:
    resp = secured_client.post("/api/auth/login", json={"password": PASSWORD + "x"})
    assert resp.status_code == 401
    assert resp.json()["error"]["key"] == "web_auth_invalid"
    assert resp.headers.get("set-cookie") is None


def test_login_with_the_password_sets_a_session_cookie(secured_client: TestClient) -> None:
    resp = secured_client.post("/api/auth/login", json={"password": PASSWORD})
    assert resp.status_code == 200
    assert resp.json() == {"authenticated": True}
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith(f"{auth.COOKIE_NAME}=")
    assert f"Max-Age={auth.SESSION_TTL_SECONDS}" in cookie
    assert "Path=/" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie


def test_session_probe_without_a_password_is_authenticated() -> None:
    with TestClient(create_app()) as client:
        resp = client.get("/api/auth/session")
    assert resp.status_code == 200
    assert resp.json() == {"authenticated": True}


def test_session_probe_without_a_cookie_is_required(secured_client: TestClient) -> None:
    resp = secured_client.get("/api/auth/session")
    assert resp.status_code == 401
    assert resp.json()["error"]["key"] == "web_auth_required"


def test_session_probe_after_login_is_authenticated(secured_client: TestClient) -> None:
    login = secured_client.post("/api/auth/login", json={"password": PASSWORD})
    assert login.status_code == 200
    resp = secured_client.get("/api/auth/session")
    assert resp.status_code == 200
    assert resp.json() == {"authenticated": True}


def test_logout_clears_the_session(secured_client: TestClient) -> None:
    secured_client.post("/api/auth/login", json={"password": PASSWORD})
    resp = secured_client.post("/api/auth/logout")
    assert resp.status_code == 204
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith(f"{auth.COOKIE_NAME}=")
    assert "Max-Age=0" in cookie
    assert secured_client.get("/api/auth/session").status_code == 401


def test_logout_without_a_session_is_idempotent(secured_client: TestClient) -> None:
    assert secured_client.post("/api/auth/logout").status_code == 204
    assert secured_client.post("/api/auth/logout").status_code == 204


def test_login_throttles_repeated_failures(secured_client: TestClient) -> None:
    for _ in range(5):
        wrong = secured_client.post("/api/auth/login", json={"password": "wrong"})
        assert wrong.status_code == 401
    resp = secured_client.post("/api/auth/login", json={"password": PASSWORD})
    assert resp.status_code == 429
    body = resp.json()["error"]
    assert body["key"] == "web_auth_throttled"
    assert body["params"]["seconds"] >= 1
    assert int(resp.headers["retry-after"]) >= 1


def test_login_rejects_an_oversized_password() -> None:
    with TestClient(create_app()) as client:
        resp = client.post("/api/auth/login", json={"password": "a" * 1025})
    assert resp.status_code == 422
    body = resp.json()["error"]
    assert body["key"] == "invalid_request"
    assert body["params"]["field"] == "password"


# --- enforcement: SessionAuthMiddleware guarding a configured app ------------


def test_gated_scans_route_is_denied_while_locked(secured_client: TestClient) -> None:
    resp = secured_client.get("/api/scans")
    assert resp.status_code == 401
    error = resp.json()["error"]
    assert error["key"] == "web_auth_required"
    assert error["params"] == {}
    assert error["message"]


def test_gated_history_route_is_denied_while_locked(secured_client: TestClient) -> None:
    assert secured_client.get("/api/history").status_code == 401


def test_scans_post_is_denied_while_locked(secured_client: TestClient) -> None:
    resp = secured_client.post("/api/scans", json={"spec": "127.0.0.1"})
    assert resp.status_code == 401
    assert resp.json()["error"]["key"] == "web_auth_required"


def test_unknown_api_route_is_denied_not_missing(secured_client: TestClient) -> None:
    # A locked server 401s an unknown /api path instead of 404ing it, so the
    # denial does not leak which routes exist.
    resp = secured_client.get("/api/nope")
    assert resp.status_code == 401
    assert resp.json()["error"]["key"] == "web_auth_required"


def test_public_health_stays_open_while_locked(secured_client: TestClient) -> None:
    assert secured_client.get("/api/health").status_code == 200


def test_public_i18n_stays_open_while_locked(secured_client: TestClient) -> None:
    # i18n is public so the login overlay can localize before sign-in.
    assert secured_client.get("/api/i18n").status_code == 200
    assert secured_client.get("/api/i18n/en").status_code == 200
    assert secured_client.get("/api/i18n/de").status_code == 200


def test_spa_shell_stays_open_while_locked(secured_client: TestClient) -> None:
    # The login overlay lives inside the bundle, so "/" must answer.
    assert secured_client.get("/").status_code == 200


def test_authenticated_request_passes_the_middleware(secured_client: TestClient) -> None:
    login = secured_client.post("/api/auth/login", json={"password": PASSWORD})
    assert login.status_code == 200
    assert secured_client.get("/api/scans").status_code == 200
    assert secured_client.get("/api/history").status_code == 200


def _deny_status(client: TestClient, value: str) -> int:
    """Set one cookie value, then report the status of a gated GET."""
    client.cookies.set(auth.COOKIE_NAME, value, domain="testserver", path="/")
    return client.get("/api/scans").status_code


def test_tampered_cookie_is_denied(secured_client: TestClient) -> None:
    value = auth.sign_session(PASSWORD)
    expiry, _, mac = value.rpartition(".")
    flipped = "0" if mac[0] != "0" else "1"
    assert _deny_status(secured_client, f"{expiry}.{flipped}{mac[1:]}") == 401


def test_expired_cookie_is_denied(secured_client: TestClient) -> None:
    # Signed for a window that closed long before the real clock reaches it.
    value = auth.sign_session(PASSWORD, now=1_000_000.0, ttl=10)
    assert _deny_status(secured_client, value) == 401


def test_cookie_from_another_password_is_denied(secured_client: TestClient) -> None:
    assert _deny_status(secured_client, auth.sign_session(PASSWORD + "x")) == 401


@pytest.mark.parametrize(
    "value",
    ["garbage", ".", "123", "1" * 5000],
    ids=["word", "dot", "digits", "long-digits"],
)
def test_garbage_cookie_is_denied_on_a_gated_route(secured_client: TestClient, value: str) -> None:
    # The primitive cases prove verify_session rejects these; this proves the
    # middleware turns that into a 401 on a real route without raising.
    assert _deny_status(secured_client, value) == 401


# --- enforcement: the WebSocket gate -----------------------------------------


def test_unauthenticated_websocket_is_denied_with_4401(secured_client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as excinfo, secured_client.websocket_connect(
        "/ws/scans/nope"
    ):
        pass
    assert excinfo.value.code == 4401
    assert excinfo.value.reason == "unauthorized"


def test_authenticated_websocket_reaches_the_route(secured_client: TestClient) -> None:
    # Log in so the cookie jar carries the session, then open a WS to an
    # unknown job: the middleware lets it through and the route denies with its
    # own 4404 — proof the auth gate runs before the route, not after.
    assert secured_client.post("/api/auth/login", json={"password": PASSWORD}).status_code == 200
    with pytest.raises(WebSocketDisconnect) as excinfo, secured_client.websocket_connect(
        "/ws/scans/nope"
    ):
        pass
    assert excinfo.value.code == 4404
    assert excinfo.value.reason == "unknown job"


# --- enforcement: server.main()'s bind policy --------------------------------


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("localhost", True),
        ("localhost.localdomain", True),
        ("0.0.0.0", False),
        ("10.0.0.5", False),
        ("example.com", False),
        ("", False),
        ("LOCALHOST", False),
    ],
)
def test_is_loopback_bind(host: str, loopback: bool) -> None:
    assert server._is_loopback_bind(host) is loopback


def test_main_refuses_a_non_loopback_bind_without_a_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("STEGOLINOPYPY_WEB_PASSWORD", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        server.main(["--host", "0.0.0.0"])
    assert excinfo.value.code == 2


def test_main_refuses_a_non_loopback_bind_with_an_empty_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # docker-compose passes an empty value when the password is unset, so the
    # refusal must treat "" exactly like unset.
    monkeypatch.setenv("STEGOLINOPYPY_WEB_PASSWORD", "")
    with pytest.raises(SystemExit) as excinfo:
        server.main(["--host", "0.0.0.0"])
    assert excinfo.value.code == 2


def test_main_insecure_allows_a_non_loopback_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STEGOLINOPYPY_WEB_PASSWORD", raising=False)
    hosts: list[str] = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: hosts.append(kw["host"]))
    assert server.main(["--host", "0.0.0.0", "--insecure"]) == 0
    assert hosts == ["0.0.0.0"]


def test_main_password_allows_a_non_loopback_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STEGOLINOPYPY_WEB_PASSWORD", PASSWORD)
    hosts: list[str] = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: hosts.append(kw["host"]))
    assert server.main(["--host", "0.0.0.0"]) == 0
    assert hosts == ["0.0.0.0"]


def test_main_defaults_to_loopback_without_a_password(monkeypatch: pytest.MonkeyPatch) -> None:
    # The default bind is loopback, which needs neither a password nor --insecure.
    monkeypatch.delenv("STEGOLINOPYPY_WEB_PASSWORD", raising=False)
    hosts: list[str] = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: hosts.append(kw["host"]))
    assert server.main([]) == 0
    assert hosts == ["127.0.0.1"]


# --- enforcement: the no-password app keeps today's behavior -----------------


def test_no_password_app_keeps_gated_routes_open() -> None:
    with TestClient(create_app()) as client:
        assert client.get("/api/scans").status_code == 200
        assert client.get("/api/history").status_code == 200
        # Without a password the middleware is absent, so an unknown /api path
        # falls through to the SPA catch-all's JSON 404.
        assert client.get("/api/nope").status_code == 404
