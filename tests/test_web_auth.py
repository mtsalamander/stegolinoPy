"""Session auth primitive tests: the signed cookie, its gates, the throttle.
Last updated: 2026-12-31 20:15

What it is for:
    Pins web/auth.py's contract before any of it is wired into the app:
    sign_session mints a well-formed "<expiry>.<mac>" cookie; verify_session
    accepts a fresh one and rejects tampering, the wrong password, expiry,
    and every shape of garbage — always False, never an exception;
    verify_request and client_of read a connection out of an ASGI scope;
    and LoginThrottle blocks a client after 5 failures in a 60-second
    window, slides that window, isolates clients, and evicts the oldest
    beyond its bound.

Flow:
    No server involved: the cookie tests inject the clock (now=), the
    throttle tests advance a hand-rolled fake over time.monotonic, and the
    eviction case shrinks the client bound via monkeypatch instead of
    recording 1025 clients — every case is deterministic.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import re
import time

import pytest

# auth.py pulls in the [web] stack (pydantic via schemas, starlette) — the
# same guard the sibling web tests use.
pytest.importorskip("fastapi")

from stegolinopy.web import auth  # noqa: E402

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
