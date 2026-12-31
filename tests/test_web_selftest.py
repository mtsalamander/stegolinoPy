"""Self-test endpoint tests: the loopback run, its outcome, and its silence.
Last updated: 2026-12-31 19:18

What it is for:
    Pins POST /api/selftest as the diagnostics resource it is meant to be:
    the call always succeeds (200) and the pass/fail verdict travels in the
    body, a module subset is honoured and deduplicated, an absent or null
    module list both mean "every registered module", an empty list runs
    nothing, an unknown name leaves as a keyed 400 before the loopback
    server is opened, and — the binding rule — the run is never recorded in
    the history database, before or after. The all-modules case is asserted
    structurally rather than by name count, because which modules happen to
    produce a finding against the self-test banner is a property of the
    module stack, not of the route.

Flow:
    Real app, real loopback server started by engine.selftest, real modules —
    the lone exception is the failure-path test, which injects a raising
    probe because a genuine internal failure cannot be provoked on demand.
    The conftest autouse fixture points STEGOLINOPYPY_HISTORY_DB at a
    per-test database, so "history unchanged" is a measurement of the file
    the app itself writes. The cve-only case is the hermeticity guard: an
    unrecognized banner makes the CVE module skip its NVD lookup, so a
    self-test never leaves the machine.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from stegolinopy.engine.selftest import SELFTEST_BANNER  # noqa: E402
from stegolinopy.modules import default_registry  # noqa: E402
from stegolinopy.web import routes_selftest  # noqa: E402
from stegolinopy.web.app import create_app  # noqa: E402

#: The banner text as it lands in a finding's data, minus its CRLF.
BANNER_TEXT = SELFTEST_BANNER.decode().strip()


@pytest.fixture()
def client() -> Iterator[TestClient]:
    """A TestClient on the real app; same construction as test_web_api.py."""
    with TestClient(create_app()) as c:
        yield c


def _run(client: TestClient, body: dict[str, Any] | None = None) -> dict[str, Any]:
    """POST the self-test with `body` (an absent body defaults to null)."""
    resp = client.post("/api/selftest", json=body if body is not None else {})
    assert resp.status_code == 200
    return resp.json()


def test_selftest_reports_an_outcome_for_every_registered_module(client: TestClient) -> None:
    body = _run(client)
    assert sorted(body) == ["count", "error", "findings", "ok"]
    assert body["ok"] is True, "the probe ran, so the call succeeded"
    assert body["error"] is None
    assert body["count"] == len(body["findings"])
    assert body["count"] >= 1, "the banner module always answers the self-test server"

    names = {finding["module"] for finding in body["findings"]}
    assert names <= set(default_registry().names()), "only registered modules can run"

    (banner,) = [f for f in body["findings"] if f["module"] == "banner"]
    assert sorted(banner) == [
        "data",
        "frames",
        "key",
        "module",
        "osi_layer",
        "severity",
        "summary",
        "target",
    ], "the live-feed summary shape, capture omitted"
    assert banner["severity"] == "info"
    assert banner["data"] == {"banner": BANNER_TEXT}
    assert BANNER_TEXT in banner["summary"]
    assert banner["target"]["host"] == "127.0.0.1"
    assert 0 < banner["target"]["port"] < 65536, "the self-test server's ephemeral port"
    assert {f["target"]["port"] for f in body["findings"]} == {banner["target"]["port"]}, (
        "every finding points at the one loopback server"
    )


def test_selftest_honours_a_module_subset(client: TestClient) -> None:
    body = _run(client, {"modules": ["banner"]})
    assert body["ok"] is True
    assert body["count"] == 1
    assert [f["module"] for f in body["findings"]] == ["banner"]


def test_selftest_deduplicates_a_repeated_module(client: TestClient) -> None:
    body = _run(client, {"modules": ["banner", "banner", "portscan"]})
    assert body["count"] == len({f["module"] for f in body["findings"]})
    assert body["count"] >= 1


def test_a_missing_and_a_null_module_list_mean_the_same_thing(client: TestClient) -> None:
    """SelfTestIn keeps `modules` nullable so "every module" and "the client
    did not say" are one and the same request."""
    omitted = _run(client, {})
    explicit = _run(client, {"modules": None})
    assert omitted["ok"] is explicit["ok"] is True
    assert {f["module"] for f in omitted["findings"]} == {
        f["module"] for f in explicit["findings"]
    }
    assert omitted["count"] == explicit["count"]


def test_an_empty_module_list_runs_nothing(client: TestClient) -> None:
    body = _run(client, {"modules": []})
    assert body == {"ok": True, "count": 0, "error": None, "findings": []}


def test_an_unknown_module_is_a_keyed_400(client: TestClient) -> None:
    resp = client.post("/api/selftest", json={"modules": ["nope"]})
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["key"] == "web_unknown_module"
    assert err["params"] == {"name": "nope"}
    assert client.get("/api/history").json()["scans"] == [], (
        "the name is resolved before the loopback server is opened"
    )


def test_the_cve_module_skips_its_lookup_against_the_selftest_banner(
    client: TestClient,
) -> None:
    """A self-test must not leave the machine: an unrecognized banner makes
    the CVE module report what it could not map instead of querying the NVD."""
    body = _run(client, {"modules": ["cve"]})
    assert body["ok"] is True
    assert body["error"] is None
    assert body["count"] == 1
    assert body["findings"][0]["severity"] == "info", "a skip is informational"


def test_the_selftest_is_never_recorded_in_history(client: TestClient) -> None:
    before = client.get("/api/history").json()["scans"]
    _run(client)
    _run(client, {"modules": ["banner"]})
    after = client.get("/api/history").json()["scans"]
    assert before == after == []


def test_a_probe_failure_travels_as_a_machine_key(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The one injected collaborator: a genuine probe failure cannot be
    provoked on demand, so the raising stand-in pins the contract —
    machine key to the client, exception text to the log."""

    async def _boom(_modules: list[Any]) -> list[Any]:
        raise OSError("loopback bind refused")

    monkeypatch.setattr(routes_selftest, "run_selftest", _boom)
    resp = client.post("/api/selftest", json={})
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"ok": False, "count": 0, "error": "web_selftest_failed", "findings": []}
    assert "loopback bind refused" not in resp.text
    assert "loopback bind refused" in caplog.text
