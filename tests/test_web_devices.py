"""Device-discovery API tests: REST validation, job lifecycle, WS replay.
Last updated: 2026-12-31 19:55

What it is for:
    Pins the /api/devices and /ws/devices contract the SPA's Devices tab
    rides on. The REST surface: networks and timing validation as keyed 400s,
    the networks resource caps as keyed 422s, the 201 job envelope, the
    newest-first job list, detail and delete (a running one is cancelled),
    the web_device_missing 404, and a public CIDR being refused by the fixed
    server-side private policy without a single packet leaving the machine.
    The WS surface: an unknown job denied pre-accept with 4404, and a
    finished job replaying its snapshot plus the terminal event — including
    the ARP fact surviving the live sweep's confirmation of the same IP.

Flow:
    Gated on fastapi being importable, like every other web test file; the
    autouse conftest fixtures isolate the history DB and the profiles file.
    The three OS-boundary discovery globals get the same monkeypatching
    test_devices.py does (the ARP reader shells out, resolve_ptr consults
    the system resolver, the default port tuple would probe this machine's
    own services), which keeps a job deterministic and hermetic. The merged
    book uses the real conftest sync_banner_server, so the live confirmation
    is a real TCP connect. Every WS receive runs in a deadline-bounded
    watcher thread — the test_web_ws.py pattern, duplicated here because
    conftest.py is shared with the GUI suite and stays untouched. No mocks.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from stegolinopy import devices  # noqa: E402
from stegolinopy.core.models import (  # noqa: E402
    CONCURRENCY_MAX,
    CONCURRENCY_MIN,
    TIMEOUT_MAX,
    TIMEOUT_MIN,
)
from stegolinopy.web.app import create_app  # noqa: E402

#: A loopback /30 whose ARP entry is this MAC on this interface.
ARP_ENTRY = ("127.0.0.1", "3c:22:fb:00:11:22", "lo0")


@pytest.fixture()
def client() -> Iterator[TestClient]:
    """A TestClient on the real app; same construction as test_web_api.py."""
    with TestClient(create_app()) as c:
        yield c


def _quiet_discovery(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    """Pin the three OS-boundary discovery knobs, as test_devices.py does."""
    monkeypatch.setattr(devices, "read_arp_cache_with_interface", lambda: [])
    monkeypatch.setattr(devices, "resolve_ptr", lambda ip, timeout: "")
    monkeypatch.setattr(devices, "_SWEEP_PORTS", (port,))


def _wait_status(client: TestClient, job_id: str, timeout: float = 20.0) -> dict[str, Any]:
    """Poll a discovery job to a terminal status through the REST detail."""
    deadline = time.monotonic() + timeout
    job: dict[str, Any] = {}
    while time.monotonic() < deadline:
        job = client.get(f"/api/devices/{job_id}").json()["job"]
        if job["status"] in ("done", "cancelled", "error"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} stuck in {job.get('status')!r}")


def _recv_bounded(ws: Any, timeout: float = 10.0) -> dict[str, Any]:
    """One WS event, or an assertion instead of a hang."""
    box: list[Any] = []

    def grab() -> None:
        try:
            box.append(ws.receive_json())
        except Exception as exc:  # noqa: BLE001 - re-raised on the caller's thread
            box.append(exc)

    watcher = threading.Thread(target=grab, daemon=True)
    watcher.start()
    watcher.join(timeout)
    if watcher.is_alive():
        raise AssertionError("no WS event arrived within the deadline")
    item = box[0]
    if isinstance(item, Exception):
        raise item
    return item


def test_post_devices_rejects_empty_or_unparseable_networks(client: TestClient) -> None:
    err = client.post("/api/devices", json={"networks": []}).json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"] == {"field": "networks", "reason": "at least one network"}

    err = client.post("/api/devices", json={"networks": ["bogus/24"]}).json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "networks"
    assert "bogus/24" in err["params"]["reason"]


def test_post_devices_rejects_out_of_range_bounds(client: TestClient) -> None:
    base = {"networks": ["127.0.0.0/30"]}

    err = client.post("/api/devices", json={**base, "timeout": 0.0}).json()["error"]
    assert err["key"] == "invalid_timeout"
    assert err["params"] == {"lo": TIMEOUT_MIN, "hi": TIMEOUT_MAX}

    err = client.post("/api/devices", json={**base, "timeout": TIMEOUT_MAX + 1}).json()["error"]
    assert err["key"] == "invalid_timeout"

    err = client.post("/api/devices", json={**base, "concurrency": 0}).json()["error"]
    assert err["key"] == "invalid_concurrency"
    assert err["params"] == {"lo": CONCURRENCY_MIN, "hi": CONCURRENCY_MAX}

    err = client.post("/api/devices", json={**base, "concurrency": CONCURRENCY_MAX + 1}).json()["error"]
    assert err["key"] == "invalid_concurrency"


def test_post_devices_caps_the_networks_list_and_entry_length(client: TestClient) -> None:
    """The resource caps are pydantic-side: an over-cap body is a keyed 422
    naming the offending field. The reason is pydantic's own echoed message
    (an unpinned dependency), so only key, field and status are asserted."""
    too_many = client.post("/api/devices", json={"networks": ["127.0.0.1/32"] * 33})
    assert too_many.status_code == 422
    err = too_many.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "networks"

    too_long = client.post("/api/devices", json={"networks": ["1" * 65]})
    assert too_long.status_code == 422
    err = too_long.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "networks.0"


def test_post_devices_accepts_the_full_networks_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    """Exactly 32 CIDRs — the cap itself — start a job like any other."""
    _quiet_discovery(monkeypatch, closed_port)
    nets = [f"127.0.{i // 256}.{i % 256}/32" for i in range(32)]
    resp = client.post("/api/devices", json={"networks": nets, "timeout": 1.0})
    assert resp.status_code == 201
    job = resp.json()["job"]
    assert job["networks"] == nets
    assert _wait_status(client, job["id"])["status"] == "done"


def test_post_devices_starts_a_job(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    _quiet_discovery(monkeypatch, closed_port)
    resp = client.post(
        "/api/devices",
        json={"networks": ["127.0.0.0/30"], "timeout": 1.0, "concurrency": 8},
    )
    assert resp.status_code == 201
    job = resp.json()["job"]
    assert job["status"] == "running", "the route answers before the job task gets the loop"
    assert job["networks"] == ["127.0.0.0/30"]
    assert job["timeout"] == 1.0
    assert job["concurrency"] == 8
    assert job["n_devices"] == 0
    assert job["live"] == 0
    assert job["blocked"] == 0
    assert job["error"] is None
    assert job["finished_at"] is None
    assert len(job["id"]) == 32

    assert _wait_status(client, job["id"])["status"] == "done"


def test_device_jobs_list_detail_and_delete(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, sync_banner_server: int
) -> None:
    _quiet_discovery(monkeypatch, sync_banner_server)
    first = client.post("/api/devices", json={"networks": ["127.0.0.0/30"]}).json()["job"]["id"]
    _wait_status(client, first)
    second = client.post("/api/devices", json={"networks": ["127.0.0.1/32"]}).json()["job"]["id"]
    _wait_status(client, second)

    listed = client.get("/api/devices").json()["jobs"]
    assert [job["id"] for job in listed] == [second, first], "newest-first"
    assert [job["status"] for job in listed] == ["done", "done"]

    detail = client.get(f"/api/devices/{second}").json()
    assert detail["job"]["id"] == second
    assert [device["ip"] for device in detail["devices"]] == ["127.0.0.1"]
    assert detail["devices"][0]["live"] is True

    assert client.delete(f"/api/devices/{first}").status_code == 204
    assert client.get(f"/api/devices/{first}").status_code == 404
    assert [job["id"] for job in client.get("/api/devices").json()["jobs"]] == [second]


def test_delete_cancels_a_running_device_job(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    """DELETE on a running job stops its sweep: the feed ends "cancelled"."""
    _quiet_discovery(monkeypatch, closed_port)
    # A /20 at concurrency 1 sweeps thousands of loopback addresses, so the
    # job is still running when the DELETE lands — the margin is the point.
    job_id = client.post(
        "/api/devices",
        json={"networks": ["127.0.0.0/20"], "timeout": 1.0, "concurrency": 1},
    ).json()["job"]["id"]
    with client.websocket_connect(f"/ws/devices/{job_id}") as ws:
        snapshot = _recv_bounded(ws)
        assert snapshot["type"] == "snapshot"
        assert snapshot["job"]["status"] == "running"
        assert client.delete(f"/api/devices/{job_id}").status_code == 204
        terminal = _recv_bounded(ws)
        assert terminal["type"] == "done"
        assert terminal["status"] == "cancelled"
    assert client.get(f"/api/devices/{job_id}").status_code == 404


def test_unknown_device_job_is_a_keyed_404(client: TestClient) -> None:
    err = client.get("/api/devices/nope").json()["error"]
    assert err["key"] == "web_device_missing"
    assert err["params"] == {}
    assert client.delete("/api/devices/nope").status_code == 404


def test_public_networks_are_refused_without_dialling(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    """Discovery always carries a private policy, so a public CIDR is never probed."""
    _quiet_discovery(monkeypatch, closed_port)
    job_id = client.post("/api/devices", json={"networks": ["8.8.8.8/32"]}).json()["job"]["id"]
    job = _wait_status(client, job_id)
    assert job["status"] == "done"
    assert job["blocked"] == 1
    assert job["live"] == 0
    assert job["n_devices"] == 0


def test_ws_unknown_device_job_is_denied_with_4404(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as excinfo, client.websocket_connect("/ws/devices/nope"):
        pass
    assert excinfo.value.code == 4404
    assert excinfo.value.reason == "unknown job"


def test_ws_replays_a_finished_device_job(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, sync_banner_server: int
) -> None:
    monkeypatch.setattr(devices, "read_arp_cache_with_interface", lambda: [ARP_ENTRY])
    monkeypatch.setattr(devices, "resolve_ptr", lambda ip, timeout: "")
    monkeypatch.setattr(devices, "_SWEEP_PORTS", (sync_banner_server,))
    job_id = client.post("/api/devices", json={"networks": ["127.0.0.0/30"]}).json()["job"]["id"]
    assert _wait_status(client, job_id)["status"] == "done"

    with client.websocket_connect(f"/ws/devices/{job_id}") as ws:
        snapshot = _recv_bounded(ws)
        assert snapshot["type"] == "snapshot"
        assert snapshot["job"]["status"] == "done"
        device = snapshot["devices"][0]
        assert device["ip"] == "127.0.0.1"
        assert device["mac"] == "3c:22:fb:00:11:22", "the ARP fact survives the live sweep"
        assert device["vendor"] == "Apple"
        assert device["ports"] == [sync_banner_server], "the sweep's port unions in"
        assert device["live"] is True
        assert device["latency_ms"] is not None
        assert device["hostname"] == ""
        assert device["interface"] == "lo0"

        terminal = _recv_bounded(ws)
        assert terminal == {
            "type": "done",
            "status": "done",
            "live": 1,
            "blocked": 0,
            "n_devices": 1,
            "seq": snapshot["seq"],
        }, "the replay ends where the feed stopped"


def test_ws_replays_an_empty_device_book(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, closed_port: int
) -> None:
    _quiet_discovery(monkeypatch, closed_port)
    job_id = client.post("/api/devices", json={"networks": ["127.0.0.0/30"]}).json()["job"]["id"]
    assert _wait_status(client, job_id)["n_devices"] == 0

    with client.websocket_connect(f"/ws/devices/{job_id}") as ws:
        snapshot = _recv_bounded(ws)
        assert snapshot["devices"] == []
        terminal = _recv_bounded(ws)
        assert terminal["type"] == "done"
        assert terminal["n_devices"] == 0
        assert terminal["seq"] == snapshot["seq"]
