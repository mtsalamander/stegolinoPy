"""WebSocket feed tests: snapshot, live events, cancel, replay, and resync.
Last updated: 2026-12-29 21:10

What it is for:
    Pins the /ws/scans/{job_id} contract the SPA's scan view rides on: an
    unknown job is denied pre-accept with close code 4404; connecting to a
    finished job replays its snapshot and terminal event; a live job streams
    progress, finding, and done events with strictly monotonic seqs and
    capture-free finding summaries; a mid-stream cancel ends the feed
    cancelled with the partial report recorded; and reconnecting picks the
    job's current state up from a fresh snapshot.

Flow:
    Real loopback servers, no mocks. The test-local silent server (duplicated
    from test_web_api.py — conftest.py is shared with the GUI suite and stays
    untouched) holds connections open so probes stretch; concurrency 1 with a
    banner-then-portscan module order then makes the one finding event land
    after the subscribe, deterministically. Every receive runs in a
    deadline-bounded watcher thread so a broken feed fails as an assertion
    instead of hanging the suite.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from stegolinopy.web.app import create_app  # noqa: E402


@pytest.fixture()
def client() -> Iterator[TestClient]:
    """A TestClient on the real app; same construction as test_web_api.py."""
    with TestClient(create_app()) as c:
        yield c


@pytest.fixture()
def silent_server() -> Iterator[tuple[str, int]]:
    """(host, port) of a real TCP server that accepts and never answers.

    Banner probes against it wait out the full ctx.timeout — genuinely
    in-flight scans for the WS lifecycle tests, since loopback RSTs make
    every other fixture finish too fast to stream.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.25)
    host, port = srv.getsockname()
    held: list[socket.socket] = []
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _addr = srv.accept()
            except TimeoutError:  # socket.timeout is an alias of it since 3.10
                continue
            except OSError:
                return
            held.append(conn)  # hold the connection; never send anything

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield host, port
    stop.set()
    srv.close()
    thread.join(timeout=2.0)
    for conn in held:
        conn.close()


def _wait_status(client: TestClient, job_id: str, timeout: float = 15.0) -> dict:
    """Poll the job endpoint until the job reaches a terminal status."""
    deadline = time.monotonic() + timeout
    job: dict = {}
    while time.monotonic() < deadline:
        job = client.get(f"/api/scans/{job_id}").json()["job"]
        if job["status"] in ("done", "cancelled", "error"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} stuck in {job.get('status')!r}")


def _recv_bounded(ws: Any, timeout: float = 10.0) -> dict:
    """One WS event with a hard deadline: a stuck feed fails loudly, never hangs.

    The receive runs in a watcher thread because the session's receive() is
    blocking with no timeout; portal.call is the documented cross-thread
    pattern, so this is exactly how TestClient itself waits.
    """
    box: list[Any] = []

    def grab() -> None:
        try:
            box.append(ws.receive_json())
        except Exception as exc:  # a mid-stream close must surface, not vanish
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


def _drain(ws: Any, deadline: float = 10.0) -> list[dict]:
    """Receive events until a terminal (done/error) one arrives."""
    events: list[dict] = []
    end = time.monotonic() + deadline
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise AssertionError("the WS stream never reached a terminal event")
        event = _recv_bounded(ws, remaining)
        events.append(event)
        if event["type"] in ("done", "error"):
            return events


def test_ws_unknown_job_is_denied_with_4404(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as excinfo, client.websocket_connect("/ws/scans/nope"):
        pass
    assert excinfo.value.code == 4404
    assert excinfo.value.reason == "unknown job"


def test_ws_replays_a_finished_job(client: TestClient, sync_banner_server: int) -> None:
    body = {
        "spec": "127.0.0.1",
        "ports": [str(sync_banner_server)],
        "modules": ["portscan", "banner"],
    }
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    assert _wait_status(client, job_id)["status"] == "done"
    with client.websocket_connect(f"/ws/scans/{job_id}") as ws:
        snapshot = _recv_bounded(ws)
        assert snapshot["type"] == "snapshot"
        assert snapshot["job"]["status"] == "done"
        assert snapshot["job"]["n_findings"] == 2
        terminal = _recv_bounded(ws)
        assert terminal["type"] == "done"
        assert terminal["status"] == "done"
        assert terminal["history_id"] is not None
        assert terminal["n_findings"] == 2
        assert terminal["seq"] == snapshot["seq"], "the replay ends where the feed stopped"


def test_ws_streams_a_live_scan(client: TestClient, silent_server: tuple[str, int]) -> None:
    host, port = silent_server
    body = {
        "spec": host,
        "ports": [str(port)],
        "timeout": 2.0,
        "concurrency": 1,
        "modules": ["banner", "portscan"],
    }
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    time.sleep(0.2)  # subscribe while the banner probe is still in-flight
    with client.websocket_connect(f"/ws/scans/{job_id}") as ws:
        snapshot = _recv_bounded(ws)
        assert snapshot["type"] == "snapshot"
        assert snapshot["seq"] == 0
        assert snapshot["job"]["status"] == "running"
        assert snapshot["job"]["n_findings"] == 0
        events = _drain(ws)

    seqs = [snapshot["seq"], *(event["seq"] for event in events)]
    assert seqs == sorted(seqs), "snapshot and events are seq-ordered"
    assert len(set(seqs)) == len(seqs), "seqs are strictly increasing"
    kinds = [event["type"] for event in events]
    assert "progress" in kinds
    assert kinds.count("finding") == 1, "the silent banner probe found nothing"
    assert kinds[-1] == "done"

    finding = next(event for event in events if event["type"] == "finding")
    assert finding["finding"]["module"] == "portscan"
    assert finding["finding"]["severity"] == "info"
    assert finding["finding"]["data"]["state"] == "open"
    assert "capture" not in finding["finding"], "summaries never carry capture hex"
    assert isinstance(finding["duration"], float)

    done = events[-1]
    assert done["status"] == "done"
    assert done["history_id"] is not None
    assert done["n_findings"] == 1


def test_ws_cancel_mid_stream(client: TestClient, silent_server: tuple[str, int]) -> None:
    host, port = silent_server
    body = {
        "spec": "127.0.0.1-127.0.0.4",
        "ports": [str(port)],
        "timeout": 5.0,
        "modules": ["banner"],
    }
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    time.sleep(0.2)  # let the four banner probes get genuinely in-flight
    with client.websocket_connect(f"/ws/scans/{job_id}") as ws:
        snapshot = _recv_bounded(ws)
        assert snapshot["type"] == "snapshot"
        assert snapshot["job"]["status"] == "running"
        assert snapshot["job"]["n_targets"] == 4
        assert client.post(f"/api/scans/{job_id}/cancel").status_code == 202
        events = _drain(ws)

    statuses = [event for event in events if event["type"] == "status"]
    assert statuses and statuses[0]["status"] == "cancelling"
    assert events[-1]["type"] == "done"
    assert events[-1]["status"] == "cancelled"
    assert events[-1]["history_id"] is not None, "a cancelled scan keeps its partial report"
    seqs = [snapshot["seq"], *(event["seq"] for event in events)]
    assert seqs == sorted(set(seqs)), "seqs strictly increase across snapshot and events"


def test_ws_reconnect_resyncs_from_snapshot(
    client: TestClient, silent_server: tuple[str, int]
) -> None:
    host, port = silent_server
    body = {"spec": host, "ports": [str(port)], "timeout": 5.0, "modules": ["banner"]}
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    time.sleep(0.1)
    with client.websocket_connect(f"/ws/scans/{job_id}") as ws1:
        snap1 = _recv_bounded(ws1)
        assert snap1["job"]["status"] == "running"
        assert client.post(f"/api/scans/{job_id}/cancel").status_code == 202
        events1 = _drain(ws1)
        assert events1[-1]["status"] == "cancelled"
    with client.websocket_connect(f"/ws/scans/{job_id}") as ws2:
        snap2 = _recv_bounded(ws2)
        assert snap2["type"] == "snapshot"
        assert snap2["job"]["status"] == "cancelled"
        assert snap2["seq"] > snap1["seq"], "the feed advanced while ws1 was connected"
        rest = client.get(f"/api/scans/{job_id}/findings").json()["findings"]
        assert snap2["job"]["n_findings"] == len(rest), "REST is the authoritative cross-check"
        terminal = _recv_bounded(ws2)
        assert terminal["type"] == "done"
        assert terminal["status"] == "cancelled"
        assert terminal["history_id"] is not None
        assert terminal["seq"] == snap2["seq"]
