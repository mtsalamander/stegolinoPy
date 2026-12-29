"""Web API tests: meta routes, the error envelope, scans, history, exports.
Last updated: 2026-12-29 21:22

What it is for:
    Regression coverage for the read-only meta endpoints — health, the
    module catalog + timing limits, timing-template CRUD (including the
    built-in-shadow rules), the i18n tables — for the app-level contract
    every error obeys (one JSON envelope, keyed for client-side translation,
    plus the SPA static-serving behavior); for the scan lifecycle: the
    validate dry-run, job create/list/inspect/cancel/delete against real
    loopback servers, and every keyed validation failure; for the history
    routes over recorded runs (list, detail, diff, delete); and for the
    four export formats, including the mid-run snapshot.

Flow:
    Gated on fastapi being importable (pytest.importorskip at module
    level); the web tests are hermetic, so no extra env var is needed like
    Tk's display gate. TestClient drives the real ASGI app in-process; the
    autouse conftest fixtures already isolate the history DB and the
    profiles file per test, so nothing touches the real ~/.stegolinopy.
    Lifecycle tests use the sync conftest servers plus a test-local silent
    server (accepts and holds connections, never answers) so the cancel and
    concurrency-ceiling tests have genuinely in-flight scans. No mocks
    anywhere — pure in-process ASGI calls and real sockets.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from stegolinopy import __version__  # noqa: E402
from stegolinopy.core.models import (  # noqa: E402
    CONCURRENCY_MAX,
    CONCURRENCY_MIN,
    DEFAULT_CONCURRENCY,
    TIMEOUT_MAX,
    TIMEOUT_MIN,
)
from stegolinopy.modules import default_registry  # noqa: E402
from stegolinopy.web.app import create_app  # noqa: E402


@pytest.fixture()
def client() -> Iterator[TestClient]:
    """A TestClient on the real app; static_dir stays at the (possibly absent) default."""
    with TestClient(create_app()) as c:
        yield c


def test_health(client: TestClient) -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "version": __version__}


def test_modules_catalog_and_limits(client: TestClient) -> None:
    body = client.get("/api/modules").json()
    names = [m["name"] for m in body["modules"]]
    assert names == default_registry().names()
    assert "wol" not in names
    assert {"portscan", "banner", "httpprobe", "cve"} <= set(names)
    assert all(isinstance(m["timeout_floor"], float) for m in body["modules"])
    assert body["limits"] == {
        "timeout_min": TIMEOUT_MIN,
        "timeout_max": TIMEOUT_MAX,
        "concurrency_min": CONCURRENCY_MIN,
        "concurrency_max": CONCURRENCY_MAX,
        "concurrency_default": DEFAULT_CONCURRENCY,
    }


def test_profiles_list_ships_builtins(client: TestClient) -> None:
    profiles = client.get("/api/profiles").json()["profiles"]
    assert profiles == [
        {"name": "balanced", "timeout": 2.0, "concurrency": 64, "builtin": True},
        {"name": "fast", "timeout": 0.5, "concurrency": 256, "builtin": True},
        {"name": "patient", "timeout": 5.0, "concurrency": 16, "builtin": True},
    ]


def test_profile_save_list_delete_round_trip(client: TestClient) -> None:
    resp = client.post("/api/profiles", json={"name": " mine ", "timeout": 1.5, "concurrency": 32})
    assert resp.status_code == 200
    assert resp.json() == {
        "profile": {"name": "mine", "timeout": 1.5, "concurrency": 32, "builtin": False}
    }
    names = [p["name"] for p in client.get("/api/profiles").json()["profiles"]]
    assert "mine" in names
    assert client.delete("/api/profiles/mine").status_code == 204
    names = [p["name"] for p in client.get("/api/profiles").json()["profiles"]]
    assert "mine" not in names
    assert client.delete("/api/profiles/mine").status_code == 404


def test_profile_shadow_of_builtin_is_user_owned_and_deletable(client: TestClient) -> None:
    resp = client.post("/api/profiles", json={"name": "fast", "timeout": 9.0, "concurrency": 4})
    assert resp.status_code == 200
    fast = [p for p in client.get("/api/profiles").json()["profiles"] if p["name"] == "fast"]
    assert len(fast) == 1
    assert fast[0]["builtin"] is False, "a shadow is deletable, unlike the built-in"
    assert client.delete("/api/profiles/fast").status_code == 204
    fast = [p for p in client.get("/api/profiles").json()["profiles"] if p["name"] == "fast"]
    assert fast[0]["builtin"] is True, "the built-in reappears after the shadow is deleted"


def test_profile_delete_builtin_conflicts(client: TestClient) -> None:
    resp = client.delete("/api/profiles/patient")
    assert resp.status_code == 409
    err = resp.json()["error"]
    assert err["key"] == "profile_builtin_protected"
    assert err["message"], "the envelope carries the English fallback message"


def test_profile_invalid_values_leave_as_keyed_400s(client: TestClient) -> None:
    resp = client.post("/api/profiles", json={"name": "   ", "timeout": 1.0, "concurrency": 8})
    assert resp.status_code == 400
    assert resp.json()["error"]["key"] == "profile_name_empty"

    resp = client.post("/api/profiles", json={"name": "x", "timeout": 0, "concurrency": 8})
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["key"] == "invalid_timeout"
    assert err["params"] == {"lo": TIMEOUT_MIN, "hi": TIMEOUT_MAX}

    resp = client.post("/api/profiles", json={"name": "x", "timeout": 1.0, "concurrency": 0})
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["key"] == "invalid_concurrency"
    assert err["params"] == {"lo": CONCURRENCY_MIN, "hi": CONCURRENCY_MAX}


def test_profile_malformed_body_leaves_as_422_envelope(client: TestClient) -> None:
    resp = client.post("/api/profiles", json={"name": "x", "timeout": "abc", "concurrency": 8})
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "timeout"


def test_i18n_languages(client: TestClient) -> None:
    langs = client.get("/api/i18n").json()["languages"]
    assert langs == [
        {"code": "en", "name": "English"},
        {"code": "de", "name": "Deutsch"},
        {"code": "fr", "name": "Français"},
    ]


def test_i18n_tables_are_key_symmetric(client: TestClient) -> None:
    en = client.get("/api/i18n/en").json()
    de = client.get("/api/i18n/de").json()
    assert de["code"] == "de"
    assert de["name"] == "Deutsch"
    assert set(de["translations"]) == set(en["translations"])
    assert len(de["translations"]) > 600, "the tables are the real ~690-key ones, not stubs"


def test_i18n_unknown_language_404(client: TestClient) -> None:
    resp = client.get("/api/i18n/xx")
    assert resp.status_code == 404
    assert resp.json()["error"]["key"] == "not_found"


def test_unknown_api_path_is_json_404(client: TestClient) -> None:
    resp = client.get("/api/nope")
    assert resp.status_code == 404
    err = resp.json()["error"]
    assert err["key"] == "not_found"
    assert err["message"]


def test_missing_static_hint_503(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    with TestClient(create_app(static_dir=missing)) as c:
        resp = c.get("/")
        assert resp.status_code == 503
        err = resp.json()["error"]
        assert err["key"] == "web_static_missing"
        assert str(missing) in err["message"]


def test_spa_serves_real_files_and_falls_back_to_index(tmp_path: Path) -> None:
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>stegolinopy</title>", encoding="utf-8")
    (static / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    with TestClient(create_app(static_dir=static)) as c:
        assert c.get("/").text == "<!doctype html><title>stegolinopy</title>"
        assert c.get("/assets/app.js").text == "console.log(1)"
        assert c.get("/some/client/route").text == "<!doctype html><title>stegolinopy</title>"


# ---------------------------------------------------------------------------
# Scan lifecycle
# ---------------------------------------------------------------------------


@pytest.fixture()
def silent_server() -> Iterator[tuple[str, int]]:
    """(host, port) of a real TCP server that accepts and never answers.

    Banner probes against it wait out the full ctx.timeout — genuinely
    in-flight scans for the cancel and concurrency-ceiling tests, since
    loopback RSTs make every other fixture finish too fast to cancel.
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


def test_validate_counts_targets(client: TestClient) -> None:
    body = {
        "spec": "127.0.0.1-127.0.0.3",
        "ports": ["80", "443"],
        "modules": ["portscan", "banner"],
    }
    resp = client.post("/api/scans/validate", json=body)
    assert resp.status_code == 200
    assert resp.json() == {
        "n_targets": 6,
        "public_hosts": [],
        "public_count": 0,
        "truncated": False,
    }


def test_validate_truncates_public_hosts(client: TestClient) -> None:
    body = {"spec": "8.8.8.1-8.8.8.7", "policy": {"mode": "any"}, "modules": ["portscan"]}
    resp = client.post("/api/scans/validate", json=body)
    assert resp.status_code == 200
    data = resp.json()
    assert data["n_targets"] == 7
    assert data["public_hosts"] == [f"8.8.8.{i}" for i in range(1, 7)]
    assert data["public_count"] == 7
    assert data["truncated"] is True


def test_validate_denies_public_in_private_mode(client: TestClient) -> None:
    body = {"spec": "8.8.8.8", "modules": ["portscan"]}
    resp = client.post("/api/scans/validate", json=body)
    assert resp.status_code == 400
    assert resp.json()["error"]["key"] == "not_private_range"


def test_scan_lifecycle_on_real_loopback(
    client: TestClient, sync_banner_server: int, closed_port: int
) -> None:
    body = {
        "spec": "127.0.0.1",
        "ports": [str(sync_banner_server), str(closed_port)],
        "modules": ["portscan", "banner"],
    }
    resp = client.post("/api/scans", json=body)
    assert resp.status_code == 201
    job = resp.json()["job"]
    assert job["status"] == "running"
    assert job["n_targets"] == 2
    assert job["modules"] == ["portscan", "banner"]

    finished = _wait_status(client, job["id"])
    assert finished["status"] == "done"
    assert finished["history_id"] is not None, "done implies the history record exists"
    assert finished["progress"]["total"] == 4, "2 targets x 2 modules"
    assert finished["progress"]["done"] == 4

    summaries = client.get(f"/api/scans/{job['id']}/findings").json()["findings"]
    assert {f["module"] for f in summaries} == {"portscan", "banner"}
    assert all(isinstance(f["duration_s"], float) for f in summaries)

    banner_idx = next(i for i, f in enumerate(summaries) if f["module"] == "banner")
    detail = client.get(f"/api/scans/{job['id']}/findings/{banner_idx}").json()
    assert detail["finding"]["capture"] == b"TESTBANNER 1.0\r\n".hex()
    assert "TESTBANNER" in detail["hexdump"]
    assert detail["osi"]["name"]
    assert detail["finding"]["osi_layer"] == 7
    assert detail["frames"] is None

    portscan_idx = next(i for i, f in enumerate(summaries) if f["module"] == "portscan")
    detail = client.get(f"/api/scans/{job['id']}/findings/{portscan_idx}").json()
    assert detail["finding"]["capture"] is None
    assert detail["hexdump"] == ""
    assert detail["osi"] is None
    assert detail["finding"]["osi_layer"] == 4
    assert client.get(f"/api/scans/{job['id']}/findings/99").status_code == 404


def test_scan_validation_keyed_400s(client: TestClient) -> None:
    resp = client.post("/api/scans", json={"spec": "   ", "modules": ["portscan"]})
    assert resp.status_code == 400
    assert resp.json()["error"]["key"] == "enter_target"

    resp = client.post(
        "/api/scans", json={"spec": "127.0.0.1", "timeout": 0, "modules": ["portscan"]}
    )
    err = resp.json()["error"]
    assert err["key"] == "invalid_timeout"
    assert err["params"] == {"lo": TIMEOUT_MIN, "hi": TIMEOUT_MAX}

    resp = client.post(
        "/api/scans",
        json={"spec": "127.0.0.1", "concurrency": CONCURRENCY_MAX + 1, "modules": ["portscan"]},
    )
    err = resp.json()["error"]
    assert err["key"] == "invalid_concurrency"
    assert err["params"] == {"lo": CONCURRENCY_MIN, "hi": CONCURRENCY_MAX}

    resp = client.post("/api/scans", json={"spec": "127.0.0.1"})
    assert resp.status_code == 400
    assert resp.json()["error"]["key"] == "select_module"

    resp = client.post("/api/scans", json={"spec": "127.0.0.1", "modules": ["nope"]})
    err = resp.json()["error"]
    assert err["key"] == "web_unknown_module"
    assert err["params"] == {"name": "nope"}

    resp = client.post(
        "/api/scans",
        json={"spec": "127.0.0.1", "modules": ["portscan"], "policy": {"mode": "weird"}},
    )
    err = resp.json()["error"]
    assert err["key"] == "unknown_restriction_mode"
    assert err["params"] == {"mode": "weird"}

    resp = client.post(
        "/api/scans",
        json={
            "spec": "127.0.0.1",
            "modules": ["portscan"],
            "policy": {"mode": "private", "allow": ["not-a-cidr"]},
        },
    )
    err = resp.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "policy.allow"

    resp = client.post(
        "/api/scans", json={"spec": "127.0.0.1", "modules": ["portscan"], "ports": ["abc"]}
    )
    err = resp.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "ports"


def test_scan_malformed_body_leaves_as_422_envelope(client: TestClient) -> None:
    resp = client.post(
        "/api/scans", json={"spec": "127.0.0.1", "timeout": "abc", "modules": ["portscan"]}
    )
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "timeout"


def test_concurrency_ceiling_is_a_keyed_409(
    client: TestClient, silent_server: tuple[str, int]
) -> None:
    host, port = silent_server
    body = {"spec": host, "ports": [str(port)], "timeout": 5.0, "modules": ["banner"]}
    for _ in range(4):
        assert client.post("/api/scans", json=body).status_code == 201
    resp = client.post("/api/scans", json=body)
    assert resp.status_code == 409
    err = resp.json()["error"]
    assert err["key"] == "web_too_many_scans"
    assert err["params"] == {"max": 4}


def test_cancel_stops_a_live_scan(client: TestClient, silent_server: tuple[str, int]) -> None:
    host, port = silent_server
    body = {
        "spec": "127.0.0.1-127.0.0.4",
        "ports": [str(port)],
        "timeout": 5.0,
        "modules": ["banner"],
    }
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    time.sleep(0.3)  # let the four banner probes get genuinely in-flight
    assert client.post(f"/api/scans/{job_id}/cancel").status_code == 202
    finished = _wait_status(client, job_id, timeout=10.0)
    assert finished["status"] == "cancelled"
    assert (
        finished["history_id"] is not None
    ), "a cancelled scan keeps its partial report, like the GUI's Stop"
    assert client.post(f"/api/scans/{job_id}/cancel").status_code == 202, "idempotent"


def test_delete_done_job(client: TestClient, closed_port: int) -> None:
    body = {"spec": "127.0.0.1", "ports": [str(closed_port)], "modules": ["portscan"]}
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    assert _wait_status(client, job_id)["status"] == "done"
    assert client.delete(f"/api/scans/{job_id}").status_code == 204
    assert client.get(f"/api/scans/{job_id}").status_code == 404
    assert client.delete(f"/api/scans/{job_id}").status_code == 404


def test_delete_live_job(client: TestClient, silent_server: tuple[str, int]) -> None:
    host, port = silent_server
    body = {"spec": host, "ports": [str(port)], "timeout": 5.0, "modules": ["banner"]}
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    assert client.delete(f"/api/scans/{job_id}").status_code == 204
    assert client.get(f"/api/scans/{job_id}").status_code == 404


def test_unknown_job_ids_leave_as_404s(client: TestClient) -> None:
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/api/scans/nope/findings").status_code == 404
    assert client.get("/api/scans/nope/findings/0").status_code == 404
    assert client.post("/api/scans/nope/cancel").status_code == 404
    assert client.delete("/api/scans/nope").status_code == 404
    assert client.get("/api/scans/nope/export?format=json").status_code == 404


def test_list_scans_is_newest_first(client: TestClient, closed_port: int) -> None:
    body = {"spec": "127.0.0.1", "ports": [str(closed_port)], "modules": ["portscan"]}
    first = client.post("/api/scans", json=body).json()["job"]["id"]
    second = client.post("/api/scans", json=body).json()["job"]["id"]
    ids = [job["id"] for job in client.get("/api/scans").json()["jobs"]]
    assert ids == [second, first]


# ---------------------------------------------------------------------------
# History routes and exports
# ---------------------------------------------------------------------------


def test_history_records_lists_and_deletes(
    client: TestClient, sync_banner_server: int, closed_port: int
) -> None:
    body = {
        "spec": "127.0.0.1",
        "ports": [str(sync_banner_server), str(closed_port)],
        "modules": ["portscan", "banner"],
    }
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    finished = _wait_status(client, job_id)
    assert finished["status"] == "done"
    history_id = finished["history_id"]
    assert history_id is not None

    records = client.get("/api/history").json()["scans"]
    assert len(records) == 1
    record = records[0]
    assert record["id"] == history_id
    assert record["n_targets"] == 2
    assert record["n_findings"] == 2
    assert record["started_at"] <= record["finished_at"]

    detail = client.get(f"/api/history/{history_id}").json()
    assert detail["scan_id"] == history_id
    assert {f["module"] for f in detail["findings"]} == {"portscan", "banner"}

    assert client.delete(f"/api/history/{history_id}").status_code == 204
    assert client.get("/api/history").json()["scans"] == []
    resp = client.get(f"/api/history/{history_id}")
    assert resp.status_code == 404
    err = resp.json()["error"]
    assert err["key"] == "history_scan_missing"
    assert err["params"] == {"id": history_id}
    assert client.delete(f"/api/history/{history_id}").status_code == 404


def test_history_diff_reports_new_and_resolved(
    client: TestClient, sync_banner_server: int, closed_port: int
) -> None:
    open_body = {
        "spec": "127.0.0.1",
        "ports": [str(sync_banner_server)],
        "modules": ["portscan", "banner"],
    }
    closed_body = {
        "spec": "127.0.0.1",
        "ports": [str(closed_port)],
        "modules": ["portscan"],
    }
    id_open = client.post("/api/scans", json=open_body).json()["job"]["id"]
    open_job = _wait_status(client, id_open)
    id_closed = client.post("/api/scans", json=closed_body).json()["job"]["id"]
    closed_job = _wait_status(client, id_closed)
    assert open_job["status"] == "done"
    assert closed_job["status"] == "done"
    id_open, id_closed = open_job["history_id"], closed_job["history_id"]
    assert id_open is not None and id_closed is not None

    diff = client.get(f"/api/history/diff?old={id_open}&new={id_closed}").json()
    assert diff["new"] == []
    assert {f["module"] for f in diff["resolved"]} == {"portscan", "banner"}

    diff = client.get(f"/api/history/diff?old={id_closed}&new={id_open}").json()
    assert diff["resolved"] == []
    assert len(diff["new"]) == 2

    resp = client.get(f"/api/history/diff?old={id_open}&new=999999")
    assert resp.status_code == 404
    err = resp.json()["error"]
    assert err["key"] == "history_scan_missing"
    assert err["params"] == {"id": 999999}

    resp = client.get("/api/history/diff")
    assert resp.status_code == 422
    assert resp.json()["error"]["key"] == "invalid_request"


def test_export_all_four_formats(
    client: TestClient, sync_banner_server: int, closed_port: int
) -> None:
    body = {
        "spec": "127.0.0.1",
        "ports": [str(sync_banner_server), str(closed_port)],
        "modules": ["portscan", "banner"],
    }
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    assert _wait_status(client, job_id)["status"] == "done"
    base = f"/api/scans/{job_id}/export"

    resp = client.get(f"{base}?format=json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    assert resp.headers["content-disposition"] == f'attachment; filename="scan-{job_id}.json"'
    data = json.loads(resp.text)
    assert data["targets"], "the export carries the report's targets"
    assert len(data["findings"]) == 2

    resp = client.get(f"{base}?format=csv")
    assert resp.headers["content-type"].startswith("text/csv")
    lines = resp.text.splitlines()
    assert lines[0] == "severity,module,host,port,summary"
    assert len(lines) == 3, "header plus one row per finding"

    resp = client.get(f"{base}?format=html")
    assert resp.headers["content-type"].startswith("text/html")
    assert "<html" in resp.text

    resp = client.get(f"{base}?format=pcap")
    assert resp.headers["content-type"].startswith("application/vnd.tcpdump.pcap")
    assert resp.content[:4] == b"\xd4\xc3\xb2\xa1", "the libpcap global-header magic"
    assert len(resp.content) > 24, "the banner capture became one packet"

    resp = client.get(f"{base}?format=exe")
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["key"] == "invalid_request"
    assert err["params"]["field"] == "format"


def test_export_mid_run_uses_the_snapshot(
    client: TestClient, silent_server: tuple[str, int]
) -> None:
    host, port = silent_server
    body = {"spec": host, "ports": [str(port)], "timeout": 5.0, "modules": ["banner"]}
    job_id = client.post("/api/scans", json=body).json()["job"]["id"]
    # The silent server never answers, so the banner probe is still in
    # flight; the export must answer from the snapshot instead of blocking.
    resp = client.get(f"/api/scans/{job_id}/export?format=json")
    assert resp.status_code == 200
    assert json.loads(resp.text)["findings"] == []
