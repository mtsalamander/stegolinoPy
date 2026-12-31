"""Import and export tests: file round-trips, the upload cap, the downloads.
Last updated: 2026-12-31 19:18

What it is for:
    Coverage for both halves of the persistence story. In: POST
    /api/import/json and /api/import/pcap take a raw body, refuse an
    oversized one (the MAX_USER_FILE_BYTES bound, read at call time), refuse
    a malformed one with a keyed 400 whose params stay empty (the parser's
    own message is logged server-side, never echoed), refuse a parse that
    yields nothing with the existing 422, and otherwise record the run to
    history tagged origin="import" — a fact that has to be there when the
    database is opened again from scratch, alongside a capture that
    deliberately is not, because the schema stores facts and not packets.
    Out: GET /api/history/{id}/export?format=json|csv|html re-renders a
    recorded run as a download, refuses pcap and any other format with a
    keyed 400, and answers an unknown id with a keyed 404 before it ever
    looks at the format, so a missing run is never reported as a bad
    request.

Flow:
    Real app, real sqlite file, real bytes — no mocks. The conftest autouse
    fixture already points STEGOLINOPYPY_HISTORY_DB at a per-test database,
    so the reopened-store assertions read the very file the app wrote. The
    over-cap test posts the same 2 MiB body twice: once unpatched, where it
    is simply bad JSON, and once with the cap monkeypatched down to 1 MiB,
    which is what proves the bound is read at call time and that the refusal
    comes from the cap and not from the parser. The PCAP round-trip is built
    by output.pcap.findings_to_pcap() and never hand-assembled, because the
    reader is strict about the classic 2.x Ethernet format.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
from collections.abc import Iterator

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from stegolinopy.core.models import Finding, Target  # noqa: E402
from stegolinopy.history import HistoryStore  # noqa: E402
from stegolinopy.output.pcap import findings_to_pcap  # noqa: E402
from stegolinopy.web import routes_import  # noqa: E402
from stegolinopy.web.app import create_app  # noqa: E402

#: One MiB, so the over-cap refusal reports a legible limit_mb of 1.
CAP_MIB = 1024 * 1024

MALFORMED_CASES = [
    ("not json", b"{not json", "not valid JSON:"),
    ("wrong shape", b'{"hello": 1}', 'expected {"findings": [...]} or a bare list of findings'),
    (
        "item is not an object",
        json.dumps({"findings": ["x"]}).encode(),
        "findings[0]: expected an object, got str",
    ),
    (
        "missing module",
        json.dumps({"findings": [{"target": {"host": "h"}, "severity": "info", "summary": "s"}]}).encode(),
        "missing non-empty 'module'",
    ),
    (
        "unknown severity",
        json.dumps(
            {"findings": [{"module": "m", "target": {"host": "h"}, "severity": "nope", "summary": "s"}]}
        ).encode(),
        "severity must be one of ('info', 'low', 'medium', 'high')",
    ),
    (
        "missing target",
        json.dumps({"findings": [{"module": "m", "severity": "info", "summary": "s"}]}).encode(),
        "missing 'target' object",
    ),
    (
        "capture is not hex",
        json.dumps(
            {
                "findings": [
                    {"module": "m", "target": {"host": "h"}, "severity": "info",
                     "summary": "s", "capture": "zz"}
                ]
            }
        ).encode(),
        "'capture' is not valid hex",
    ),
    ("not utf-8", b"\xff\xfe\x00", "utf-8"),
]


def _findings() -> list[Finding]:
    """Three findings over two targets; the first one carries a capture."""
    return [
        Finding(
            module="banner",
            target=Target("10.0.0.7", 80),
            severity="high",
            summary="CVE-2024-1234: overflow",
            key="cve:CVE-2024-1234",
            data={"cve": {"id": "CVE-2024-1234", "severity": "high"}, "product": "acme"},
            capture=b"ABCD",
            frames=[("server->client", 4)],
        ),
        Finding(
            module="cve", target=Target("10.0.0.7", 80), severity="medium", summary="second"
        ),
        Finding(
            module="portscan",
            target=Target("10.0.0.9", 22),
            severity="info",
            summary="open",
            data={"n": 3},
        ),
    ]


def _report_body() -> bytes:
    """What an exported report file looks like: a target list plus findings."""
    return json.dumps(
        {
            "targets": [{"host": "10.0.0.7", "port": 80}],
            "findings": [finding.to_json() for finding in _findings()],
        }
    ).encode()


@pytest.fixture()
def client() -> Iterator[TestClient]:
    """A TestClient on the real app; same construction as test_web_api.py."""
    with TestClient(create_app()) as c:
        yield c


def test_import_json_records_an_origin_marked_scan(client: TestClient) -> None:
    resp = client.post("/api/import/json", content=_report_body())
    assert resp.status_code == 201
    assert resp.json() == {"history_id": 1, "n_findings": 3, "origin": "import"}

    (scan,) = client.get("/api/history").json()["scans"]
    assert scan["origin"] == "import", "the badge the SPA renders reads this field"
    assert scan["n_findings"] == 3
    assert scan["n_targets"] == 2, "targets are deduped by (host, port)"
    assert scan["finished_at"] >= scan["started_at"]

    # The binding decision of this phase: an import is a history entry, so it
    # has to be there when the database is opened again from scratch.
    with HistoryStore(client.app.state.history.path) as reopened:
        (again,) = reopened.list_scans()
        assert again.origin == "import"
        stored = reopened.load_findings(again.id)
        assert [f.module for f in stored] == ["banner", "cve", "portscan"]
        assert stored[0].target == Target("10.0.0.7", 80)
        assert stored[0].severity == "high"
        assert stored[0].key == "cve:CVE-2024-1234"
        assert stored[0].data["product"] == "acme", "the finding data survives"
        assert stored[0].capture is None, "the schema stores facts, not packets"
        assert stored[0].frames == []


def test_import_json_accepts_a_bare_findings_list(client: TestClient) -> None:
    body = json.dumps([_findings()[1].to_json()]).encode()
    resp = client.post("/api/import/json", content=body)
    assert resp.status_code == 201
    assert resp.json() == {"history_id": 1, "n_findings": 1, "origin": "import"}


@pytest.mark.parametrize(
    "label, body, needle",
    MALFORMED_CASES,
    ids=[case[0] for case in MALFORMED_CASES],
)
def test_import_json_rejects_a_malformed_body(
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
    label: str,
    body: bytes,
    needle: str,
) -> None:
    resp = client.post("/api/import/json", content=body)
    assert resp.status_code == 400, label
    err = resp.json()["error"]
    assert err["key"] == "web_import_invalid", label
    assert err["params"] == {}, label
    assert needle in caplog.text, label


def test_import_refuses_a_parse_that_yields_nothing(client: TestClient) -> None:
    resp = client.post("/api/import/json", content=b'{"findings": []}')
    assert resp.status_code == 422
    err = resp.json()["error"]
    assert err["key"] == "import_empty"
    assert err["params"] == {}
    assert client.get("/api/history").json()["scans"] == [], "a refusal records nothing"

    empty_pcap = client.post("/api/import/pcap", content=findings_to_pcap([]))
    assert empty_pcap.status_code == 422
    assert empty_pcap.json()["error"]["key"] == "import_empty"


def test_import_refuses_a_body_over_the_cap(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    over = b"x" * (2 * CAP_MIB)
    # Unpatched, the same body is under the 64 MiB default and leaves through
    # the parser as bad JSON — which is what makes the patched run below a
    # measurement of the cap rather than of the parser.
    assert client.post("/api/import/json", content=over).json()["error"]["key"] == (
        "web_import_invalid"
    )

    monkeypatch.setattr(routes_import, "MAX_USER_FILE_BYTES", CAP_MIB)
    resp = client.post("/api/import/json", content=over)
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["key"] == "web_import_too_large"
    assert err["params"] == {"limit_mb": 1}
    assert client.get("/api/history").json()["scans"] == []


def test_import_pcap_records_the_conversation_it_found(client: TestClient) -> None:
    resp = client.post("/api/import/pcap", content=findings_to_pcap([_findings()[0]]))
    assert resp.status_code == 201
    assert resp.json() == {"history_id": 1, "n_findings": 1, "origin": "import"}

    (finding,) = client.get("/api/history/1").json()["findings"]
    assert finding["module"] == "pcap", "the reader reports a conversation, not a source module"
    assert finding["target"] == {"host": "10.0.0.7", "port": 80}
    assert finding["severity"] == "info"
    assert finding["summary"] == "TCP conversation: 1 packets, 4 payload bytes"
    assert finding["capture"] is None
    assert finding["frames"] == []
    assert finding["osi_layer"] is None, "the pcap module has no OSI layer of its own"
    data = finding["data"]
    assert data["endpoint_a"] == ["10.0.0.7", 80]
    assert data["endpoint_b"][0] == "127.0.0.1"
    assert 0 < data["endpoint_b"][1] < 65536, "the peer port is ephemeral"
    assert (data["packets"], data["payload_bytes"]) == (1, 4)
    assert (data["proto"], data["proto_name"]) == (6, "TCP")


def test_import_pcap_rejects_bytes_that_are_not_a_capture(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    resp = client.post("/api/import/pcap", content=b"short")
    assert resp.status_code == 400
    err = resp.json()["error"]
    assert err["key"] == "web_import_invalid"
    assert err["params"] == {}
    assert "pcap file too short for a global header (5 bytes)" in caplog.text


@pytest.mark.parametrize("fmt, media", [("json", "application/json"), ("csv", "text/csv"), ("html", "text/html")])
def test_history_export_re_renders_a_recorded_scan(
    client: TestClient, fmt: str, media: str
) -> None:
    client.post("/api/import/json", content=_report_body())
    resp = client.get("/api/history/1/export", params={"format": fmt})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith(media)
    assert resp.headers["content-disposition"] == f'attachment; filename="history-1.{fmt}"'
    if fmt == "json":
        report = json.loads(resp.text)
        assert report["targets"] == [], "a recorded run's targets are not persisted"
        assert [f["module"] for f in report["findings"]] == ["banner", "cve", "portscan"]
    elif fmt == "csv":
        lines = resp.text.splitlines()
        assert lines[0] == "severity,module,host,port,summary"
        assert lines[1].startswith("high,banner,10.0.0.7,80,")
    else:
        assert resp.text.startswith("<!DOCTYPE html>")


def test_history_export_refuses_everything_else(client: TestClient) -> None:
    client.post("/api/import/json", content=_report_body())
    for fmt in ("pcap", "xml"):
        resp = client.get("/api/history/1/export", params={"format": fmt})
        assert resp.status_code == 400, fmt
        err = resp.json()["error"]
        assert err["key"] == "invalid_request", fmt
        assert err["params"] == {
            "field": "format",
            "reason": "must be one of: json, csv, html",
        }, fmt
        assert "content-disposition" not in resp.headers, "a refusal is not a download"

    missing = client.get("/api/history/1/export")
    assert missing.status_code == 422
    assert missing.json()["error"]["params"]["field"] == "query.format"


def test_history_export_of_an_unknown_scan_is_a_keyed_404(client: TestClient) -> None:
    """The id is checked before the format, so a missing run is never
    reported as a bad request."""
    resp = client.get("/api/history/999/export", params={"format": "json"})
    assert resp.status_code == 404
    err = resp.json()["error"]
    assert err["key"] == "history_scan_missing"
    assert err["params"] == {"id": 999}
    assert client.get("/api/history/999/export", params={"format": "pcap"}).status_code == 404
