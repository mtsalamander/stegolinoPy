"""CVE dashboard and animation payloads: the aggregate, and the keys behind it.
Last updated: 2026-12-31 19:55

What it is for:
    Covers the read-only payloads the Phase 2 dashboard surfaces rest on.
    GET /api/cve is the cross-scan CVE aggregate: a fresh database is
    {"hits": []}, a recorded run's NVD hit comes back whole (eight row keys
    and eight nested ones), and a row that is not a real hit is skipped
    rather than failing the request — the module's own bookkeeping rows, a
    cve dict without an id, a cve that is not an object, and a stored data
    blob that is not JSON at all. The mascot payload is pinned as data: three
    personalities, four 12-row frames each, every glyph inside the documented
    legend, every palette colour a hex value naming a legend glyph. The flow
    and pipeline payloads are pinned as keys: every label/detail/direction
    key of all 23 protocol modules and all seven stage and token keys exist
    in the English, German and French tables — the guarantee that the client
    can translate whatever the backend sends — and render_stage_token()
    reproduces the exact strings the tkinter GUI has always logged. The
    flow route's host parameter is pinned as validated: an IP literal or
    an RFC 1123 hostname passes, anything else is a keyed 400.

Flow:
    Real app, real sqlite, real bytes; no mocks. The CVE rows are seeded
    through POST /api/import/json (the same importer the GUI's import button
    uses) rather than by writing SQL, so the test walks the path a user
    would; only the deliberately corrupt row is written with raw SQL, which
    no API can produce. The conftest autouse fixture isolates the history
    database per test, and an autouse fixture here pins the i18n language to
    English so the rendered strings do not depend on test order. The job
    polling helper is duplicated from test_web_api.py because conftest.py is
    shared with the GUI suite and stays untouched.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from stegolinopy.core.models import Finding, Target  # noqa: E402
from stegolinopy.flow import (  # noqa: E402
    DIRECTION_KEYS,
    LANE_ICON,
    LANES,
    build_flow_steps,
    supported_modules,
)
from stegolinopy.i18n import set_language, tr  # noqa: E402
from stegolinopy.mascot import PERSONALITIES, personality_names  # noqa: E402
from stegolinopy.modules import default_registry  # noqa: E402
from stegolinopy.pipeline import (  # noqa: E402
    STAGE_ICONS,
    STAGE_TOKEN_KEYS,
    STAGES,
    render_stage_token,
    stage_token_params,
)
from stegolinopy.translations_de import TABLE as DE_TABLE  # noqa: E402
from stegolinopy.translations_en import TABLE as EN_TABLE  # noqa: E402
from stegolinopy.translations_fr import TABLE as FR_TABLE  # noqa: E402
from stegolinopy.web.app import create_app  # noqa: E402

#: The three translation tables, in the order the SPA can ask for them.
TABLES = {"en": EN_TABLE, "de": DE_TABLE, "fr": FR_TABLE}

#: The sprite legend as documented in mascot.py's header; "." is transparent.
LEGEND = set(".#b^OT")

#: A plausible NVD base score per severity, so a seeded hit reads coherently.
SCORES = {"info": 0.0, "low": 3.7, "medium": 6.5, "high": 9.8}

#: cve-module rows that are not a CVE hit. The route skips all of them, the
#: same way gui_cve.cve_detail_fields() renders them as recorded facts only.
ROWS_WITHOUT_A_HIT = [
    ("bookkeeping, no cve", {"product": ""}),
    ("cve without an id", {"cve": {"severity": "high"}}),
    ("cve is not an object", {"cve": "CVE-2024-1"}),
    ("cve with an empty id", {"cve": {"id": ""}}),
]

#: Hosts the flow route must refuse — each breaks the IP-or-hostname rule
#: somewhere: empty, spaces, markup, a leading hyphen, an empty label, an
#: underscore, a port suffix, over the 253-character total.
MALFORMED_HOSTS = [
    ("empty", ""),
    ("spaces", "not a host"),
    ("markup", "<script>alert(1)</script>"),
    ("leading hyphen", "-bad"),
    ("empty label", "bad..label"),
    ("underscore", "under_score"),
    ("port suffix", "127.0.0.1:443"),
    ("too long", "x" * 254),
]


@pytest.fixture(autouse=True)
def _english() -> Iterator[None]:
    """Pin the i18n language: the rendered tokens are asserted in English."""
    set_language("en")
    yield
    set_language("en")


@pytest.fixture()
def client() -> Iterator[TestClient]:
    """A TestClient on the real app; same construction as test_web_api.py."""
    with TestClient(create_app()) as c:
        yield c


def _cve_finding(
    cve_id: str,
    host: str,
    port: int,
    severity: str = "high",
    cpe: str | None = None,
    service: str | None = None,
) -> dict[str, Any]:
    """One cve-module finding as the importer expects it: a real NVD hit."""
    data: dict[str, Any] = {
        "product": "acme",
        "version": "1.2.3",
        "cve": {
            "id": cve_id,
            "severity": severity,
            "base_score": SCORES[severity],
            "published": "2024-01-02T03:04:05Z",
            "last_modified": "2024-05-06T07:08:09Z",
            "status": "Analyzed",
            "description": "A buffer overflow in acme.",
            "source": "nvd",
        },
    }
    if cpe is not None:
        data["cpe"] = cpe
    if service is not None:
        data["service"] = service
    return {
        "module": "cve",
        "target": {"host": host, "port": port},
        "severity": severity,
        "summary": f"{cve_id}: overflow in acme",
        "key": f"cve:{cve_id}",
        "data": data,
    }


def _import(client: TestClient, findings: list[dict[str, Any]]) -> int:
    """POST the findings as a report file; return the recorded scan's id."""
    resp = client.post("/api/import/json", content=json.dumps({"findings": findings}).encode())
    assert resp.status_code == 201
    return resp.json()["history_id"]


def _wait_status(client: TestClient, job_id: str, timeout: float = 15.0) -> dict[str, Any]:
    """Poll the job endpoint until the job reaches a terminal status."""
    deadline = time.monotonic() + timeout
    job: dict[str, Any] = {}
    while time.monotonic() < deadline:
        job = client.get(f"/api/scans/{job_id}").json()["job"]
        if job["status"] in ("done", "cancelled", "error"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} stuck in {job.get('status')!r}")


def test_cve_route_is_empty_for_an_empty_database(client: TestClient) -> None:
    resp = client.get("/api/cve")
    assert resp.status_code == 200
    assert resp.json() == {"hits": []}


def test_cve_route_returns_the_recorded_hits_newest_scan_first(client: TestClient) -> None:
    older = _import(client, [_cve_finding("CVE-2024-1111", "10.0.0.7", 443)])
    newer = _import(client, [_cve_finding("CVE-2023-3333", "10.0.2.5", 8080, "medium")])
    hits = client.get("/api/cve").json()["hits"]
    assert [hit["scan_id"] for hit in hits] == [newer, older], "newest scan first"
    assert sorted(hits[0]) == [
        "cpe",
        "cve",
        "host",
        "port",
        "product",
        "scan_id",
        "service",
        "severity",
        "summary",
        "version",
    ]
    assert sorted(hits[0]["cve"]) == [
        "base_score",
        "description",
        "id",
        "last_modified",
        "published",
        "severity",
        "source",
        "status",
    ]
    assert hits[0] == {
        "scan_id": newer,
        "host": "10.0.2.5",
        "port": 8080,
        "service": "http-alt",
        "severity": "medium",
        "summary": "CVE-2023-3333: overflow in acme",
        "product": "acme",
        "version": "1.2.3",
        "cpe": "",
        "cve": {
            "id": "CVE-2023-3333",
            "severity": "medium",
            "base_score": SCORES["medium"],
            "published": "2024-01-02T03:04:05Z",
            "last_modified": "2024-05-06T07:08:09Z",
            "status": "Analyzed",
            "description": "A buffer overflow in acme.",
            "source": "nvd",
        },
    }


def test_cve_route_takes_the_service_from_the_port_and_the_cpe_from_the_row(
    client: TestClient,
) -> None:
    """A row carrying both fields still reports the catalog service for its port."""
    _import(
        client,
        [
            _cve_finding(
                "CVE-2024-9999",
                "10.0.0.9",
                443,
                cpe="cpe:2.3:a:acme:acme:1.2.3:*:*:*:*:*:*:*",
                service="stale-name",
            )
        ],
    )
    hit = client.get("/api/cve").json()["hits"][0]
    assert hit["service"] == "https", "the port decides the service, not the row"
    assert hit["cpe"] == "cpe:2.3:a:acme:acme:1.2.3:*:*:*:*:*:*:*"


@pytest.mark.parametrize(
    ("label", "data"), ROWS_WITHOUT_A_HIT, ids=[label for label, _ in ROWS_WITHOUT_A_HIT]
)
def test_cve_route_keeps_only_the_rows_that_carry_a_hit(
    client: TestClient, label: str, data: dict[str, Any]
) -> None:
    """A skip has to be selective: the real hit in the same scan still comes back."""
    _import(
        client,
        [
            {
                "module": "cve",
                "target": {"host": "10.0.0.9", "port": 80},
                "severity": "info",
                "summary": label,
                "key": "",
                "data": data,
            },
            _cve_finding("CVE-2024-1111", "10.0.0.7", 443),
        ],
    )
    hits = client.get("/api/cve").json()["hits"]
    assert [hit["cve"]["id"] for hit in hits] == ["CVE-2024-1111"], label


@pytest.mark.parametrize("stored", ["{not json", '["not an object"]', '"a string"'])
def test_cve_route_skips_a_row_whose_stored_data_is_unusable(
    client: TestClient, stored: str
) -> None:
    """No API can write this — the importer rejects it — so the database is
    edited directly, the way test_history.py seeds a legacy schema."""
    _import(client, [_cve_finding("CVE-2024-1111", "10.0.0.7", 443)])
    conn = sqlite3.connect(client.app.state.history.path)
    conn.execute("UPDATE findings SET data_json = ? WHERE module = 'cve'", (stored,))
    conn.commit()
    conn.close()
    assert client.get("/api/cve").json() == {"hits": []}, stored
    assert len(client.get("/api/history").json()["scans"]) == 1, "the scan survives"


def test_mascot_payload_is_sprite_data(client: TestClient) -> None:
    body = client.get("/api/mascot").json()
    assert sorted(body) == ["default", "palettes", "personalities"]
    assert body["default"] == "stego"
    assert [p["name"] for p in body["personalities"]] == personality_names()
    for personality in body["personalities"]:
        assert sorted(personality) == [
            "frames",
            "intro_key",
            "label_key",
            "name",
            "notes",
            "react",
            "size",
            "tempo_ms",
        ]
        frames = personality["frames"]
        assert len(frames) == 4, "one four-frame gallop cycle"
        assert {len(frame) for frame in frames} == {12}, "every frame is twelve rows"
        glyphs = {char for frame in frames for row in frame for char in row}
        assert glyphs <= LEGEND, f"{personality['name']} draws a glyph outside the legend"
        assert personality["size"] == {
            "width": max(len(row) for row in frames[0]),
            "height": len(frames[0]),
        }
        assert personality["tempo_ms"] > 0
        assert personality["notes"] and all(isinstance(note, str) for note in personality["notes"])
        assert personality["react"]
    assert sorted(body["palettes"]) == ["neon", "silhouette"]
    for name, palette in body["palettes"].items():
        assert set(palette) <= LEGEND - {"."}, f"{name} maps the transparent glyph"
        assert all(
            isinstance(color, str) and len(color) == 7 and color.startswith("#")
            for color in palette.values()
        ), f"{name} holds a colour that is not #rrggbb"


def test_every_mascot_key_resolves_in_all_three_tables() -> None:
    keys = {
        key
        for personality in PERSONALITIES.values()
        for key in (personality.intro_key, personality.label_key)
    }
    assert keys == {
        "stego_intro",
        "trex_intro",
        "diplodocus_intro",
        "personality.stego",
        "personality.trex",
        "personality.diplodocus",
    }
    for lang, table in TABLES.items():
        for key in sorted(keys):
            assert key in table, f"{lang} is missing {key}"
        set_language(lang)
        for key in sorted(keys):
            assert tr(key), f"{lang}:{key} translates to nothing"


def test_flow_modules_are_the_protocol_branches_not_the_registry(client: TestClient) -> None:
    modules = client.get("/api/flow/modules").json()["modules"]
    assert modules == supported_modules()
    registry = set(default_registry().names())
    assert set(modules) - registry == {"wol"}, (
        "the one module the picker can animate that the scan form cannot run"
    )
    assert registry - set(modules) == {"cve"}, (
        "the one registered module with no traffic to animate"
    )


def test_flow_steps_ship_keys_and_params_not_translations(client: TestClient) -> None:
    steps = client.get("/api/flow/steps", params={"module": "banner"}).json()["steps"]
    assert len(steps) == 5, "a bare-IP banner run is the handshake, the read, the close"
    assert steps[0] == {
        "lane": "TCP",
        "direction": "client->server",
        "direction_key": "flow.dir.client_to_server",
        "label": {"key": "flow.label.tcp_syn", "params": {}},
        "detail": {"key": "flow.tcp_syn", "params": {}},
    }
    for step in steps:
        assert sorted(step) == ["detail", "direction", "direction_key", "label", "lane"]
        assert sorted(step["label"]) == sorted(step["detail"]) == ["key", "params"]
        assert step["direction_key"] in DIRECTION_KEYS.values()
        assert step["lane"] in LANES


def test_a_hostname_grows_the_resolution_exchanges(client: TestClient) -> None:
    by_ip = client.get("/api/flow/steps", params={"module": "banner"}).json()["steps"]
    by_name = client.get(
        "/api/flow/steps", params={"module": "banner", "host": "example.com"}
    ).json()["steps"]
    assert [step["lane"] for step in by_name] == ["DNS", "DNS"] + [
        step["lane"] for step in by_ip
    ], "resolving a name is two exchanges the module really performs"


@pytest.mark.parametrize(
    ("label", "host"), MALFORMED_HOSTS, ids=[label for label, _ in MALFORMED_HOSTS]
)
def test_a_malformed_flow_host_is_a_keyed_400(client: TestClient, label: str, host: str) -> None:
    resp = client.get("/api/flow/steps", params={"module": "banner", "host": host})
    assert resp.status_code == 400, label
    err = resp.json()["error"]
    assert err["key"] == "invalid_request", label
    assert err["params"] == {"field": "host", "reason": "must be an IP address or a valid hostname"}


def test_a_localhost_host_keeps_the_dns_branch(client: TestClient) -> None:
    """The most common non-IP host a user types is a valid single label."""
    steps = client.get("/api/flow/steps", params={"module": "banner", "host": "localhost"})
    lanes = [step["lane"] for step in steps.json()["steps"]]
    assert lanes[:2] == ["DNS", "DNS"], "a hostname grows the resolution exchanges"


def test_an_unknown_flow_module_is_a_keyed_404(client: TestClient) -> None:
    resp = client.get("/api/flow/steps", params={"module": "nope"})
    assert resp.status_code == 404
    assert resp.json()["error"]["key"] == "not_found"
    assert resp.json()["error"]["params"] == {}


def test_every_flow_key_exists_in_all_three_tables() -> None:
    keys: set[str] = set()
    for module in supported_modules():
        for host, port in (("127.0.0.1", None), ("example.com", 443), ("10.0.0.5", 22)):
            for step in build_flow_steps(module, host, port):
                keys |= {step.label_key, step.detail_key, step.direction_key}
    assert len(keys) >= 100, "the branch tree is not what these tests think it is"
    for lang, table in TABLES.items():
        missing = sorted(key for key in keys if key not in table)
        assert not missing, f"{lang} is missing {missing}"
    assert set(LANE_ICON) == set(LANES), "every lane has a display glyph"


def test_pipeline_stage_tokens_render_the_strings_the_gui_logs() -> None:
    findings = [
        Finding(
            module="banner",
            target=Target("10.0.0.7", 80),
            severity="high",
            summary="overflow",
            capture=b"ABCD",
            frames=[("server->client", 4)],
        ),
        Finding(module="banner", target=Target("10.0.0.7", 80), severity="info", summary="second"),
    ]
    targets = [Target("10.0.0.7", 80), Target("10.0.0.9")]
    assert [render_stage_token(stage, findings, targets) for stage, _ in STAGES] == [
        "2 targets: 10.0.0.7:80, 10.0.0.9",
        "plan 2 findings under bounded concurrency",
        "modules: banner",
        "4 B captured, 1 segment-frame records",
        "parse: banner -> layer trees",
        "2 findings: severities high, info",
        "render rows, hexdump, layer trees, packet framing",
    ]
    assert stage_token_params("gui", findings, targets) == {}, "a literal stage takes no params"
    assert render_stage_token("nope", findings, targets) == ""
    assert stage_token_params("nope", findings, targets) is None


def test_every_pipeline_key_exists_in_all_three_tables() -> None:
    assert [stage for stage, _ in STAGES] == [
        "targets",
        "engine",
        "modules",
        "capture",
        "parser",
        "findings",
        "gui",
    ]
    assert set(STAGE_ICONS) == {stage for stage, _ in STAGES}
    keys = {label for _, label in STAGES} | set(STAGE_TOKEN_KEYS.values()) | {"none"}
    for lang, table in TABLES.items():
        missing = sorted(key for key in keys if key not in table)
        assert not missing, f"{lang} is missing {missing}"


def test_pipeline_stages_endpoint_returns_raw_params(
    client: TestClient, sync_banner_server: int
) -> None:
    body = {
        "spec": "127.0.0.1",
        "ports": [str(sync_banner_server)],
        "modules": ["portscan", "banner"],
    }
    job = client.post("/api/scans", json=body).json()["job"]
    finished = _wait_status(client, job["id"])
    assert finished["status"] == "done"

    stages = client.get("/api/pipeline/stages", params={"job_id": job["id"]}).json()["stages"]
    assert [stage["id"] for stage in stages] == [stage for stage, _ in STAGES]
    for stage in stages:
        assert sorted(stage) == ["icon", "id", "label_key", "token"]
        assert stage["icon"] == STAGE_ICONS[stage["id"]]
        assert stage["label_key"] == dict(STAGES)[stage["id"]]
        assert stage["token"]["key"] == STAGE_TOKEN_KEYS[stage["id"]]
        assert isinstance(stage["token"]["params"], dict), "a known stage always has params"

    params = {stage["id"]: stage["token"]["params"] for stage in stages}
    summaries = client.get(f"/api/scans/{job['id']}/findings").json()["findings"]
    modules = sorted({finding["module"] for finding in summaries})
    assert params["targets"]["count"] == finished["n_targets"]
    assert params["targets"]["hosts"] == [f"127.0.0.1:{sync_banner_server}"]
    assert params["engine"]["count"] == len(summaries)
    assert params["modules"]["mods"] == modules
    assert params["parser"]["kinds"] == modules
    assert params["findings"]["count"] == len(summaries)
    assert params["findings"]["sev"] == sorted({f["severity"] for f in summaries})
    assert isinstance(params["capture"]["bytes"], int)
    assert isinstance(params["capture"]["frames"], int)


def test_pipeline_stages_of_an_unknown_job_is_a_keyed_404(client: TestClient) -> None:
    resp = client.get("/api/pipeline/stages", params={"job_id": "nope"})
    assert resp.status_code == 404
    assert resp.json()["error"]["key"] == "not_found"
