"""Tests for the sqlite3 scan history (history.py) and its CLI wiring.
Last updated: 2026-12-30 14:04

What it is for:
    Regression coverage for the scan-history store: record/list/load
    round-trips, the STEGOLINOPYPY_HISTORY_DB redirect, persistence across
    reopened connections, the origin tag (scan vs. import) and
    findings_for_module(), the new-vs-resolved diff (with multiplicity), the
    language-neutral key identity, migration of pre-key and pre-origin
    databases, the owner-only file permissions, deletion, and the CLI
    recording hook (real scans recorded, --self-test not). The conftest
    autouse fixture points the env var at a per-test tmp database, so
    nothing here touches the real ~/.stegolinopy.

Flow:
    Store tests use ":memory:" or tmp_path databases; the CLI tests drive
    main() against the real loopback banner server from conftest.py and
    then inspect the database through a fresh HistoryStore.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import sqlite3
import sys

import pytest

from stegolinopy.cli import main
from stegolinopy.core.models import Finding, ScanReport, Target
from stegolinopy.history import ENV_DB, HistoryStore, default_db_path


def _finding(module: str = "bannerprobe", host: str = "127.0.0.1", port: int | None = 22,
             severity: str = "info", summary: str = "ok", key: str = "",
             data: dict | None = None) -> Finding:
    return Finding(
        module=module,
        target=Target(host=host, port=port),
        severity=severity,  # type: ignore[arg-type]
        summary=summary,
        key=key,
        data=data or {},
    )


def _report(findings: list[Finding], targets: list[Target] | None = None) -> ScanReport:
    return ScanReport(targets=targets if targets is not None else [Target(host="127.0.0.1", port=22)],
                      findings=findings)


# ---------------------------------------------------------------------------
# Store basics
# ---------------------------------------------------------------------------


def test_record_and_list_roundtrip() -> None:
    with HistoryStore(":memory:") as store:
        scan_id = store.record(_report([_finding(summary="one"), _finding(summary="two")]),
                               started_at=1000.0)
        assert scan_id == 1
        scans = store.list_scans()
        assert len(scans) == 1
        assert scans[0].id == scan_id
        assert scans[0].started_at == 1000.0
        assert scans[0].n_targets == 1
        assert scans[0].n_findings == 2

        findings = store.load_findings(scan_id)
        assert [f.summary for f in findings] == ["one", "two"]
        assert findings[0].module == "bannerprobe"
        assert findings[0].target.host == "127.0.0.1"
        assert findings[0].target.port == 22
        assert findings[0].data == {}
        # Capture bytes and frames are deliberately not persisted.
        assert findings[0].capture is None
        assert findings[0].frames == []


def test_record_keeps_finding_data_json() -> None:
    with HistoryStore(":memory:") as store:
        scan_id = store.record(_report([_finding(data={"version": "1.2", "n": 3})]))
        (finding,) = store.load_findings(scan_id)
        assert finding.data == {"version": "1.2", "n": 3}


def test_record_defaults_to_scan_origin() -> None:
    with HistoryStore(":memory:") as store:
        store.record(_report([]))
        (scan,) = store.list_scans()
        assert scan.origin == "scan"


def test_origin_is_per_run_not_per_database(tmp_path) -> None:
    """An imported run is tagged 'import'; an ordinary scan in the same
    database keeps 'scan' — the UI badge has to tell them apart."""
    with HistoryStore(tmp_path / "history.db") as store:
        imported = store.record(_report([_finding()]), origin="import")
        scanned = store.record(_report([]))
        origins = {s.id: s.origin for s in store.list_scans()}
        assert origins == {imported: "import", scanned: "scan"}


def test_findings_for_module_returns_rows_newest_scan_first(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        older = store.record(_report([
            _finding(module="cve", severity="high", summary="CVE-2020-1: overflow",
                     key="cve:CVE-2020-1", data={"cve": {"id": "CVE-2020-1"}}),
            _finding(module="bannerprobe", summary="not a CVE"),
        ]))
        newer = store.record(_report([
            _finding(module="cve", severity="medium", summary="CVE-2024-9: second",
                     key="cve:CVE-2024-9", data={"cve": {"id": "CVE-2024-9"}}),
            _finding(module="cve", severity="low", port=None, summary="CVE-2024-8: no port",
                     key="cve:CVE-2024-8", data={"cve": {"id": "CVE-2024-8"}}),
        ]))
        hits = store.findings_for_module("cve")
        # Newest scan first, and only the module that was asked for: the
        # bannerprobe row is not in here.
        assert [h.scan_id for h in hits] == [newer, newer, older]
        assert [h.summary for h in hits] == ["CVE-2024-9: second", "CVE-2024-8: no port",
                                             "CVE-2020-1: overflow"]
        # Severity comes from the row, not from a default: three distinct
        # values in, three distinct values out.
        assert [h.severity for h in hits] == ["medium", "low", "high"]
        assert hits[0].host == "127.0.0.1"
        assert hits[0].port == 22
        assert hits[1].port is None
        # data_json comes back raw and byte-identical to what was stored.
        assert hits[0].data_json == '{"cve": {"id": "CVE-2024-9"}}'
        assert store.findings_for_module("nonexistent") == []


def test_env_var_redirects_the_database(tmp_path, monkeypatch) -> None:
    target = tmp_path / "sub" / "history.db"
    monkeypatch.setenv(ENV_DB, str(target))
    assert default_db_path() == target
    with HistoryStore() as store:
        assert store.path == target
        store.record(_report([]))
    assert target.exists()


def test_default_db_path_home_fallback(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(ENV_DB, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert default_db_path() == tmp_path / ".stegolinopy" / "history.db"


def test_persistence_across_reopened_store(tmp_path) -> None:
    db = tmp_path / "history.db"
    with HistoryStore(db) as store:
        scan_id = store.record(_report([_finding(summary="kept")]))
    assert db.exists()
    with HistoryStore(db) as store:
        scans = store.list_scans()
        assert [s.id for s in scans] == [scan_id]
        assert [f.summary for f in store.load_findings(scan_id)] == ["kept"]


def test_list_scans_returns_newest_first(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        first = store.record(_report([]))
        second = store.record(_report([]))
        assert [s.id for s in store.list_scans()] == [second, first]


def test_delete_scan_removes_scan_and_findings(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        keep = store.record(_report([_finding(summary="keep")]))
        drop = store.record(_report([_finding(summary="drop")]))
        store.delete_scan(drop)
        assert [s.id for s in store.list_scans()] == [keep]
        assert store.load_findings(drop) == []


def test_scan_exists(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        scan_id = store.record(_report([_finding()]))
        assert store.scan_exists(scan_id)
        assert not store.scan_exists(scan_id + 99)
        store.delete_scan(scan_id)
        assert not store.scan_exists(scan_id)


# ---------------------------------------------------------------------------
# Diff semantics
# ---------------------------------------------------------------------------


def test_diff_reports_new_and_resolved(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        old = store.record(_report([
            _finding(module="m1", summary="same"),
            _finding(module="m2", summary="goes away"),
        ]))
        new = store.record(_report([
            _finding(module="m1", summary="same"),
            _finding(module="m3", summary="appears"),
        ]))
        diff = store.diff(old, new)
        assert [f.summary for f in diff.new] == ["appears"]
        assert [f.summary for f in diff.resolved] == ["goes away"]


def test_diff_identity_includes_severity_and_host(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        old = store.record(_report([
            _finding(host="10.0.0.1", severity="low", summary="same text"),
        ]))
        # Same summary but a different host/severity: a new finding, not a match.
        new = store.record(_report([
            _finding(host="10.0.0.2", severity="low", summary="same text"),
            _finding(host="10.0.0.1", severity="high", summary="same text"),
        ]))
        diff = store.diff(old, new)
        assert len(diff.new) == 2
        # The old finding vanished -> exactly one resolved finding.
        assert len(diff.resolved) == 1
        assert diff.resolved[0].target.host == "10.0.0.1"
        assert diff.resolved[0].severity == "low"


def test_diff_counts_multiplicity(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        old = store.record(_report([_finding(summary="dup")]))
        new = store.record(_report([_finding(summary="dup"), _finding(summary="dup"),
                                    _finding(summary="dup")]))
        diff = store.diff(old, new)
        assert len(diff.new) == 2  # three in the new run, one in the old
        assert diff.resolved == []
        back = store.diff(new, old)
        assert len(back.resolved) == 2
        assert back.new == []


def test_diff_of_identical_scans_is_empty(tmp_path) -> None:
    with HistoryStore(tmp_path / "history.db") as store:
        first = store.record(_report([_finding(summary="x"), _finding(summary="y")]))
        second = store.record(_report([_finding(summary="x"), _finding(summary="y")]))
        diff = store.diff(first, second)
        assert diff.new == []
        assert diff.resolved == []


# ---------------------------------------------------------------------------
# Language-neutral identity, schema migration, file permissions
# ---------------------------------------------------------------------------


def test_diff_is_neutral_to_language_and_variance(tmp_path) -> None:
    """The same detection in another language — or with different run-variable
    detail like a latency figure — diffs clean: identity never uses summary."""
    with HistoryStore(tmp_path / "history.db") as store:
        old = store.record(_report([
            _finding(module="icmp", summary="Host is alive (rtt 1.2 ms)", data={"rtt_ms": 1.2}),
            _finding(module="cve", summary="CVE-2024-1234: buffer overflow (CVSS 7.8)",
                     key="cve:CVE-2024-1234"),
        ]))
        new = store.record(_report([
            _finding(module="icmp", summary="Rechner ist online (rtt 3.4 ms)", data={"rtt_ms": 3.4}),
            _finding(module="cve", summary="CVE-2024-1234: Pufferüberlauf (CVSS 7.8)",
                     key="cve:CVE-2024-1234"),
        ]))
        diff = store.diff(old, new)
        assert diff.new == []
        assert diff.resolved == []


def test_diff_distinguishes_same_tuple_findings_by_key(tmp_path) -> None:
    """Two CVE detections on one host:port with equal severity: swapping one
    for another is exactly one new + one resolved, not a silent no-op."""
    with HistoryStore(tmp_path / "history.db") as store:
        old = store.record(_report([
            _finding(module="cve", severity="high", summary="CVE-2020-1: ...", key="cve:CVE-2020-1"),
            _finding(module="cve", severity="high", summary="CVE-2020-2: ...", key="cve:CVE-2020-2"),
        ]))
        new = store.record(_report([
            _finding(module="cve", severity="high", summary="CVE-2020-2: ...", key="cve:CVE-2020-2"),
            _finding(module="cve", severity="high", summary="CVE-2024-9: ...", key="cve:CVE-2024-9"),
        ]))
        diff = store.diff(old, new)
        assert [f.key for f in diff.new] == ["cve:CVE-2024-9"]
        assert [f.key for f in diff.resolved] == ["cve:CVE-2020-1"]


#: The findings-table schema as shipped before the key column existed.
_PRE_KEY_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL NOT NULL,
    n_targets INTEGER NOT NULL,
    n_findings INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    module TEXT NOT NULL,
    severity TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER,
    summary TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_scan_id ON findings(scan_id);
"""


def test_pre_key_database_is_migrated(tmp_path) -> None:
    """A database written by an earlier version still opens, records, loads
    and diffs: the key column is added, legacy rows keep key ''."""
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.executescript(_PRE_KEY_SCHEMA)
    conn.execute(
        "INSERT INTO scans (started_at, finished_at, n_targets, n_findings)"
        " VALUES (?, ?, ?, ?)",
        (1000.0, 1001.0, 1, 1),
    )
    conn.execute(
        "INSERT INTO findings (scan_id, module, severity, host, port, summary, data_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (1, "bannerprobe", "info", "127.0.0.1", 22, "old run", "{}"),
    )
    conn.commit()
    conn.close()

    with HistoryStore(db) as store:
        assert [s.id for s in store.list_scans()] == [1]
        (legacy,) = store.load_findings(1)
        assert legacy.key == ""
        assert legacy.summary == "old run"
        new_id = store.record(_report([_finding(summary="old run", key="bannerprobe:ok")]))
        diff = store.diff(1, new_id)
        # The legacy row (key '') and the new keyed finding are different
        # identities, so this one upgrade diff honestly reports both as
        # changed — everything after it diffs on key as usual.
        assert [f.key for f in diff.new] == ["bannerprobe:ok"]
        assert [f.key for f in diff.resolved] == [""]
        # That database predates the origin column as well, so both
        # migrations ran and the legacy run reads back as an ordinary scan.
        assert store.list_scans()[0].origin == "scan"


#: The schema as shipped in 0.3.0: findings keyed, but scans without origin.
_PRE_ORIGIN_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL NOT NULL,
    n_targets INTEGER NOT NULL,
    n_findings INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    module TEXT NOT NULL,
    severity TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER,
    summary TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_scan_id ON findings(scan_id);
"""


def test_pre_origin_database_is_migrated(tmp_path) -> None:
    """A database from before the origin column still opens, lists, records
    and queries: its existing runs are ordinary scans."""
    db = tmp_path / "preorigin.db"
    conn = sqlite3.connect(db)
    conn.executescript(_PRE_ORIGIN_SCHEMA)
    conn.execute(
        "INSERT INTO scans (started_at, finished_at, n_targets, n_findings)"
        " VALUES (?, ?, ?, ?)",
        (1000.0, 1001.0, 1, 1),
    )
    conn.execute(
        "INSERT INTO findings (scan_id, module, severity, host, port, summary, key, data_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (1, "cve", "high", "127.0.0.1", 80, "CVE-2024-1234: overflow", "cve:CVE-2024-1234",
         '{"cve": {"id": "CVE-2024-1234"}}'),
    )
    conn.commit()
    conn.close()

    with HistoryStore(db) as store:
        (legacy,) = store.list_scans()
        assert legacy.origin == "scan"
        imported = store.record(_report([]), origin="import")
        origins = {s.id: s.origin for s in store.list_scans()}
        assert origins == {legacy.id: "scan", imported: "import"}
        (hit,) = store.findings_for_module("cve")
        assert hit.scan_id == legacy.id
        assert hit.data_json == '{"cve": {"id": "CVE-2024-1234"}}'


def test_database_file_is_owner_only(tmp_path) -> None:
    """Recorded scans are recon data: the file is 0600 and a directory we
    create for it is 0700 — on every open, so loose legacy files get fixed."""
    db = tmp_path / "sec" / "history.db"
    with HistoryStore(db) as store:
        store.record(_report([]))
    assert db.stat().st_mode & 0o777 == 0o600
    assert db.parent.stat().st_mode & 0o777 == 0o700
    # Re-opening tightens a file an earlier version left loose.
    db.chmod(0o644)
    with HistoryStore(db):
        pass
    assert db.stat().st_mode & 0o777 == 0o600


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------


def _run(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(sys, "argv", ["stegolinopy", *argv])
    return main()


def test_cli_records_real_scan_to_history(monkeypatch, capsys, banner_server: int) -> None:
    assert _run(["127.0.0.1", "-p", str(banner_server), "--timeout", "1"], monkeypatch) == 0
    capsys.readouterr()
    db = default_db_path()
    assert db.exists(), "CLI scan did not create the history database"
    with HistoryStore() as store:
        scans = store.list_scans()
        assert len(scans) == 1
        assert scans[0].n_targets == 1
        assert scans[0].n_findings >= 1
        assert store.load_findings(scans[0].id)


def test_cli_self_test_does_not_record(monkeypatch, capsys) -> None:
    assert _run(["--self-test"], monkeypatch) == 0
    capsys.readouterr()
    # --self-test bypasses the recording hook entirely: no database, no row.
    assert not default_db_path().exists()
