"""Scan history persistence (sqlite3) and scan-to-scan diff.
Last updated: 2026-12-30 13:55

What it is for:
    Every completed scan is recorded in a small sqlite3 database so the GUI
    can list past runs and diff two of them (what is new, what got resolved).
    The database is stdlib sqlite3 only — no ORM, no third-party driver.

Flow:
    HistoryStore(path=None) opens (creating parents on demand) the database
    at STEGOLINOPYPY_HISTORY_DB or ~/.stegolinopy/history.db. record()
    stores one ScanReport as a scans row plus one findings row per finding,
    tagged with an origin ("scan" for a real run, "import" for findings
    loaded from a JSON/PCAP file); list_scans() returns the newest runs;
    load_findings() reconstructs the Finding objects; findings_for_module()
    returns every stored finding of one module, each with its scan id and
    raw data_json (the cross-scan CVE aggregate reads that); delete_scan()
    removes a run; scan_exists() checks whether an id is recorded; diff()
    compares two runs by finding identity (module, host, port, severity,
    key).

Threading:
    One connection (check_same_thread=False) guarded by a threading.Lock —
    the GUI records from its scan worker thread. ":memory:" paths work too
    (the persistent connection is what keeps them alive).

Scope:
    Finding data is stored as JSON; capture bytes and frames are NOT
    persisted (history is for comparison, not for re-analysis). The diff
    identity is language- and run-variance-neutral: it uses the
    machine-readable Finding.key, never the translated summary. Databases
    from before the key and origin columns existed are migrated on open,
    so a legacy scan reads back as origin='scan'. The database file is
    tightened to 0600 on every open, and the app's own directory to 0700 —
    recorded scans are recon data.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from stegolinopy.core.models import Finding, ScanReport, Severity, Target

logger = logging.getLogger(__name__)

#: Environment variable that redirects the history database (tests, portables).
ENV_DB = "STEGOLINOPYPY_HISTORY_DB"

#: Database file name inside the default history directory.
DB_FILENAME = "history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL NOT NULL,
    n_targets INTEGER NOT NULL,
    n_findings INTEGER NOT NULL,
    origin TEXT NOT NULL DEFAULT 'scan'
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


def default_db_path() -> Path:
    """Where the history database lives: env override, else ~/.stegolinopy."""
    env = os.environ.get(ENV_DB, "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".stegolinopy" / DB_FILENAME


@dataclass(frozen=True, slots=True)
class ScanRecord:
    """One recorded scan run (metadata only; findings live in the table).

    origin is how the run got recorded: "scan" for a real scan, "import"
    for findings loaded from a JSON/PCAP file.
    """

    id: int
    started_at: float
    finished_at: float
    n_targets: int
    n_findings: int
    origin: str = "scan"


@dataclass(frozen=True, slots=True)
class ScanDiff:
    """Findings that appeared between two runs, and those that disappeared."""

    new: list[Finding]
    resolved: list[Finding]


@dataclass(frozen=True, slots=True)
class ModuleFinding:
    """One stored finding, as raw as the database holds it.

    Carries the scan id so a cross-scan aggregate (the CVE dashboard) can
    tell which run a detection came from; data_json is deliberately
    unparsed — interpreting it belongs to the caller that knows the module.
    """

    scan_id: int
    host: str
    port: int | None
    severity: str
    summary: str
    data_json: str


def _identity(finding: Finding) -> tuple[str, str, int | None, str, str]:
    """The diff identity of a finding: language- and run-variance-neutral.

    The translated summary is deliberately NOT part of it — it varies with
    UI language and with run-specific values (latency, counts), so comparing
    it would report spurious changes on every re-scan. The machine-readable
    key tells apart detections that share module/host/port/severity (e.g.
    two CVEs); modules without one emit at most one kind per target.
    """
    return (
        finding.module,
        finding.target.host,
        finding.target.port,
        finding.severity,
        finding.key,
    )


def _select(findings: list[Finding], wanted: Counter) -> list[Finding]:
    """The first `wanted[key]` findings of each identity key, in scan order."""
    remaining = Counter(wanted)
    out: list[Finding] = []
    for finding in findings:
        key = _identity(finding)
        if remaining.get(key, 0) > 0:
            out.append(finding)
            remaining[key] -= 1
    return out


class HistoryStore:
    """sqlite3-backed scan history: record, list, load, delete, diff.

    findings_for_module() reads one module's rows across every recorded
    scan — the raw material of the web app's CVE aggregate.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else default_db_path()
        self._lock = threading.Lock()
        self._conn = self._connect()

    @property
    def path(self) -> Path:
        """The database file (":memory:" for in-memory stores)."""
        return self._path

    def _connect(self) -> sqlite3.Connection:
        persistent = str(self._path) != ":memory:"
        if persistent:
            parent = self._path.parent
            created = not parent.is_dir()
            parent.mkdir(parents=True, exist_ok=True)
            # The app's own directory — and any directory we create for it —
            # is owner-only from birth; a pre-existing user-chosen directory
            # is left alone so we never lock out someone else's layout.
            if created or parent == Path.home() / ".stegolinopy":
                try:
                    os.chmod(parent, 0o700)
                except OSError as exc:
                    logger.warning("history: could not tighten directory permissions: %s", exc)
        conn = sqlite3.connect(str(self._path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(_SCHEMA)
        # Databases created before the key column existed get it added; their
        # rows then diff on key='' exactly like unkeyed modules.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)")}
        if "key" not in columns:
            conn.execute("ALTER TABLE findings ADD COLUMN key TEXT NOT NULL DEFAULT ''")
        # Same for the scans origin column: every pre-existing run predates
        # it, so legacy rows read back as origin='scan' — which is the truth.
        scan_columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        if "origin" not in scan_columns:
            conn.execute("ALTER TABLE scans ADD COLUMN origin TEXT NOT NULL DEFAULT 'scan'")
        conn.commit()
        if persistent:
            # Recorded scans are recon data (hosts, ports, banners): tighten
            # the file on every open, so databases left loose by an earlier
            # version get fixed too.
            try:
                os.chmod(self._path, 0o600)
            except OSError as exc:
                logger.warning("history: could not tighten database permissions: %s", exc)
        return conn

    def record(self, report: ScanReport, started_at: float | None = None,
               origin: str = "scan") -> int:
        """Store one completed scan; returns its scan id.

        origin tags the run's provenance: "scan" for a real run, "import"
        for findings loaded from a JSON/PCAP file.
        """
        started = time.time() if started_at is None else started_at
        finished = time.time()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO scans (started_at, finished_at, n_targets, n_findings,"
                " origin) VALUES (?, ?, ?, ?, ?)",
                (started, finished, len(report.targets), len(report.findings), origin),
            )
            scan_id = int(cur.lastrowid or 0)
            self._conn.executemany(
                "INSERT INTO findings (scan_id, module, severity, host, port, summary, key, data_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        scan_id,
                        finding.module,
                        finding.severity,
                        finding.target.host,
                        finding.target.port,
                        finding.summary,
                        finding.key,
                        json.dumps(finding.data, sort_keys=True),
                    )
                    for finding in report.findings
                ],
            )
            self._conn.commit()
            return scan_id

    def list_scans(self, limit: int = 100) -> list[ScanRecord]:
        """The newest scans first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, started_at, finished_at, n_targets, n_findings, origin"
                " FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            ScanRecord(
                id=row["id"],
                started_at=row["started_at"],
                finished_at=row["finished_at"],
                n_targets=row["n_targets"],
                n_findings=row["n_findings"],
                origin=row["origin"],
            )
            for row in rows
        ]

    def load_findings(self, scan_id: int) -> list[Finding]:
        """Reconstruct the findings of one scan (capture/frames are not stored)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT module, severity, host, port, summary, key, data_json"
                " FROM findings WHERE scan_id = ? ORDER BY id",
                (scan_id,),
            ).fetchall()
        return [
            Finding(
                module=row["module"],
                target=Target(host=row["host"], port=row["port"]),
                severity=cast(Severity, row["severity"]),
                summary=row["summary"],
                key=row["key"],
                data=json.loads(row["data_json"]),
            )
            for row in rows
        ]

    def findings_for_module(self, module: str) -> list[ModuleFinding]:
        """Every stored finding of one module, newest scan first.

        Backs the cross-scan CVE aggregate; the raw data_json comes back
        unparsed so this layer stays module-agnostic.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT scan_id, host, port, severity, summary, data_json"
                " FROM findings WHERE module = ? ORDER BY scan_id DESC, id",
                (module,),
            ).fetchall()
        return [
            ModuleFinding(
                scan_id=row["scan_id"],
                host=row["host"],
                port=row["port"],
                severity=row["severity"],
                summary=row["summary"],
                data_json=row["data_json"],
            )
            for row in rows
        ]

    def delete_scan(self, scan_id: int) -> None:
        """Remove one scan and its findings."""
        with self._lock:
            self._conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self._conn.commit()

    def scan_exists(self, scan_id: int) -> bool:
        """Whether a scan with this id is recorded (CLI validation helper)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        return row is not None

    def diff(self, old_scan_id: int, new_scan_id: int) -> ScanDiff:
        """Compare two runs: what appeared in the new one, what vanished.

        Identity is (module, host, port, severity, key) with multiplicity:
        a finding that occurs three times in the new run but once in the old
        one counts as two "new" findings.
        """
        old = self.load_findings(old_scan_id)
        new = self.load_findings(new_scan_id)
        old_keys = Counter(_identity(f) for f in old)
        new_keys = Counter(_identity(f) for f in new)
        return ScanDiff(
            new=_select(new, new_keys - old_keys),
            resolved=_select(old, old_keys - new_keys),
        )

    def close(self) -> None:
        """Close the database connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> HistoryStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
