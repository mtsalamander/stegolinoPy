"""Typed scan result objects: Target, Finding, ScanReport, ScanContext.
Last updated: 2026-12-28 22:10

What it is for:
    The data model of the whole system, defined once and shared by every
    module, the engine, the reporters, and the GUI.

Flow:
    Target: an immutable (host, port) pair produced by engine/targets.
    Finding: one observation a module makes about a target, optionally with
        raw capture bytes; to_json() serializes it (hex-encoding captures).
    ScanReport: aggregates targets + findings for a run; to_json() for export.
    ScanContext: per-run shared state (timeout, SSL context, cooperative
        cancellation) passed to every module's run().
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import json
import ssl
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from stegolinopy.analysis.osi_model import OsiLayer

Severity = Literal["info", "low", "medium", "high"]

#: Default number of concurrently in-flight probes. Single source of truth:
#: the CLI, the GUI, and ScanRunner all derive their defaults from this.
DEFAULT_CONCURRENCY = 64

#: Bounds for the timing controls. GUI spinboxes accept arbitrary typed text
#: and CLI flags arbitrary values, so both validate against these before use
#: (App._timing_inputs() / cli.main()).
TIMEOUT_MIN, TIMEOUT_MAX = 0.1, 60.0
CONCURRENCY_MIN, CONCURRENCY_MAX = 1, 4096


@dataclass(frozen=True, slots=True)
class Target:
    """A single scan target."""

    host: str
    port: int | None = None

    def __str__(self) -> str:
        if self.port is None:
            return self.host
        return f"{self.host}:{self.port}"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single observation produced by a module for a target.

    severity: one of the Severity literal values ("info"|"low"|"medium"|"high")
    data must be JSON-serializable.
    capture: raw bytes transferred (optional), analyzed by the GUI.
    frames: per-direction segment records (direction, size), optional.
    """

    module: str
    target: Target
    severity: Severity
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    capture: bytes | None = None
    frames: list[tuple[str, int]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["target"] = asdict(self.target)
        if self.capture is not None:
            d["capture"] = self.capture.hex()
        else:
            d["capture"] = None
        d["frames"] = [{"direction": dirn, "size": size} for dirn, size in self.frames]
        layer = self.osi_layer()
        d["osi_layer"] = layer.number if layer else None
        return d

    def osi_layer(self) -> OsiLayer | None:
        """The OSI layer this finding was observed at (None for custom modules)."""
        from stegolinopy.analysis.osi_model import osi_layer_for

        return osi_layer_for(self.module)


@dataclass(slots=True)
class ScanReport:
    """Aggregated results of a scan run."""

    targets: list[Target] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def count(self, module: str) -> int:
        return sum(1 for f in self.findings if f.module == module)

    def to_json(self) -> str:
        findings = [f.to_json() for f in self.findings]
        return json.dumps(
            {
                "targets": [asdict(t) for t in self.targets],
                "findings": findings,
            },
            indent=2,
        )


@dataclass(slots=True)
class ScanContext:
    """Shared state for one scan run: cancellation, timeouts, per-run options."""

    timeout: float = 2.0
    ssl_context: ssl.SSLContext | None = None
    concurrency: int = DEFAULT_CONCURRENCY
    _cancelled: bool = False

    def get_ssl_context(self) -> ssl.SSLContext:
        """SSL context for outbound TLS connections."""
        return self.ssl_context or ssl.create_default_context()

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True

    def check(self) -> None:
        """Raise CancelledError if the scan was cancelled. Modules call this in loops."""
        if self._cancelled:
            raise asyncio.CancelledError()
