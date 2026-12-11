"""Typed scan result objects: Target, Finding, ScanReport, ScanContext.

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
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import ssl
from dataclasses import asdict, dataclass, field
from typing import Any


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

    severity: "info" | "low" | "medium" | "high"
    data must be JSON-serializable.
    capture: raw bytes transferred (optional), analyzed by the GUI.
    frames: per-direction segment records (direction, size), optional.
    """

    module: str
    target: Target
    severity: str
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
        return d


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
        import json

        findings = []
        for f in self.findings:
            d = asdict(f)
            d["target"] = asdict(f.target)
            d["capture"] = f.capture.hex() if f.capture is not None else None
            d["frames"] = [{"direction": dirn, "size": size} for dirn, size in f.frames]
            findings.append(d)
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