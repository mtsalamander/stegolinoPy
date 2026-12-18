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
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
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

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> Finding:
        """Rebuild a Finding from the dict shape produced by to_json().

        Accepts capture as a hex string (or None) and frames as a list of
        {direction, size} dicts. Unknown keys in `d` are ignored.
        """
        capture_hex = d.get("capture")
        frames = [
            (str(f.get("direction", "")), int(f.get("size", 0)))
            for f in d.get("frames", [])
        ]
        return cls(
            module=str(d.get("module", "")),
            target=Target(host=str(d.get("target", {}).get("host", "")),
                          port=d.get("target", {}).get("port")),
            severity=d.get("severity", "info"),
            summary=str(d.get("summary", "")),
            data=dict(d.get("data", {})),
            capture=bytes.fromhex(capture_hex) if capture_hex else None,
            frames=frames,
        )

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
    concurrency: int = 256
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
