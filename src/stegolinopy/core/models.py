"""Typed scan result objects: Target, Finding, ScanReport, ScanContext, OsiLayer.
Last updated: 2026-12-29 18:55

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
    OsiLayer / OSI_LAYERS / osi_layer_for(): the canonical 7-layer registry
        and the module -> layer mapping that tags each Finding.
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
from typing import Any, Literal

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
    key: stable machine-readable code naming the detection kind (e.g. the CVE
        id); modules that can report several distinct kinds on the same
        (module, target, severity) tuple set one. The history diff compares
        findings on it — never on the translated, run-variable summary.
        Empty for modules that emit at most one kind per target.
    data must be JSON-serializable.
    capture: raw bytes transferred (optional), analyzed by the GUI.
    frames: per-direction segment records (direction, size), optional.
    """

    module: str
    target: Target
    severity: Severity
    summary: str
    key: str = ""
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


@dataclass(frozen=True, slots=True)
class OsiLayer:
    """One ISO/OSI layer with its number, name, and plain-language role."""

    number: int  # 7 (application) down to 1 (physical)
    name: str
    role: str


# Layers ordered top-down (7 -> 1), the way people usually draw them.
# analysis/osi_model.py builds its teaching table on these numbers.
OSI_LAYERS: list[OsiLayer] = [
    OsiLayer(7, "Application", "Network applications and protocols (HTTP, DNS, SSH, SNMP, TLS handshake content)"),
    OsiLayer(6, "Presentation", "Data representation: encryption, compression, syntax (TLS records, ASN.1/BER)"),
    OsiLayer(5, "Session", "Session control between applications (TLS session resumption, NetBIOS session service)"),
    OsiLayer(4, "Transport", "End-to-end delivery: TCP (reliable, ordered) and UDP (best-effort)"),
    OsiLayer(3, "Network", "Addressing and routing: IP, ICMP, CIDR subnets, NAT"),
    OsiLayer(2, "Data Link", "Frame delivery on one link: Ethernet, MAC addresses, ARP, VLAN"),
    OsiLayer(1, "Physical", "Bits on the wire: cables, radio, hubs, signal levels"),
]


# Module name -> OSI layer number. Explicit table: fuzzy substring matching
# over the analysis table is ambiguous (e.g. "snmp" also appears in an L6
# note). Each module probes exactly one protocol, so one layer is the right
# answer.
_MODULE_LAYER: dict[str, int] = {
    "portscan": 4,    # TCP connection attempts -> Transport
    "banner": 7,       # application banner strings -> Application
    "httpprobe": 7,    # HTTP -> Application
    "tlsprobe": 7,     # TLS handshake content -> Application (records span L6/L4)
    "icmp": 3,         # IP diagnostics -> Network
    "snmp": 7,         # SNMP application protocol -> Application
    "arpscan": 2,      # ARP/MAC -> Data Link
    "cve": 7,           # CVE lookup over banners/HTTP -> Application
    "rdns": 7,          # DNS name resolution (PTR/A) -> Application
    "osfingerprint": 3, # OS guess from TTL/banner -> Network heuristics
    "discovery": 7,     # SSDP/mDNS/NetBIOS probes -> Application
    "sshprobe": 7,      # SSH banner + KEXINIT -> Application
    "ntpprobe": 7,      # NTP mode/stratum analysis -> Application
    "quicprobe": 7,     # QUIC long-header fields -> Application
    "wsprobe": 7,       # WebSocket upgrade handshake -> Application
    "dnsprobe": 7,      # DNS query/response analysis -> Application
    "smtpprobe": 7,     # SMTP greeting + EHLO -> Application
    "ftpprobe": 7,      # FTP greeting + SYST -> Application
    "redisprobe": 7,     # Redis PING + INFO -> Application
    "mqttprobe": 7,      # MQTT CONNECT + CONNACK -> Application
    "modbusprobe": 7,   # Modbus TCP MBAP/PDU -> Application
    "vncprobe": 7,       # VNC RFB greeting + security types -> Application
    "ldapprobe": 7,      # LDAP BindRequest/Response -> Application
    "wol": 2,         # WoL magic packet broadcast -> Data Link
}


def osi_layer_for(module: str) -> OsiLayer | None:
    """The OSI layer a scan module's findings live at (None when unmapped).

    Used to tag every Finding with its layer number/name, so results can
    be grouped/filtered by where in the protocol stack they were observed.
    """
    if module not in _MODULE_LAYER:
        return None
    number = _MODULE_LAYER[module]
    for layer in OSI_LAYERS:
        if layer.number == number:
            return layer
    return None
