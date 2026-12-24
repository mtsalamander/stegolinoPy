"""ISO/OSI model mapping: where each protocol and stegolinopy component fits.
Last updated: 2026-12-24 20:24

What it is for:
    Explains the ISO/OSI 7-layer model and maps every protocol stegolinopy
    speaks (and every component that produces it) onto the right layer, so
    the app doubles as a teaching tool for networking fundamentals.

Flow:
    OSI_LAYERS defines the 7 layers bottom-up. LAYER_MAP maps protocol /
    component names -> (layer index, note). The GUI's "OSI Model" window
    renders the table; the CLI can print it with --osi-model.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from stegolinopy.i18n import tr


def _layer_name(number: int) -> str:
    return tr(f"osi.layer.{number}.name")


def _layer_role(number: int) -> str:
    return tr(f"osi.layer.{number}.role")


def _entry_name_by_key(entry: LayerEntry) -> str:
    key = f"osi.map.{entry.key}.name"
    return tr(key) if entry.key else entry.name


def _entry_note(entry: LayerEntry) -> str:
    key = f"osi.map.{entry.key}.note"
    return tr(key) if entry.key else entry.note


class _HasOsiLayer(Protocol):
    """The Finding-like shape summarize_layer_findings() consumes.

    Attributes are declared read-only (property-style) so frozen/slots
    dataclasses such as Finding satisfy the protocol structurally.
    """

    @property
    def module(self) -> str: ...

    @property
    def summary(self) -> str: ...

    def osi_layer(self) -> OsiLayer | None: ...


@dataclass(frozen=True, slots=True)
class OsiLayer:
    """One ISO/OSI layer with its number, name, and plain-language role."""

    number: int  # 7 (application) down to 1 (physical)
    name: str
    role: str


# Layers ordered top-down (7 -> 1), the way people usually draw them.
OSI_LAYERS: list[OsiLayer] = [
    OsiLayer(7, "Application", "Network applications and protocols (HTTP, DNS, SSH, SNMP, TLS handshake content)"),
    OsiLayer(6, "Presentation", "Data representation: encryption, compression, syntax (TLS records, ASN.1/BER)"),
    OsiLayer(5, "Session", "Session control between applications (TLS session resumption, NetBIOS session service)"),
    OsiLayer(4, "Transport", "End-to-end delivery: TCP (reliable, ordered) and UDP (best-effort)"),
    OsiLayer(3, "Network", "Addressing and routing: IP, ICMP, CIDR subnets, NAT"),
    OsiLayer(2, "Data Link", "Frame delivery on one link: Ethernet, MAC addresses, ARP, VLAN"),
    OsiLayer(1, "Physical", "Bits on the wire: cables, radio, hubs, signal levels"),
]


@dataclass(frozen=True, slots=True)
class LayerEntry:
    """One mapped item: protocol/component name -> OSI layer + note.

    ``key`` selects the translation-table slug (osi.map.<slug>.name/note);
    empty means "use the literal name/note fields as-is".
    """

    name: str
    layer: int  # OSI layer number (1-7)
    note: str
    key: str = ""


# Protocol/component -> OSI layer. Layer numbers refer to OSI_LAYERS.
# ``key`` selects the translation slug (osi.map.<slug>.name/note).
LAYER_MAP: list[LayerEntry] = [
    # --- Layer 7: Application ---
    LayerEntry("HTTP / HTTPS", 7, "Web protocols: requests/responses carried over TCP (443/80)", "http"),
    LayerEntry("DNS", 7, "Name resolution queries/responses; usually UDP/TCP port 53", "dns"),
    LayerEntry("SSH", 7, "Remote terminal protocol; its KEXINIT negotiates algorithms at L7", "ssh"),
    LayerEntry("SNMP", 7, "Device management protocol (UDP/161); queries MIB objects like sysDescr", "snmp"),
    LayerEntry("NTP", 7, "Time synchronization (UDP/123)", "ntp"),
    LayerEntry("TLS", 7, "Cryptographic protocol for HTTP/HTTPS; handshake at L7, records span L6/L4", "tls"),
    LayerEntry(
        "stegolinopy modules", 7,
        "portscan/banner/httpprobe/tlsprobe/snmp each speak one application protocol", "modules",
    ),
    # --- Layer 6: Presentation ---
    LayerEntry("TLS records (encryption)", 6, "Cipher suites encrypt/authenticate application data", "tls_records"),
    LayerEntry("ASN.1 / BER (SNMP)", 6, "SNMP's wire encoding of OIDs/values is an ASN.1 presentation format", "asn1"),
    LayerEntry("X.509 certificates", 6, "DER-encoded public keys/signatures presented by TLS servers", "cert"),
    # --- Layer 5: Session ---
    LayerEntry(
        "TLS session resumption", 5,
        "Session IDs/tickets let clients resume without a full handshake", "tls_session",
    ),
    LayerEntry("NetBIOS session service", 5, "Windows name-based session layer (TCP/139)", "netbios"),
    # --- Layer 4: Transport ---
    LayerEntry("TCP", 4, "Reliable ordered byte stream: sequence numbers, ACKs, window, retransmission", "tcp"),
    LayerEntry("UDP", 4, "Connectionless datagrams: DNS, SNMP, NTP, QUIC ride on it", "udp"),
    LayerEntry("portscan module", 4, "Opens TCP connections (SYN/SYN-ACK/ACK/RST) to test port state", "portscan"),
    LayerEntry("services catalog", 4, "Port -> service mapping (services.py) describes L4 endpoints", "services"),
    # --- Layer 3: Network ---
    LayerEntry("IP (IPv4/IPv6)", 3, "Addressing and routing; packets hop between networks", "ip"),
    LayerEntry("ICMP", 3, "Diagnostics: echo request/reply (ping), TTL exceeded, destination unreachable", "icmp"),
    LayerEntry("CIDR / subnets", 3, "Network prefixes like 192.168.0.0/24 define routable groups", "cidr"),
    LayerEntry("icmp module", 3, "Raw ICMP echo sockets measure reachability and RTT", "icmpmod"),
    LayerEntry("restriction policy", 3, "Private/public range filtering operates on L3 addresses", "policy"),
    # --- Layer 2: Data Link ---
    LayerEntry("Ethernet", 2, "Frame delivery on a local link; MAC addressing, MTU, VLAN tags", "ethernet"),
    LayerEntry("ARP", 2, "Resolves IP addresses to MAC addresses on the local link", "arp"),
    LayerEntry("arpscan module", 2, "Reads the OS ARP cache to map IP -> MAC (and OUI vendor)", "arpscan"),
    LayerEntry("MAC addresses", 2, "Burned-in hardware addresses; OUI prefix identifies the vendor", "mac"),
    # --- Layer 1: Physical ---
    LayerEntry("Cables / radio / hubs", 1, "The physical medium: bits, signal levels, link lights", "phy"),
]


def layer_of(name: str) -> OsiLayer | None:
    """Return the OSI layer for a protocol/component name (fuzzy substring match)."""
    lowered = name.lower()
    for entry in LAYER_MAP:
        if entry.name.lower() in lowered or lowered in entry.name.lower():
            return OSI_LAYERS[7 - entry.layer]
    return None


def osi_table_text() -> str:
    """Render the full mapping as aligned text for the CLI (--osi-model)."""
    lines = [tr("osi_table_title"), "=" * 60, ""]
    by_layer: dict[int, list[LayerEntry]] = {layer: [] for layer in range(1, 8)}
    for entry in LAYER_MAP:
        by_layer[entry.layer].append(entry)
    for layer in OSI_LAYERS:
        lines.append(
            tr(
                "osi_help_layer",
                number=layer.number,
                name=_layer_name(layer.number),
                role=_layer_role(layer.number),
            )
        )
        for entry in by_layer[layer.number]:
            lines.append(f"    {_entry_name_by_key(entry)}: {_entry_note(entry)}")
        lines.append("")
    return "\n".join(lines)


# Module name -> OSI layer number. Explicit table: fuzzy substring matching
# over LAYER_MAP is ambiguous (e.g. "snmp" also appears in the L6 note).
# Each module probes exactly one protocol, so one layer is the right answer.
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


@dataclass(frozen=True, slots=True)
class LayerFindingSummary:
    """Aggregated view of the findings observed at one OSI layer."""

    layer: OsiLayer
    total: int
    by_module: list[tuple[str, int, str]]  # (module, count, example summary)


def summarize_layer_findings(findings: Iterable[_HasOsiLayer], layer_number: int) -> LayerFindingSummary | None:
    """Aggregate findings at one OSI layer: total count + per-module examples.

    findings: iterable of objects exposing osi_layer() -> OsiLayer | None.
    Returns None when no finding carries that layer.
    """
    at_layer = [f for f in findings if (lay := f.osi_layer()) is not None and lay.number == layer_number]
    if not at_layer:
        return None
    layer = next(item for item in OSI_LAYERS if item.number == layer_number)
    by_module: dict[str, list[str]] = {}
    for finding in at_layer:
        by_module.setdefault(finding.module, []).append(finding.summary)
    examples = sorted(
        (module, len(summaries), summaries[0])
        for module, summaries in by_module.items()
    )
    return LayerFindingSummary(layer=layer, total=len(at_layer), by_module=examples)
