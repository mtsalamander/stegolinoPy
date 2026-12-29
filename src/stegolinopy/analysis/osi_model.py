"""ISO/OSI model mapping: where each protocol and stegolinopy component fits.
Last updated: 2026-12-29 18:55

What it is for:
    Explains the ISO/OSI 7-layer model and maps every protocol stegolinopy
    speaks (and every component that produces it) onto the right layer, so
    the app doubles as a teaching tool for networking fundamentals.

Flow:
    The layer registry (OsiLayer, OSI_LAYERS) and the module -> layer
    mapping (osi_layer_for) live in core/models.py; this module builds
    the teaching table on top: LAYER_MAP maps protocol / component names
    -> (layer index, note). The GUI's "OSI Model" window renders the
    table; the CLI can print it with --osi-model.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass

from stegolinopy.core.models import OSI_LAYERS, OsiLayer
from stegolinopy.i18n import tr


def layer_name(number: int) -> str:
    """Translated name of one OSI layer."""
    return tr(f"osi.layer.{number}.name")


def layer_role(number: int) -> str:
    """Translated plain-language role of one OSI layer."""
    return tr(f"osi.layer.{number}.role")


def entry_name(entry: LayerEntry) -> str:
    """Translated name of one mapped protocol/component."""
    key = f"osi.map.{entry.key}.name"
    return tr(key) if entry.key else entry.name


def entry_note(entry: LayerEntry) -> str:
    """Translated note of one mapped protocol/component."""
    key = f"osi.map.{entry.key}.note"
    return tr(key) if entry.key else entry.note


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
        "each built-in scan module speaks one application protocol", "modules",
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
    LayerEntry("Wake-on-LAN magic packet", 2, "Fire-and-forget broadcast (UDP/9) that wakes a sleeping NIC", "wol"),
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
                name=layer_name(layer.number),
                role=layer_role(layer.number),
            )
        )
        for entry in by_layer[layer.number]:
            lines.append(f"    {entry_name(entry)}: {entry_note(entry)}")
        lines.append("")
    return "\n".join(lines)
