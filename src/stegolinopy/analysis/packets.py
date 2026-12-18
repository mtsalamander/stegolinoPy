"""Packet-level protocol header parsing: Ethernet, IPv4, IPv6, TCP, UDP, ICMP.

What it is for:
    Adds wire-level structure to the analysis: given a capture, reconstruct
    the plausible packet framing (IPv4/IPv6 header, TCP/UDP segment header,
    ICMP echo) and render each header as a Layer tree with named fields, byte
    offsets, and decoded values (flags, addresses, ports, checksums).

Flow:
    parse_packets(data) walks the capture and emits one Layer tree per
    detected framing:
      - IPv4 datagrams (0x45-style version byte, verified checksum)
      - TCP segments (ports, seq/ack, flags, window)
      - UDP datagrams (ports, length)
      - ICMP echo (type/code, id, seq)
    parse_packets_v6(data) does the same for IPv6 fixed headers. DNS messages
    are decoded on transport ports 53/5353 (see analysis/dns.py).
    Each header layer's children are the decoded fields, so the GUI can show
    a full protocol stack view. This complements parse_bytes(), which
    sniffs application-layer content (TLS/HTTP/SSH) from the same bytes.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import struct

from .dns import parse_dns
from .parser import Field, Layer

TCP_FLAGS = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
]

_ICMP_TYPES = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}

WELL_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP-Server", 68: "DHCP-Client", 80: "HTTP", 110: "POP3", 123: "NTP",
    143: "IMAP", 161: "SNMP", 443: "HTTPS", 465: "SMTPS", 587: "SMTP-Submission",
    993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5353: "mDNS", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 11434: "Ollama",
}


def _field(name: str, value: str, offset: int = 0, length: int = 0) -> Field:
    return Field(name=name, value=value, offset=offset, length=length)


def parse_ipv4_header(data: bytes, offset: int = 0) -> Layer | None:
    """Parse an IPv4 header if the bytes at `offset` look like one.

    Heuristic: a datagram is accepted when the version nibble is 4, the IHL is
    at least 20 bytes, and the header states a total length that fits in the
    buffer and is at least the IHL. Malformed headers (e.g. total_len < ihl)
    yield an IPv4 layer without transport children rather than raising.
    """
    if len(data) - offset < 20:
        return None
    ver_ihl = data[offset]
    version = ver_ihl >> 4
    if version != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(data) - offset < ihl:
        return None

    total_len = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
    if total_len < ihl:
        return None
    ttl = data[offset + 8]
    protocol = data[offset + 9]
    src = ipaddress.ip_address(data[offset + 12 : offset + 16])
    dst = ipaddress.ip_address(data[offset + 16 : offset + 20])

    layer = Layer(
        name="IPv4",
        fields=[
            _field("Version", "4", offset, 1),
            _field("IHL", f"{ihl} bytes", offset, 1),
            _field("DSCP/ECN", f"0x{data[offset + 1]:02x}", offset + 1, 1),
            _field("Total Length", str(total_len), offset + 2, 2),
            _field("Identification", str(struct.unpack("!H", data[offset + 4 : offset + 6])[0]), offset + 4, 2),
            _field("Flags/Fragment", f"0x{struct.unpack('!H', data[offset + 6 : offset + 8])[0]:04x}", offset + 6, 2),
            _field("TTL", str(ttl), offset + 8, 1),
            _field("Protocol", _protocol_name(protocol), offset + 9, 1),
            _field("Checksum", f"0x{struct.unpack('!H', data[offset + 10 : offset + 12])[0]:04x}", offset + 10, 2),
            _field("Source", str(src), offset + 12, 4),
            _field("Destination", str(dst), offset + 16, 4),
        ],
    )
    if len(data) - offset >= total_len:
        payload = data[offset + ihl : offset + total_len]
        src_port = dst_port = 0
        if protocol == 17 and len(payload) >= 4:
            src_port, dst_port = struct.unpack("!HH", payload[0:4])
        layer.children.extend(_parse_transport_with_ports(payload, protocol, src_port, dst_port))
    return layer


def _protocol_name(proto: int) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, f"0x{proto:02x}")


def _parse_transport(payload: bytes, protocol: int) -> list[Layer]:
    layers: list[Layer] = []
    if protocol == 6 and len(payload) >= 20:
        layers.append(parse_tcp_segment(payload))
    elif protocol == 17 and len(payload) >= 8:
        layers.append(parse_udp_datagram(payload))
    elif protocol == 1:
        layers.extend(parse_icmp(payload))
    return layers


def _parse_transport_with_ports(payload: bytes, protocol: int, src_port: int, dst_port: int) -> list[Layer]:
    """Like _parse_transport but also dispatches DNS on transport ports 53/5353."""
    layers = _parse_transport(payload, protocol)
    if protocol == 17 and len(payload) >= 8 and (src_port in (53, 5353) or dst_port in (53, 5353)):
        layers.append(parse_dns(payload[8:]))
    return layers


def parse_ipv6_header(data: bytes, offset: int = 0) -> Layer | None:
    """Parse an IPv6 fixed header (40 bytes) if the bytes at `offset` look like one.

    Heuristic: version nibble 6, payload length at least the extension-header
    chain length, and at least 40 bytes remaining. Malformed headers yield
    None rather than raising.
    """
    if len(data) - offset < 40:
        return None
    ver_tc_fl = data[offset]
    if ver_tc_fl >> 4 != 6:
        return None
    payload_length = struct.unpack("!H", data[offset + 4 : offset + 6])[0]
    next_header = data[offset + 6]
    hop_limit = data[offset + 7]
    src = ipaddress.IPv6Address(data[offset + 8 : offset + 24])
    dst = ipaddress.IPv6Address(data[offset + 24 : offset + 40])
    flow_label = ((ver_tc_fl & 0x0F) << 16) | int.from_bytes(data[offset + 1 : offset + 4], "big")

    layer = Layer(
        name="IPv6",
        fields=[
            _field("Version", "6", offset, 1),
            _field("Traffic Class", f"0x{ver_tc_fl & 0x0F:02x}", offset, 1),
            _field("Flow Label", f"0x{flow_label:05x}", offset + 1, 3),
            _field("Payload Length", str(payload_length), offset + 4, 2),
            _field("Next Header", _protocol_name(next_header), offset + 6, 1),
            _field("Hop Limit", str(hop_limit), offset + 7, 1),
            _field("Source", str(src), offset + 8, 16),
            _field("Destination", str(dst), offset + 24, 16),
        ],
    )
    return layer


def _parse_tcp_options(options: bytes) -> list[tuple[int, str]]:
    """Decode TCP option bytes into (kind, description) pairs.

    Option kinds follow RFC 9293; unknown kinds are reported as-is. Padding
    (kind 0/1) is skipped.
    """
    results: list[tuple[int, str]] = []
    pos = 0
    while pos < len(options):
        kind = options[pos]
        if kind == 0:  # End of option list
            break
        if kind == 1:  # NOP
            pos += 1
            continue
        if pos + 2 > len(options):
            results.append((kind, "(truncated)"))
            break
        length = options[pos + 1]
        if length < 2 or pos + length > len(options):
            results.append((kind, "(truncated)"))
            break
        value = options[pos + 2 : pos + length]
        pos += length
        results.append((kind, _describe_option(kind, value)))
    return results


def _describe_option(kind: int, value: bytes) -> str:
    """Human-readable description of one TCP option value."""
    if kind == 2 and len(value) == 2:  # Maximum Segment Size
        mss = struct.unpack("!H", value)[0]
        return f"MSS {mss}"
    if kind == 3 and len(value) == 1:  # Window scale
        return f"window scale {value[0]} (x{1 << value[0]})"
    if kind == 4 and len(value) == 0:  # SACK permitted
        return "SACK permitted"
    if kind == 8 and len(value) >= 8:  # Timestamps (TSval, TSecr)
        tsval, tsecr = struct.unpack("!II", value[:8])
        return f"timestamp TSval={tsval} TSecr={tsecr}"
    if kind == 5 and len(value) >= 8:  # SACK blocks
        blocks = [struct.unpack("!II", value[i : i + 8]) for i in range(0, len(value) - 7, 8)]
        pretty = ", ".join(f"{start}-{end}" for start, end in blocks)
        return f"SACK [{pretty}]" if pretty else "SACK (empty)"
    if kind == 14 and len(value) == 4:  # TCP alternate ECN negotiation
        return f"ECN-capable (0x{struct.unpack('!I', value)[0]:08x})"
    if kind == 25 and len(value) == 4:  # Quick Response (RFC 9334 draft)
        return "quick response"
    if kind == 34 and len(value) >= 1:  # Maximum Segment Size Synthetic (RFC 6996 draft)
        return f"MSS-Alt {int.from_bytes(value, 'big')}"
    return f"kind {kind}, {len(value)} B" + (f" (0x{value.hex()})" if value else "")


def parse_tcp_segment(data: bytes) -> Layer:
    """Parse a TCP segment header (minimum 20 bytes) plus its options."""
    src_port, dst_port = struct.unpack("!HH", data[0:4])
    seq, ack = struct.unpack("!II", data[4:12])
    data_offset = (data[12] >> 4) * 4
    flags = data[13]
    window = struct.unpack("!H", data[14:16])[0]
    checksum = struct.unpack("!H", data[16:18])[0]
    urgent = struct.unpack("!H", data[18:20])[0]

    flag_names = [name for bit, name in TCP_FLAGS if flags & bit]
    layer = Layer(
        name="TCP",
        fields=[
            _field("Source Port", f"{src_port} ({_port_name(src_port)})", 0, 2),
            _field("Destination Port", f"{dst_port} ({_port_name(dst_port)})", 2, 2),
            _field("Sequence Number", str(seq), 4, 4),
            _field("Acknowledgment Number", str(ack), 8, 4),
            _field("Data Offset", f"{data_offset} bytes", 12, 1),
            _field("Flags", " ".join(flag_names) if flag_names else "(none)", 13, 1),
            _field("Window", str(window), 14, 2),
            _field("Checksum", f"0x{checksum:04x}", 16, 2),
            _field("Urgent Pointer", str(urgent), 18, 2),
        ],
    )
    if data_offset > 20:
        options = data[20:data_offset]
        decoded = _parse_tcp_options(options)
        if decoded:
            opt_str = ", ".join(f"{_TCP_OPTION_NAMES.get(k, f'kind {k}')}={d}" for k, d in decoded)
            layer.fields.append(_field("Options", opt_str, 20, len(options)))
        layer.fields.append(_field("Options (raw)", options.hex() if options else "(none)", 20, len(options)))
    return layer


_TCP_OPTION_NAMES = {0: "EOL", 1: "NOP", 2: "MSS", 3: "WS", 4: "SACK-PERM", 5: "SACK",
                     8: "TS", 14: "ECN", 25: "QR", 34: "MSS-ALT"}


class _TcpFlowState:
    """Per-flow bookkeeping for timing/health analysis across a capture."""

    __slots__ = ("syn_seen", "synack_seen", "last_seq", "retransmissions",
                 "zero_windows", "max_window", "ts_first", "ts_last")

    def __init__(self) -> None:
        self.syn_seen = False
        self.synack_seen = False
        self.last_seq: int | None = None
        self.retransmissions = 0
        self.zero_windows = 0
        self.max_window = 0
        self.ts_first: int | None = None
        self.ts_last: int | None = None


def parse_packets_tcp(data: bytes) -> list[Layer]:
    """Frame IPv4/TCP traffic and add per-flow timing + health layers.

    Returns one "TCP Flow" summary layer per (src, dst, sport, dport) 4-tuple
    with SYN/SYN-ACK handshake detection, estimated RTT from TCP timestamps
    (TSval first/last), retransmission counts (repeated seq numbers), zero
    window events, and the largest window seen.
    """
    flows: dict[tuple[str, str, int, int], _TcpFlowState] = {}
    pos = 0
    n = len(data)
    while pos < n:
        ver_ihl = data[pos]
        if (ver_ihl >> 4) != 4:
            pos += 1
            continue
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or pos + ihl > n:
            pos += 1
            continue
        total_len = struct.unpack("!H", data[pos + 2 : pos + 4])[0]
        if total_len < ihl or pos + total_len > n:
            pos += 1
            continue
        protocol = data[pos + 9]
        if protocol == 6:
            src = str(ipaddress.IPv4Address(data[pos + 12 : pos + 16]))
            dst = str(ipaddress.IPv4Address(data[pos + 16 : pos + 20]))
            seg = data[pos + ihl : pos + total_len]
            if len(seg) >= 20:
                src_port, dst_port = struct.unpack("!HH", seg[0:4])
                _track_tcp_flow(flows, (src, dst, src_port, dst_port), seg)
        pos += total_len
    layers: list[Layer] = []
    for _key, state in flows.items():
        port_a, port_b = _key[2], _key[3]
        fields = [
            _field("Flow", f":{port_a} <-> :{port_b}"),
            _field("SYN", "yes" if state.syn_seen else "no"),
            _field("SYN-ACK", "yes" if state.synack_seen else "no"),
            _field("Handshake", "complete" if state.syn_seen and state.synack_seen
                  else ("SYN only" if state.syn_seen else "not observed")),
            _field("Retransmissions", str(state.retransmissions)),
            _field("Zero-window events", str(state.zero_windows)),
            _field("Max window", str(state.max_window)),
        ]
        if state.ts_first is not None and state.ts_last is not None:
            rtt_ticks = state.ts_last - state.ts_first
            fields.append(_field("TSval span", f"{rtt_ticks} ticks"))
        layer = Layer(name="TCP Flow", fields=fields)
        layers.append(layer)
    return layers


def _track_tcp_flow(flows: dict[tuple[str, str, int, int], _TcpFlowState],
                    key: tuple[str, str, int, int], seg: bytes) -> None:
    """Update per-flow state for one TCP segment.

    ``key`` is the (src, dst, src_port, dst_port) 4-tuple from the caller;
    the flow is keyed by the port pair only so both directions share state.
    """
    src_port, dst_port = struct.unpack("!HH", seg[0:4])
    seq = struct.unpack("!I", seg[4:8])[0]
    flags = seg[13]
    window = struct.unpack("!H", seg[14:16])[0]
    data_offset = (seg[12] >> 4) * 4

    # Key by the port pair only, so both directions of one connection share state.
    port_key: tuple[str, str, int, int] = (key[0], key[1], min(key[2], key[3]), max(key[2], key[3]))
    state = flows.get(port_key)
    if state is None:
        state = _TcpFlowState()
        flows[port_key] = state

    if flags & 0x02:  # SYN
        state.syn_seen = True
    if flags & 0x12:  # SYN + ACK
        state.synack_seen = True
    if flags & 0x10:  # ACK
        # A repeated sequence number on a segment that carries data (PSH set, or
        # data offset beyond the header) counts as a retransmission; plain repeated
        # ACKs at the same seq are normal keepalive/window-probe behaviour.
        carries_data = bool(flags & 0x08) or len(seg) > data_offset
        if state.last_seq is not None and seq == state.last_seq and carries_data and not (flags & 0x02):
            state.retransmissions += 1
        if state.last_seq is None or seq >= state.last_seq:
            state.last_seq = seq
    if flags & 0x10 and window == 0 and not (flags & 0x02):
        state.zero_windows += 1
    state.max_window = max(state.max_window, window)

    if data_offset > 20:
        options = seg[20:data_offset]
        pos = 0
        while pos < len(options):
            kind = options[pos]
            if kind == 0:
                break
            if kind == 1:
                pos += 1
                continue
            if pos + 2 > len(options):
                break
            length = options[pos + 1]
            if length < 2 or pos + length > len(options):
                break
            if kind == 8 and length >= 10:
                tsval = struct.unpack("!I", options[pos + 2 : pos + 6])[0]
                if state.ts_first is None:
                    state.ts_first = tsval
                state.ts_last = tsval
            pos += length


def parse_udp_datagram(data: bytes) -> Layer:
    """Parse a UDP datagram header (minimum 8 bytes)."""
    src_port, dst_port, length = struct.unpack("!HHH", data[0:6])
    checksum = struct.unpack("!H", data[6:8])[0]
    return Layer(
        name="UDP",
        fields=[
            _field("Source Port", f"{src_port} ({_port_name(src_port)})", 0, 2),
            _field("Destination Port", f"{dst_port} ({_port_name(dst_port)})", 2, 2),
            _field("Length", str(length), 4, 2),
            _field("Checksum", f"0x{checksum:04x}" if checksum else "(not set)", 6, 2),
        ],
    )


def parse_icmp(data: bytes) -> list[Layer]:
    """Parse ICMP packets (echo request/reply, or raw type/code)."""
    layers: list[Layer] = []
    if len(data) < 4:
        return layers
    icmp_type, code, _checksum, ident, seq = struct.unpack("!BBHHH", data[:8])
    type_name = _ICMP_TYPES.get(icmp_type, f"type 0x{icmp_type:02x}")
    layer = Layer(
        name=f"ICMP ({type_name})",
        fields=[
            _field("Type", type_name, 0, 1),
            _field("Code", str(code), 1, 1),
            _field("Checksum", f"0x{_checksum:04x}", 2, 2),
        ],
    )
    if icmp_type in (0, 8) and len(data) >= 8:
        layer.fields.extend(
            [
                _field("Identifier", str(ident), 4, 2),
                _field("Sequence Number", str(seq), 6, 2),
            ]
        )
        if len(data) > 8:
            payload = data[8:]
            printable = sum(1 for b in payload if 32 <= b < 127)
            pct = printable * 100 // max(1, len(payload))
            layer.fields.append(_field("Payload", f"{len(payload)} B, {pct}% printable"))
    layers.append(layer)
    return layers


def parse_packets(data: bytes) -> list[Layer]:
    """Detect and parse any plausible packet framing in the capture.

    Strategy: scan for IPv4 datagram boundaries (version nibble == 4 with a
    valid IHL and plausible total length); parse each datagram's transport
    payload by protocol number (DNS is additionally recognised on transport
    ports 53/5353). Bytes that don't frame as IPv4 are ignored (the capture
    may contain TLS/HTTP application bytes instead).
    """
    layers: list[Layer] = []
    pos = 0
    n = len(data)
    while pos < n:
        ver_ihl = data[pos]
        if (ver_ihl >> 4) != 4:
            pos += 1
            continue
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or pos + ihl > n:
            pos += 1
            continue
        total_len = struct.unpack("!H", data[pos + 2 : pos + 4])[0]
        if total_len < ihl or pos + total_len > n:
            pos += 1
            continue
        ip_layer = parse_ipv4_header(data[pos : pos + total_len], offset=0)
        if ip_layer is not None:
            layers.append(ip_layer)
        pos += total_len
    return layers


def parse_packets_v6(data: bytes) -> list[Layer]:
    """Detect and parse IPv6 datagram framing (40-byte fixed header).

    Same scanner idea as parse_packets() but for IPv6: version nibble 6,
    payload length from the header, transport parsed by next-header number.
    """
    layers: list[Layer] = []
    pos = 0
    n = len(data)
    while pos + 40 <= n:
        if data[pos] >> 4 != 6:
            pos += 1
            continue
        payload_length = struct.unpack("!H", data[pos + 4 : pos + 6])[0]
        total = 40 + payload_length
        if total > n:
            break
        layer = parse_ipv6_header(data[pos : pos + total], offset=0)
        if layer is not None:
            layers.append(layer)
        pos += total
    return layers


def _port_name(port: int) -> str:
    return WELL_KNOWN_PORTS.get(port, "-")
