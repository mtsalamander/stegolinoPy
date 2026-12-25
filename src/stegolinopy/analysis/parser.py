"""Byte-level protocol parsing into a Layer tree.
Last updated: 2026-12-25 00:53

What it is for:
    Turns raw captured bytes into a structured, human-inspectable protocol
    tree (Field/Layer) that the GUI's LayerTreeView renders.

Flow:
    parse_bytes(data) sniffs the payload (TLS / HTTP / SSH heuristics) and
    dispatches to the matching parser, which returns a root Layer whose
    children are the protocol layers (e.g. one Layer per TLS record, each
    with its handshake messages as sub-layers). hexdump() renders the raw
    bytes in classic offset/hex/ASCII form.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field as dc_field

TLS_CONTENT_TYPES = {
    0x14: "ChangeCipherSpec",
    0x15: "Alert",
    0x16: "Handshake",
    0x17: "ApplicationData",
}

TLS_VERSIONS = {
    b"\x03\x01": "TLS 1.0",
    b"\x03\x02": "TLS 1.1",
    b"\x03\x03": "TLS 1.2",
    b"\x03\x04": "TLS 1.3",
}

TLS_HANDSHAKE_TYPES = {
    0: "HelloRequest",
    1: "ClientHello",
    2: "ServerHello",
    11: "Certificate",
    12: "ServerKeyExchange",
    13: "CertificateRequest",
    14: "ServerHelloDone",
    15: "CertificateVerify",
    16: "ClientKeyExchange",
    20: "Finished",
}

TLS_EXTENSION_NAMES = {
    0: "server_name",
    1: "max_fragment_length",
    2: "client_certificate_url",
    3: "trusted_ca_keys",
    4: "truncated_hmac",
    5: "status_request",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    16: "ALPN",
    21: "supported_versions",  # legacy (pre-TLS 1.3 draft numbering)
    22: "encrypt_then_mac",
    23: "extended_master_secret",
    35: "session_ticket",
    41: "pre_shared_key",
    43: "supported_versions",  # RFC 8446 registered type (0x2b); 21 kept for older captures
    45: "psk_key_exchange_modes",
    51: "key_share",
}


@dataclass(slots=True)
class Field:
    """A single protocol field: name, value, position in the payload."""

    name: str
    value: str
    offset: int = 0
    length: int = 0


@dataclass(slots=True)
class Layer:
    """A protocol layer with fields and nested sub-layers."""

    name: str
    fields: list[Field] = dc_field(default_factory=list)
    children: list[Layer] = dc_field(default_factory=list)


def _looks_like_tls(data: bytes) -> bool:
    return len(data) >= 5 and data[0] in TLS_CONTENT_TYPES and data[1] == 0x03


def _parse_tls_handshake(payload: bytes, offset: int = 0) -> list[Layer]:
    """Parse a stream of TLS handshake messages from payload bytes."""
    layers: list[Layer] = []
    pos = 0
    while pos + 4 <= len(payload):
        hs_type = payload[pos]
        hs_length = int.from_bytes(payload[pos + 1 : pos + 4], "big")
        end = pos + 4 + hs_length
        body = payload[pos + 4 : end]
        name = TLS_HANDSHAKE_TYPES.get(hs_type, f"unknown (0x{hs_type:02x})")
        layer = Layer(
            name=f"Handshake ({name})",
            fields=[
                Field("Handshake Type", name, offset + pos, 1),
                Field("Length", str(hs_length), offset + pos + 1, 3),
            ],
        )
        if hs_type in (1, 2) and len(body) >= 2:
            layer.fields.extend(_parse_hello_fields(body, offset + pos + 4))
        elif hs_type == 11 and len(body) >= 3:
            from .certs import parse_certificate_chain

            layer.children.append(parse_certificate_chain(body))
        layers.append(layer)
        if hs_length == 0 and hs_type == 0:
            break
        pos = end
    return layers


def _parse_hello_fields(body: bytes, offset: int) -> list[Field]:
    """Parse the common ClientHello/ServerHello body: version, random, session, SNI, extensions."""
    fields: list[Field] = []
    base = offset
    pos = 0
    if len(body) >= 2:
        fields.append(Field("Version", TLS_VERSIONS.get(body[0:2], body[0:2].hex()), base + pos, 2))
        pos += 2
    if len(body) >= 34:
        fields.append(Field("Random", body[2:34].hex(), base + pos, 32))
        pos += 32
    if len(body) >= 35:
        sid_len = body[34]
        fields.append(Field("Session ID Length", str(sid_len), base + pos, 1))
        pos += 1 + sid_len
        if pos + 2 <= len(body):
            cs_len = int.from_bytes(body[pos : pos + 2], "big")
            fields.append(Field("Cipher Suites Length", str(cs_len), base + pos, 2))
            pos += 2 + cs_len
    if pos + 2 <= len(body):
        comp_len = body[pos]
        fields.append(Field("Compression Methods", f"{comp_len} method(s)", base + pos, 1))
        pos += 1 + comp_len
    if pos + 2 <= len(body):
        ext_total = int.from_bytes(body[pos : pos + 2], "big")
        fields.append(Field("Extensions Length", str(ext_total), base + pos, 2))
        pos += 2
        ext_end = min(len(body), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(body[pos : pos + 2], "big")
            ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
            name = TLS_EXTENSION_NAMES.get(ext_type, f"unknown (0x{ext_type:04x})")
            if ext_type == 0 and ext_len >= 5:
                # server_name extension (RFC 6066): a list of entries, each
                # name_type (1 byte) + uint16 name length + name bytes.
                sni_pos = pos + 4
                if sni_pos + 2 <= ext_end:
                    list_len = int.from_bytes(body[sni_pos : sni_pos + 2], "big")
                    if sni_pos + 2 + list_len <= ext_end:
                        entry_pos = sni_pos + 2
                        if entry_pos < ext_end and body[entry_pos] == 0:
                            name_len = int.from_bytes(body[entry_pos + 1 : entry_pos + 3], "big")
                            hostname = body[entry_pos + 3 : entry_pos + 3 + name_len].decode(
                                "ascii", errors="replace"
                            )
                            fields.append(Field("Server Name", hostname))
            fields.append(Field(f"Extension: {name}", f"{ext_len} bytes"))
            pos += 4 + ext_len
    return fields


def _parse_tls(data: bytes) -> Layer:
    """Parse a TLS stream: sequence of records, each with optional handshake messages."""
    root = Layer(name="TLS Stream")
    pos = 0
    while pos + 5 <= len(data):
        content_type = data[pos]
        version = data[pos + 1 : pos + 3]
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")
        payload = data[pos + 5 : pos + 5 + length]
        record = Layer(
            name=f"Record ({TLS_CONTENT_TYPES.get(content_type, f'0x{content_type:02x}')})",
            fields=[
                Field("Content Type", TLS_CONTENT_TYPES.get(content_type, f"0x{content_type:02x}"), pos, 1),
                Field("Version", TLS_VERSIONS.get(version, version.hex()), pos + 1, 2),
                Field("Length", str(length), pos + 3, 2),
            ],
        )
        if content_type == 0x15 and payload:
            record.fields.append(Field("Alert Level", f"{payload[0]}"))
            record.fields.append(Field("Alert Description", f"{payload[1]}"))
        if content_type == 0x16:
            record.children.extend(_parse_tls_handshake(payload, pos + 5))
        root.children.append(record)
        pos += 5 + length
    return root


def _parse_http(data: bytes) -> Layer:
    text = data.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    status_line = lines[0] if lines else ""

    root = Layer(name="HTTP Response")
    if status_line:
        parts = status_line.split(" ", 2)
        if len(parts) >= 2:
            root.fields.append(Field("Status Line", status_line, 0, len(status_line) + 2))
            root.fields.append(Field("Protocol", parts[0]))
            root.fields.append(Field("Status Code", parts[1]))
            root.fields.append(Field("Reason", parts[2] if len(parts) > 2 else ""))

    offset = 0
    for line in lines[1:]:
        if not line:
            break
        offset += len(line) + 2
        if ":" in line:
            name, _, value = line.partition(":")
            root.fields.append(Field(name.strip(), value.strip(), offset, len(line) + 2))
        else:
            root.fields.append(Field("Header", line, offset, len(line) + 2))

    return root


def _parse_ssh(data: bytes) -> Layer:
    text = data.decode("utf-8", errors="replace").strip()
    return Layer(
        name="SSH Banner",
        fields=[Field("Banner", text), Field("Software", text.split("-", 2)[-1] if text else "")],
    )


def _parse_generic(data: bytes) -> Layer:
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    ratio = (printable / len(data) * 100) if data else 0.0
    return Layer(
        name="Raw Data",
        fields=[
            Field("Size", str(len(data))),
            Field("Printable", f"{ratio:.1f}%"),
            Field("First bytes", data[:16].hex()),
        ],
    )


def _parse_ntp(data: bytes) -> Layer:
    from .protocols import parse_ntp

    return Layer(name="NTP", children=parse_ntp(data))


def _parse_websocket(data: bytes) -> Layer:
    from .protocols import parse_websocket_handshake

    return Layer(name="WebSocket", children=parse_websocket_handshake(data))


def _parse_quic(data: bytes) -> Layer:
    from .protocols import parse_quic_initial

    return Layer(name="QUIC", children=parse_quic_initial(data))


def _parse_http2(data: bytes) -> Layer:
    from .protocols import parse_http2_frames

    return Layer(name="HTTP/2", children=parse_http2_frames(data))


def parse_bytes(data: bytes) -> Layer:
    """Identify and parse a captured payload into a layer tree."""
    if not data:
        return Layer(name="Empty")
    if data.startswith(b"HTTP/"):
        return _parse_http(data)
    if data.startswith(b"SSH-"):
        return _parse_ssh(data)
    if _looks_like_tls(data):
        return _parse_tls(data)
    if len(data) >= 24 and data[:24] == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
        return _parse_http2(data)
    first = data[0]
    if first & 0x80 and first & 0x40 and (first & 0x30) and len(data) >= 8:
        # Possible QUIC long header: header form, fixed bit, non-Retry type,
        # version field at bytes 4..8 is non-zero for Initial/0-RTT packets.
        version = int.from_bytes(data[4:8], "big")
        if version != 0:
            return _parse_quic(data)
    if len(data) >= 2 and data[0] in (0x81, 0x82) and (data[1] & 0x80):
        # Possible masked WebSocket frame (text/binary, client->server).
        return _parse_websocket(data)
    if len(data) == 48 and (first & 0x38) >> 3 in (3, 4) and (first & 0x07) in (0, 3, 4):
        # Possible NTP v3/v4 packet: version 3/4, mode server/client/symmetric.
        return _parse_ntp(data)
    return _parse_generic(data)


def parse_frames(frames: list[tuple[str, int]]) -> Layer:
    """Build a TCP frame summary layer from per-direction segment records."""
    root = Layer(
        name="TCP Frames",
        fields=[Field("Segment count", str(len(frames)))],
    )
    c2s = sum(size for dirn, size in frames if dirn == "c2s")
    s2c = sum(size for dirn, size in frames if dirn == "s2c")
    root.fields.append(Field("Client -> Server", f"{c2s} B in {sum(1 for d, _ in frames if d == 'c2s')} segment(s)"))
    root.fields.append(Field("Server -> Client", f"{s2c} B in {sum(1 for d, _ in frames if d == 's2c')} segment(s)"))
    for i, (dirn, size) in enumerate(frames):
        root.children.append(
            Layer(
                name=f"Frame {i}",
                fields=[
                    Field("Direction", "client -> server" if dirn == "c2s" else "server -> client"),
                    Field("Size", str(size)),
                ],
            )
        )
    return root


def hexdump(data: bytes, width: int = 16) -> str:
    """Classic hexdump: offset, hex bytes, ASCII column."""
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part:<{width * 3 - 1}}  |{ascii_part}|")
    return "\n".join(lines)
