"""DNS wire-format message parsing (RFC 1035).
Last updated: 2026-12-25 00:53

What it is for:
    Turns a DNS query/response message into a Layer tree with named fields:
    header flags, the question section, and answer/resource records decoded
    by type (A, AAAA, CNAME, MX, NS, TXT, ...). DNS has no magic, so this
    parser is only reachable when the transport port says the bytes are DNS
    (53/5353); it is wired in from packets._parse_transport.

Flow:
    parse_dns(data) decodes the 12-byte header, walks the question section,
    then decodes each answer/authority/additional RR with _decode_rr(), which
    dispatches on the record type and follows name compression pointers via
    _read_name(). Returns a single root Layer ("DNS") with the message as
    children.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import struct

from .parser import Field, Layer

QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
}

RCODE_NAMES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "Name error", 5: "Refused"}


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Read a DNS name at `offset`, following compression pointers.

    Returns the textual name and the offset just past the name as it was
    encoded at this position (the caller continues from there).
    """
    labels: list[str] = []
    pos = offset
    end_pos = offset
    jumps = 0
    while pos < len(data):
        length = data[pos]
        if length == 0:
            pos += 1
            end_pos = max(end_pos, pos)
            break
        if length & 0xC0 == 0xC0:
            if pos + 2 > len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if jumps > 16:
                break
            jumps += 1
            if pointer >= len(data):
                break
            end_pos = pos + 2
            pos = pointer
            continue
        pos += 1
        chunk = data[pos : pos + length]
        pos += length
        end_pos = max(end_pos, pos)
        try:
            labels.append(chunk.decode("ascii"))
        except UnicodeDecodeError:
            labels.append(chunk.hex())
    name = ".".join(label for label in labels if label)
    return name, end_pos


def _decode_rr(data: bytes, offset: int, rtype: int) -> tuple[list[Field], int]:
    """Decode the RDATA of one resource record starting after the type field."""
    fields: list[Field] = []
    pos = offset
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address
    if rtype == 1 and pos + 4 <= len(data):  # A
        addr = ipaddress.IPv4Address(data[pos : pos + 4])
        fields.append(Field("Address", str(addr), pos, 4))
        pos += 4
    elif rtype == 28 and pos + 16 <= len(data):  # AAAA
        addr = ipaddress.IPv6Address(data[pos : pos + 16])
        fields.append(Field("Address", str(addr), pos, 16))
        pos += 16
    elif rtype in (2, 5, 12, 33) and pos + 2 <= len(data):  # NS/CNAME/PTR/SRV-like
        name, pos = _decode_name(data, pos)
        fields.append(Field("Target", name))
        if rtype == 33 and pos + 6 <= len(data):  # SRV: priority, weight, port
            priority, weight, port = struct.unpack("!HHH", data[pos : pos + 6])
            fields.append(Field("Priority", str(priority), pos, 2))
            fields.append(Field("Weight", str(weight), pos + 2, 2))
            fields.append(Field("Port", str(port), pos + 4, 2))
            pos += 6
    elif rtype == 15 and pos + 4 <= len(data):  # MX: preference + exchange
        preference = struct.unpack("!H", data[pos : pos + 2])[0]
        fields.append(Field("Preference", str(preference), pos, 2))
        pos += 2
        name, pos = _decode_name(data, pos)
        fields.append(Field("Exchange", name))
    elif rtype == 16:  # TXT: one or more length-prefixed strings
        strings: list[str] = []
        while pos < len(data):
            length = data[pos]
            pos += 1
            if pos + length > len(data):
                break
            strings.append(data[pos : pos + length].decode("utf-8", errors="replace"))
            pos += length
        fields.append(Field("Strings", "; ".join(strings) if strings else "(empty)"))
    return fields, pos


def parse_dns(data: bytes) -> Layer:
    """Parse a DNS message (query or response) into a layer tree."""
    root = Layer(name="DNS")
    if len(data) < 12:
        root.fields.append(Field("Error", "Message shorter than DNS header (12 bytes)"))
        return root

    tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    qr = "Response" if flags & 0x8000 else "Query"
    rcode = flags & 0x000F
    root.fields.extend(
        [
            Field("Transaction ID", f"0x{tid:04x}", 0, 2),
            Field("Type", qr, 2, 2),
            Field("Flags", f"0x{flags:04x}", 2, 2),
            Field("Questions", str(qdcount), 4, 2),
            Field("Answer RRs", str(ancount), 6, 2),
            Field("Authority RRs", str(nscount), 8, 2),
            Field("Additional RRs", str(arcount), 10, 2),
        ]
    )
    if flags & 0x0200:
        root.fields.append(Field("Truncated", "yes (TC bit set)", 2, 2))
    if flags & 0x0100:
        root.fields.append(Field("Recursion", "available" if flags & 0x0004 else "desired", 2, 2))
    root.fields.append(Field("Response Code", RCODE_NAMES.get(rcode, f"code {rcode}"), 2, 2))

    pos = 12
    for i in range(qdcount):
        name, pos = _decode_name(data, pos)
        if pos + 4 > len(data):
            break
        qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        root.fields.append(
            Field(
                f"Question {i}",
                f"{name or '(root)'} {QTYPE_NAMES.get(qtype, f'TYPE{qtype}')} class {qclass}",
                12,
                0,
            )
        )

    for section, count in (("Answer", ancount), ("Authority", nscount), ("Additional", arcount)):
        for _i in range(count):
            if pos >= len(data):
                break
            name_start = pos
            name, pos = _decode_name(data, pos)
            if pos + 10 > len(data):
                break
            rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[pos : pos + 10])
            pos += 10
            rr_fields = [
                Field("Name", name or "(root)", name_start, 0),
                Field("Type", QTYPE_NAMES.get(rtype, f"TYPE{rtype}")),
                Field("Class", str(rclass)),
            ]
            if rtype != 1 and rtype != 28:
                rr_fields.append(Field("TTL", str(_ttl)))
            if pos + rdlength > len(data):
                rdlength = len(data) - pos
            decoded, pos = _decode_rr(data, pos, rtype)
            rr_fields.extend(decoded)
            root.children.append(Layer(name=f"{section} RR", fields=rr_fields))
    return root
