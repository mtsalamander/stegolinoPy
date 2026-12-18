"""SNMP v2c client: BER encode/decode, GET/WALK, device fingerprinting.

What it is for:
    Queries network hardware (routers, switches, printers, NAS, APs) over
    SNMP v2c using only the stdlib. BER (Basic Encoding Rules) is the
    ASN.1 wire format SNMP uses; we implement just enough of it to build
    GET/WALK requests and decode responses.

Flow:
    1. encode_varbinds() / decode_response() implement the SNMP BER subset.
    2. SnmpClient.get()/walk() send v2c PDUs over UDP and parse replies.
    3. The snmp scan module (modules/snmp.py) queries sysDescr/sysName/
       ifTable and emits Findings describing the hardware.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import socket
from dataclasses import dataclass, field

# SNMP message types (RFC 3416)
GET = 0xA0
GETNEXT = 0xA1
RESPONSE = 0xA2

# SNMP v2c error status codes (subset)
NO_SUCH_NAME = 2
NO_ERROR = 0


class SnmpError(Exception):
    """Raised when a remote agent reports an SNMP error or the packet is malformed."""


# ---------------------------------------------------------------------------
# BER primitives (the SNMP subset of ASN.1)
# ---------------------------------------------------------------------------


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def encode_integer(value: int) -> bytes:
    """BER INTEGER: tag 0x02, length, two's-complement big-endian value."""
    if value == 0:
        payload = b"\x00"
    elif value > 0:
        b = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        payload = b
    else:
        n = value.bit_length()
        while n % 8:
            n += 1
        payload = (value & ((1 << n) - 1)).to_bytes(n // 8, "big")
    return b"\x02" + _encode_length(len(payload)) + payload


def encode_octet_string(value: bytes) -> bytes:
    """BER OCTET STRING: tag 0x04."""
    return b"\x04" + _encode_length(len(value)) + value


def encode_object_identifier(oid: str) -> bytes:
    """BER OBJECT IDENTIFIER: tag 0x06, dotted-string -> subidentifier bytes."""
    parts = oid.split(".")
    if len(parts) < 2:
        raise SnmpError(f"invalid OID: {oid!r}")
    # First two arcs are combined: 40*x + y (RFC 1155 section 3)
    first = 40 * int(parts[0]) + int(parts[1])
    body = bytearray(_encode_subidentifier(first))
    for part in parts[2:]:
        body += _encode_subidentifier(int(part))
    return b"\x06" + _encode_length(len(body)) + bytes(body)


def _encode_subidentifier(value: int) -> bytes:
    """Base-128 varint, high bit set on all bytes except the last.

    Encodes the value with the most-significant 7-bit group first:
    128 -> 0x81 0x00 (128 = 1*128 + 0).
    """
    if value == 0:
        return b"\x00"
    groups: list[int] = []
    while value:
        groups.append(value & 0x7F)
        value >>= 7
    groups.reverse()  # most significant first
    out = bytearray()
    for i, group in enumerate(groups):
        out.append(group | (0x80 if i < len(groups) - 1 else 0))
    return bytes(out)


def encode_null() -> bytes:
    return b"\x05\x00"


def _decode_length(data: bytes, pos: int) -> tuple[int, int]:
    """Return (length, new_pos) for a BER length field starting at pos."""
    if pos >= len(data):
        raise SnmpError("truncated length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0 or pos + count > len(data):
        raise SnmpError("bad long-form length")
    length = int.from_bytes(data[pos : pos + count], "big")
    return length, pos + count


def decode_tag_length(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Decode one TLV: returns (tag, value, next_pos)."""
    if pos >= len(data):
        raise SnmpError("truncated TLV")
    tag = data[pos]
    pos += 1
    length, pos = _decode_length(data, pos)
    if pos + length > len(data):
        raise SnmpError("truncated value")
    return tag, data[pos : pos + length], pos + length


def decode_oid(data: bytes) -> str:
    """Decode BER OBJECT IDENTIFIER value bytes into a dotted string.

    Standard BER drops leading zeros, so an OID like 2.999.3 encodes its
    first subidentifier as 0x88 0x37 (= 999); the dotted form 2.999.3 is
    recovered by treating each decoded subidentifier as-is (the first one
    is 40*x + y with x = subid // 40).
    """
    if not data:
        return ""
    subids: list[int] = []
    value = 0
    for byte in data:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            subids.append(value)
            value = 0
    if value:  # trailing incomplete subidentifier (malformed) - flush it
        subids.append(value)
    if not subids:
        return ""
    x, y = divmod(subids[0], 40)
    return f"{x}.{y}." + ".".join(str(s) for s in subids[1:])


def decode_integer(data: bytes) -> int:
    if not data:
        return 0
    return int.from_bytes(data, "big", signed=True)


def decode_octet_string(data: bytes) -> bytes:
    return data


# ---------------------------------------------------------------------------
# SNMP message building / parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SnmpVarbind:
    """One variable binding: an OID and its value (as decoded bytes/str/int)."""

    oid: str
    value: object  # str | int | bytes | None


def _encode_varbind(oid: str, value_tag: int, value: bytes) -> bytes:
    """SEQUENCE { OBJECT IDENTIFIER, <value> } as BER."""
    seq_body = encode_object_identifier(oid) + bytes([value_tag]) + _encode_length(len(value)) + value
    return b"\x30" + _encode_length(len(seq_body)) + seq_body


def encode_get_request(oid: str, community: str = "public", request_id: int = 1) -> bytes:
    """Build a full SNMPv2c GET request packet."""
    vb = _encode_varbind(oid, 0x05, b"")  # NULL value for GET
    varbind_list = b"\x30" + _encode_length(len(vb)) + vb
    pdu_body = (
        encode_integer(request_id)  # request-id
        + b"\x00"  # error-status (noError)
        + b"\x00"  # error-index
        + varbind_list  # variable bindings
    )
    pdu = bytes([GET]) + _encode_length(len(pdu_body)) + pdu_body
    return _wrap_message(community, pdu)


def encode_getnext_request(oid: str, community: str = "public", request_id: int = 1) -> bytes:
    """Build a full SNMPv2c GETNEXT request packet."""
    vb = _encode_varbind(oid, 0x05, b"")
    varbind_list = b"\x30" + _encode_length(len(vb)) + vb
    pdu_body = (
        encode_integer(request_id)
        + b"\x00"
        + b"\x00"
        + varbind_list
    )
    pdu = bytes([GETNEXT]) + _encode_length(len(pdu_body)) + pdu_body
    return _wrap_message(community, pdu)


def _wrap_message(community: str, pdu: bytes) -> bytes:
    """SEQUENCE { version, community, pdu } — the SNMPv2 message wrapper."""
    body = encode_integer(1) + encode_octet_string(community.encode()) + pdu
    return b"\x30" + _encode_length(len(body)) + body


@dataclass(slots=True)
class SnmpResponse:
    """Parsed SNMP response: error status, error index, and varbinds."""

    request_id: int
    error_status: int
    error_index: int
    varbinds: list[SnmpVarbind] = field(default_factory=list)


def decode_response(data: bytes) -> SnmpResponse:
    """Decode a full SNMP response packet into a SnmpResponse."""
    pos = 0
    tag, body, pos = decode_tag_length(data, pos)
    if tag != 0x30:
        raise SnmpError(f"expected SEQUENCE, got tag 0x{tag:02x}")
    # version
    tag, version_bytes, pos = decode_tag_length(body, 0)
    if tag != 0x02:
        raise SnmpError("expected INTEGER version")
    _ = decode_integer(version_bytes)
    # community
    tag, _community, pos = decode_tag_length(body, pos)
    if tag != 0x04:
        raise SnmpError("expected OCTET STRING community")
    # PDU
    tag, pdu, pos = decode_tag_length(body, pos)
    if tag not in (RESPONSE,):
        raise SnmpError(f"expected RESPONSE PDU, got 0x{tag:02x}")
    return _decode_pdu(pdu)


def _decode_pdu(pdu: bytes) -> SnmpResponse:
    pos = 0
    tag, request_id_bytes, pos = decode_tag_length(pdu, pos)
    if tag != 0x02:
        raise SnmpError("expected INTEGER request-id")
    request_id = decode_integer(request_id_bytes)
    tag, err_status_bytes, pos = decode_tag_length(pdu, pos)
    if tag != 0x02:
        raise SnmpError("expected INTEGER error-status")
    error_status = decode_integer(err_status_bytes)
    tag, err_index_bytes, pos = decode_tag_length(pdu, pos)
    if tag != 0x02:
        raise SnmpError("expected INTEGER error-index")
    error_index = decode_integer(err_index_bytes)
    tag, vb_list, pos = decode_tag_length(pdu, pos)
    if tag != 0x30:
        raise SnmpError("expected SEQUENCE varbind list")
    varbinds = _decode_varbind_list(vb_list)
    return SnmpResponse(request_id, error_status, error_index, varbinds)


def _decode_varbind_list(data: bytes) -> list[SnmpVarbind]:
    out: list[SnmpVarbind] = []
    pos = 0
    while pos < len(data):
        tag, seq, pos = decode_tag_length(data, pos)
        if tag != 0x30:
            raise SnmpError("expected SEQUENCE varbind")
        # OID
        pos2 = 0
        tag, oid_bytes, pos2 = decode_tag_length(seq, pos2)
        if tag != 0x06:
            raise SnmpError("expected OID in varbind")
        oid = decode_oid(oid_bytes)
        # value: any of INTEGER/OCTET STRING/NULL/ObjectID/SEQUENCE/Counter32...
        tag, value, pos2 = decode_tag_length(seq, pos2)
        out.append(SnmpVarbind(oid, _decode_value(tag, value)))
    return out


def _decode_value(tag: int, value: bytes) -> object:
    if tag == 0x04:  # OCTET STRING
        return value
    if tag == 0x02:  # INTEGER
        return decode_integer(value)
    if tag == 0x05:  # NULL / noSuchObject / noSuchInstance
        return None
    if tag == 0x06:  # OBJECT IDENTIFIER
        return decode_oid(value)
    if tag == 0x41:  # Counter32 (Application-wide)
        return int.from_bytes(value, "big") if value else 0
    if tag == 0x42:  # Counter64
        return int.from_bytes(value, "big") if value else 0
    if tag == 0x40:  # Gauge32
        return int.from_bytes(value, "big") if value else 0
    if tag == 0x30:  # SEQUENCE (e.g. IpAddress in some agents)
        return value.hex()
    return value.hex()


# ---------------------------------------------------------------------------
# High-level client
# ---------------------------------------------------------------------------

# Well-known system MIB-2 OIDs (RFC 1213)
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_OBJECTID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_SERVICES = "1.3.6.1.2.1.1.7.0"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_DOT11_SS = "1.0.8802.1.1.1.1"  # ieee802dot11 (APs)


class SnmpClient:
    """Minimal SNMP v2c client (GET + GETNEXT walk) over UDP."""

    def __init__(self, host: str, port: int = 161, community: str = "public", timeout: float = 2.0) -> None:
        self.host = host
        self.port = port
        self.community = community
        self.timeout = timeout

    def _exchange(self, request: bytes) -> SnmpResponse:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(request, (self.host, self.port))
            data, _ = sock.recvfrom(65535)
        finally:
            sock.close()
        return decode_response(data)

    def get(self, oid: str) -> SnmpVarbind | None:
        resp = self._exchange(encode_get_request(oid, self.community))
        if resp.error_status != NO_ERROR:
            raise SnmpError(f"agent error-status={resp.error_status} error-index={resp.error_index}")
        return resp.varbinds[0] if resp.varbinds else None

    def get_many(self, oids: list[str]) -> dict[str, object]:
        """One GET per OID (simplest correct v2c approach without GETBULK)."""
        out: dict[str, object] = {}
        for oid in oids:
            try:
                vb = self.get(oid)
                if vb is not None:
                    out[vb.oid] = vb.value
            except SnmpError:
                continue
        return out

    def walk(self, base_oid: str, max_rows: int = 64, max_hops: int = 200) -> list[SnmpVarbind]:
        """GETNEXT walk starting at base_oid; stops when the OID leaves the subtree."""
        results: list[SnmpVarbind] = []
        current = base_oid
        for _ in range(max_hops):
            try:
                resp = self._exchange(encode_getnext_request(current, self.community))
            except SnmpError:
                break
            if not resp.varbinds:
                break
            vb = resp.varbinds[0]
            if vb.oid == current or not vb.oid.startswith(base_oid.rsplit(".", 1)[0]):
                break
            results.append(vb)
            if len(results) >= max_rows:
                break
            current = vb.oid
        return results
