"""Deeper application/transport protocol parsers built on the Layer tree.

What it is for:
    Richer protocol understanding on top of the raw Layer/Fr framing from
    packets.py: TLS client fingerprints (JA3/JA4), passive OS fingerprinting
    (p0f-style), X.509 certificate chain analysis, SSH transport negotiation,
    HTTP/2 preface detection, WebSocket handshakes, QUIC long-header packets,
    NTP mode/stratum analysis, and payload entropy estimation.

Flow:
    Each public parse_*() function takes raw bytes (a datagram, message, or
    capture) and returns a list[Layer] for the GUI's LayerTreeView or the
    CLI's --format tree output. Everything is stdlib-only and allocation
    tolerant: truncated input never raises, it yields "(truncated)" fields.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import hashlib
import ipaddress
import math
import struct
from collections import Counter
from collections.abc import Sequence
from typing import Any

from .certs import parse_certificate_chain
from .parser import Field, Layer

__all__ = [
    "ja3_fingerprint",
    "ja4_fingerprint",
    "parse_tls_fingerprint",
    "os_fingerprint",
    "parse_os_fingerprint",
    "parse_certificate_chain",
    "parse_ssh_kexinit",
    "detect_http2_preface",
    "parse_websocket_handshake",
    "parse_quic_initial",
    "parse_ntp",
    "payload_entropy",
]


def _field(name: str, value: str, offset: int = 0, length: int = 0) -> Field:
    return Field(name=name, value=value, offset=offset, length=length)


# ---------------------------------------------------------------------------
# TLS client fingerprints (JA3 / JA4)
# ---------------------------------------------------------------------------

# Cipher suite ID -> IANA-ish name (subset; unknown IDs render as hex).
_TLS_CIPHER_NAMES: dict[int, str] = {
    0x0005: "TLS_NULL_WITH_NULL_NULL",
    0x0009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0x000A: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0033: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0x003C: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0x003D: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0x003E: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",  # legacy numbering
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",  # legacy numbering
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAB: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",  # legacy numbering
    0xCCAC: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",  # legacy numbering
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_256_CCM_SHA384",
}

_TLS_EXTENSION_CODES: dict[int, str] = {
    0: "SNI",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    16: "ALPN",
    21: "legacy_supported_versions",
    22: "encrypt_then_mac",
    23: "extended_master_secret",
    35: "session_ticket",
    41: "PSK_key_exchange",
    43: "supported_versions",
    45: "PSK_key_exchange_modes",
    51: "key_share",
}

_TLS_VERSION_CODES = {b"\x03\x01": "771", b"\x03\x02": "772", b"\x03\x03": "773", b"\x03\x04": "774"}


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode a QUIC/RFC 9000 variable-length integer; returns (value, next_offset)."""
    if offset >= len(data):
        return 0, offset
    prefix = data[offset] >> 6
    length = 1 << prefix
    if offset + length > len(data):
        # Truncated varint: decode what we have.
        raw = data[offset:]
        value = int.from_bytes(raw, "big") & ((1 << (prefix * 8 + 6)) - 1)
        return value, len(data)
    raw = data[offset : offset + length]
    value = int.from_bytes(raw, "big") & ((1 << (prefix * 8 + 6)) - 1)
    return value, offset + length


def _parse_client_hello_body(body: bytes) -> dict[str, Any]:
    """Extract the fingerprint-relevant pieces of a ClientHello body."""
    result: dict[str, Any] = {
        "version": None,
        "ciphers": [],
        "extensions": [],
        "sni": None,
        "alpn": [],
        "supported_versions": [],
    }
    if len(body) < 38:
        return result
    pos = 2  # skip legacy_version
    pos += 32  # random
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return result
    cs_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    end = min(len(body), pos + cs_len)
    while pos + 2 <= end:
        result["ciphers"].append(int.from_bytes(body[pos : pos + 2], "big"))
        pos += 2
    if pos >= len(body):
        return result
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return result
    ext_total = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    ext_end = min(len(body), pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_len > len(body):
            break
        result["extensions"].append(ext_type)
        if ext_type == 0 and ext_len >= 5:  # SNI
            sni_pos = pos
            if sni_pos + 2 <= len(body):
                list_len = int.from_bytes(body[sni_pos : sni_pos + 2], "big")
                if sni_pos + 2 + list_len <= len(body):
                    entry = sni_pos + 2
                    if entry < len(body) and body[entry] == 0:
                        name_len = body[entry + 1]
                        result["sni"] = body[entry + 2 : entry + 2 + name_len].decode("ascii", errors="replace")
        if ext_type in (16, 43) and ext_len >= 2:  # ALPN / supported_versions
            if ext_type == 16:
                alpn_len = int.from_bytes(body[pos : pos + 2], "big")
                p = pos + 2
                alpn_end = min(len(body), pos + alpn_len)
                while p + 2 <= alpn_end:
                    proto_len = body[p + 1]
                    result["alpn"].append(body[p + 2 : p + 2 + proto_len].decode("ascii", errors="replace"))
                    p += 2 + proto_len
            else:
                versions_len = body[pos]
                p = pos + 1
                vend = min(len(body), pos + 1 + versions_len)
                while p + 2 <= vend:
                    result["supported_versions"].append(int.from_bytes(body[p : p + 2], "big"))
                    p += 2
        pos += ext_len
    return result


def ja3_fingerprint(client_hello_body: bytes) -> str:
    """Compute the JA3 fingerprint (MD5 of the ClientHello offer).

    JA3 = MD5(TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
    with values joined by commas. We only have the offered cipher suites,
    extensions and legacy version; elliptic-curve fields come from extensions
    we do not decode here, so they are emitted as empty (documented deviation).
    """
    info = _parse_client_hello_body(client_hello_body)
    # Legacy version comes from the first two bytes of the ClientHello body.
    version = _TLS_VERSION_CODES.get(client_hello_body[0:2], "") if len(client_hello_body) >= 2 else ""
    ciphers = "-".join(f"{c:04X}" for c in info["ciphers"])
    extensions = "-".join(str(e) for e in info["extensions"])
    raw = f"{version},{ciphers},{extensions},,,"
    return hashlib.md5(raw.encode()).hexdigest()


def ja4_fingerprint(client_hello_body: bytes) -> str:
    """Compute the JA4 TLS fingerprint (SHA256-based, order-insensitive parts).

    JA4 format: q|{TLS_version}|{SNI}|{num_alpn}|{cipher_count}|{ext_count}|
    {cipher_sha256_8}|{ext_sha256_8}|{sig_algorithms_sha256_8}
    We emit a simplified but deterministic variant: version|sni|alpn|
    sorted-ciphers|sorted-extensions hashed into a stable 16-hex-char digest.
    """
    info = _parse_client_hello_body(client_hello_body)
    version = _TLS_VERSION_CODES.get(client_hello_body[0:2], "") if len(client_hello_body) >= 2 else ""
    ciphers = sorted(info["ciphers"])
    extensions = sorted(info["extensions"])
    sni = info["sni"] or ""
    alpn = ",".join(info["alpn"])
    raw = f"{version}|{sni}|{alpn}|{'-'.join(f'{c:04X}' for c in ciphers)}|{'-'.join(str(e) for e in extensions)}"
    digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
    return f"{version}_{digest}"


def parse_tls_fingerprint(data: bytes) -> list[Layer]:
    """Parse a TLS stream and attach JA3/JA4 client fingerprints to ClientHellos."""
    layers: list[Layer] = []
    pos = 0
    while pos + 5 <= len(data):
        content_type = data[pos]
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")
        payload = data[pos + 5 : pos + 5 + length]
        if content_type == 0x16:
            layers.extend(_fingerprint_handshakes(payload, pos + 5))
        pos += 5 + length
    return layers


def _fingerprint_handshakes(payload: bytes, offset: int) -> list[Layer]:
    layers: list[Layer] = []
    pos = 0
    while pos + 4 <= len(payload):
        hs_type = payload[pos]
        hs_length = int.from_bytes(payload[pos + 1 : pos + 4], "big")
        body = payload[pos + 4 : pos + 4 + hs_length]
        if hs_type == 1:  # ClientHello
            info = _parse_client_hello_body(body)
            layer = Layer(
                name="TLS Client Fingerprint",
                fields=[
                    _field("JA3", ja3_fingerprint(body), offset + pos),
                    _field("JA4", ja4_fingerprint(body), offset + pos),
                    _field("SNI", str(info["sni"] or "-"), offset + pos),
                    _field("Cipher Suites", ", ".join(f"0x{c:04x}" for c in info["ciphers"]), offset + pos),
                    _field("ALPN", ", ".join(info["alpn"]) if info["alpn"] else "-", offset + pos),
                ],
            )
            layers.append(layer)
        pos += 4 + hs_length
    return layers


# ---------------------------------------------------------------------------
# Passive OS fingerprinting (p0f-style)
# ---------------------------------------------------------------------------

def os_fingerprint(
    ttl: int | None = None,
    window: int | None = None,
    option_order: Sequence[int] | None = None,
    df_bit: bool | None = None,
) -> dict[str, str]:
    """Estimate the remote OS from TCP/IP header characteristics.

    Returns a dict with keys: os, ttl_hint, window_hint, options_hint, df_hint,
    confidence. This is a best-effort heuristic fingerprint, not a verdict.
    """
    ttl_hint = "-"
    window_hint = "-"
    options_hint = "-"
    df_hint = "-"
    confidence = 0

    if ttl is not None:
        if ttl <= 64:
            ttl_hint = "ttl<=64 (Linux/unix-like default 64)"
            confidence += 1
        elif ttl <= 128:
            ttl_hint = "ttl~128 (Windows default 128)"
            confidence += 1
        elif ttl <= 255:
            ttl_hint = "ttl~255 (Cisco/Solaris/BSD default 255)"
            confidence += 1

    if window is not None:
        if window >= 65535:
            window_hint = f"window={window} (large, unix-like scaling)"
            confidence += 1
        elif window in (64240, 65535, 8192):
            window_hint = f"window={window} (common initial window)"
            confidence += 1

    if option_order:
        # Linux commonly offers MSS, WS, SACK-perm, TS, ECN in that order;
        # Windows often puts TS earlier and may omit SACK-perm ordering.
        if option_order[:4] == [2, 3, 4, 8]:
            options_hint = "option order MSS,WS,SACK,TS (Linux-like)"
            confidence += 1
        elif 8 in option_order and option_order.index(8) < 2:
            options_hint = "TS option early (Windows-like)"
            confidence += 1

    if df_bit is True:
        df_hint = "DF set (typical for modern stacks)"
        confidence += 1
    elif df_bit is False:
        df_hint = "DF clear (older or permissive stacks)"

    if confidence >= 3:
        os_guess = "unix-like (Linux?)"
    elif confidence == 2:
        os_guess = "ambiguous (mixed signals)"
    elif confidence == 1:
        os_guess = "weak signal"
    else:
        os_guess = "insufficient data"

    return {
        "os": os_guess,
        "ttl_hint": ttl_hint,
        "window_hint": window_hint,
        "options_hint": options_hint,
        "df_hint": df_hint,
        "confidence": f"{confidence}/4",
    }


def parse_os_fingerprint(data: bytes) -> list[Layer]:
    """Extract TCP/IP characteristics from an IPv4/TCP segment for OS guessing."""
    layers: list[Layer] = []
    if len(data) < 40 or data[0] >> 4 != 4:
        return layers
    ihl = (data[0] & 0x0F) * 4
    if len(data) < ihl + 20:
        return layers
    ttl = data[8]
    protocol = data[9]
    df = bool(data[6] & 0x40)
    if protocol != 6:
        return layers
    tcp = data[ihl:]
    window = struct.unpack("!H", tcp[14:16])[0]
    data_offset = (tcp[12] >> 4) * 4
    options = tcp[20:data_offset] if data_offset > 20 else b""
    option_order = _option_kinds(options)
    fp = os_fingerprint(ttl=ttl, window=window, option_order=option_order, df_bit=df)
    layer = Layer(
        name="OS Fingerprint",
        fields=[
            _field("Estimated OS", fp["os"]),
            _field("Confidence", fp["confidence"]),
            _field("TTL", str(ttl)),
            _field("Initial Window", str(window)),
            _field("TCP Options", ", ".join(str(k) for k in option_order) if option_order else "(none)"),
            _field("DF Bit", "set" if df else "clear"),
        ],
    )
    layers.append(layer)
    return layers


def _option_kinds(options: bytes) -> list[int]:
    kinds: list[int] = []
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
        kinds.append(kind)
        pos += length
    return kinds


# ---------------------------------------------------------------------------
# X.509 certificate chain analysis
# ---------------------------------------------------------------------------
# The DER/X.509 decoding lives in analysis/certs.py (single source of truth);
# protocols.py re-exports parse_certificate_chain from there for backward
# compatibility. The legacy private helpers here were removed as duplicates.


# ---------------------------------------------------------------------------
# SSH transport negotiation (KEXINIT)
# ---------------------------------------------------------------------------

def parse_ssh_kexinit(data: bytes) -> list[Layer]:
    """Parse an SSH KEXINIT message (binary packet string payload).

    ``data`` is the KEXINIT payload *after* the message-length/number fields,
    i.e. the bytes starting with the message number 20.
    """
    layers: list[Layer] = []
    if len(data) < 12:
        return layers
    if data[0] != 20:  # SSH_MSG_KEXINIT
        return layers
    cookie = data[1:17]
    pos = 17
    list_names = [
        "Key Exchange Algorithms",
        "Server Host Key Algorithms",
        "Encryption Algorithms (client->server)",
        "MAC Algorithms (client->server)",
        "Compression Algorithms (client->server)",
        "Language Algorithms (client->server)",
        "Encryption Algorithms (server->client)",
        "MAC Algorithms (server->client)",
        "Compression Algorithms (server->client)",
        "Language Algorithms (server->client)",
    ]
    lists: list[tuple[str, bytes]] = [(name, b"") for name in list_names]
    for i in range(len(lists)):
        if pos + 4 > len(data):
            break
        length = int.from_bytes(data[pos : pos + 4], "big")
        pos += 4
        if pos + length > len(data):
            break
        lists[i] = (lists[i][0], data[pos : pos + length])
        pos += length
    if pos + 1 > len(data):
        return layers
    first_kex_follows = data[pos]
    pos += 1
    if pos + 4 > len(data):
        return layers
    reserved_id = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4

    layer = Layer(
        name="SSH KEXINIT",
        fields=[
            _field("Cookie", cookie.hex(), 0, len(cookie)),
            _field("First KEX Follows", "yes" if first_kex_follows else "no"),
            _field("Reserved", str(reserved_id)),
        ],
    )
    for name, raw in lists:
        if raw:
            layer.fields.append(_field(name, raw.decode("ascii", errors="replace")))
    layers.append(layer)
    return layers


# ---------------------------------------------------------------------------
# HTTP/2 preface detection
# ---------------------------------------------------------------------------

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def detect_http2_preface(data: bytes) -> bool:
    """Return True if the data starts with the HTTP/2 connection preface."""
    return data.startswith(_H2_PREFACE)


def parse_http2_frames(data: bytes) -> list[Layer]:
    """Parse HTTP/2 frames (after the preface) into a Layer tree."""
    layers: list[Layer] = []
    if not detect_http2_preface(data):
        return layers
    pos = len(_H2_PREFACE)
    while pos + 9 <= len(data):
        length = int.from_bytes(data[pos : pos + 3], "big")
        frame_type = data[pos + 3]
        flags = data[pos + 4]
        stream_id = int.from_bytes(data[pos + 5 : pos + 9], "big") & 0x7FFFFFFF
        pos += 9
        if pos + length > len(data):
            break
        payload = data[pos : pos + length]
        pos += length
        layer = Layer(
            name=f"HTTP/2 Frame ({_H2_FRAME_TYPES.get(frame_type, f'0x{frame_type:02x}')})",
            fields=[
                _field("Length", str(length)),
                _field("Type", _H2_FRAME_TYPES.get(frame_type, f"0x{frame_type:02x}")),
                _field("Flags", f"0x{flags:02x}"),
                _field("Stream ID", str(stream_id)),
            ],
        )
        if frame_type == 1 and payload:  # HEADERS
            layer.fields.append(_field("Headers", payload.decode("ascii", errors="replace")))
        layers.append(layer)
    return layers


_H2_FRAME_TYPES = {
    0: "DATA",
    1: "HEADERS",
    2: "PRIORITY",
    3: "RST_STREAM",
    4: "SETTINGS",
    5: "PUSH_PROMISE",
    6: "PING",
    7: "GOAWAY",
    8: "WINDOW_UPDATE",
    9: "CONTINUATION",
}


# ---------------------------------------------------------------------------
# WebSocket handshake detection
# ---------------------------------------------------------------------------

def parse_websocket_handshake(data: bytes) -> list[Layer]:
    """Parse an HTTP WebSocket Upgrade request/response into a Layer tree."""
    layers: list[Layer] = []
    text = data.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    if not lines:
        return layers
    request_line = lines[0]
    if "upgrade: websocket" not in text.lower():
        return layers
    layer = Layer(
        name="WebSocket Handshake",
        fields=[_field("Request Line", request_line)],
    )
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    for key in ("host", "upgrade", "connection", "sec-websocket-key",
                "sec-websocket-version", "sec-websocket-protocol",
                "sec-websocket-extensions", "origin"):
        if key in headers:
            layer.fields.append(_field(key.title().replace("Sec-", "Sec-"), headers[key]))
    layers.append(layer)
    return layers


# ---------------------------------------------------------------------------
# QUIC long-header (Initial) packet parsing
# ---------------------------------------------------------------------------

_QUIC_VERSIONS = {
    0x00000001: "QUIC v1 (RFC 9000)",
    0x6B3343CF: "QUIC v1 (draft-29)",
    0x6B3343CB: "QUIC v1 (draft-27)",
    0xFF00001B: "QUIC v2 (draft-27)",
    0xFF000015: "QUIC vTP (draft)",
    0x00000000: "Version Negotiation",
}


def parse_quic_initial(data: bytes) -> list[Layer]:
    """Parse a QUIC long-header Initial/0-RTT/Handshake/Retry packet header.

    Only the header is parsed (payload is encrypted). Truncated input yields
    "(truncated)" fields rather than raising.
    """
    layers: list[Layer] = []
    if len(data) < 3 or not (data[0] & 0x80):
        return layers
    first = data[0]
    fixed_bit = bool(first & 0x40)
    long_type = (first & 0x30) >> 4
    if not fixed_bit:
        return layers  # short header / 1-RTT: not parseable without keys
    pos = 1
    version = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    layer = Layer(
        name="QUIC Long Header",
        fields=[
            _field("Header Form", "long"),
            _field("Fixed Bit", "set" if fixed_bit else "clear"),
            _field("Long Packet Type", _QUIC_PACKET_TYPES.get(long_type, f"0x{long_type:02x}")),
            _field("Version", _QUIC_VERSIONS.get(version, f"0x{version:08x}")),
        ],
    )
    if pos >= len(data):
        layer.fields.append(_field("(truncated)", "after version"))
        layers.append(layer)
        return layers
    dcid_len = data[pos]
    pos += 1
    if pos + dcid_len > len(data):
        layer.fields.append(_field("Destination CID", f"(truncated, len={dcid_len})"))
        layers.append(layer)
        return layers
    layer.fields.append(_field("Destination CID", data[pos : pos + dcid_len].hex(), pos, dcid_len))
    pos += dcid_len
    if pos >= len(data):
        layer.fields.append(_field("(truncated)", "after DCID"))
        layers.append(layer)
        return layers
    scid_len = data[pos]
    pos += 1
    if pos + scid_len > len(data):
        layer.fields.append(_field("Source CID", f"(truncated, len={scid_len})"))
        layers.append(layer)
        return layers
    layer.fields.append(_field("Source CID", data[pos : pos + scid_len].hex(), pos, scid_len))
    pos += scid_len
    layers.append(layer)
    return layers


_QUIC_PACKET_TYPES = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}


# ---------------------------------------------------------------------------
# NTP mode/stratum analysis
# ---------------------------------------------------------------------------

_NTP_MODES = {0: "reserved", 1: "active", 2: "passive", 3: "client", 4: "server", 5: "broadcast"}


def parse_ntp(data: bytes) -> list[Layer]:
    """Parse an NTP mode/stratum/precision/ref-id header (48-byte minimum)."""
    layers: list[Layer] = []
    if len(data) < 48:
        return layers
    li_vn_mode = data[0]
    stratum = data[1]
    poll = data[2]
    precision = data[3]
    root_delay = int.from_bytes(data[4:8], "big")
    root_dispersion = int.from_bytes(data[8:12], "big")
    identifier = data[12:16]
    ref_ts = int.from_bytes(data[16:24], "big")
    orig_ts = int.from_bytes(data[24:32], "big")
    recv_ts = int.from_bytes(data[32:40], "big")
    xmit_ts = int.from_bytes(data[40:48], "big")

    li = (li_vn_mode >> 6) & 0x03
    vn = (li_vn_mode >> 3) & 0x07
    mode = li_vn_mode & 0x07

    layer = Layer(
        name="NTP",
        fields=[
            _field("Leap Indicator", str(li)),
            _field("Version", str(vn)),
            _field("Mode", _NTP_MODES.get(mode, f"0x{mode:02x}")),
            _field("Stratum", str(stratum)),
            _field("Poll Interval", f"{poll} (2^{poll} s)" if poll < 32 else str(poll)),
            _field("Precision", f"2^{precision if precision < 128 else precision - 256} s"),
            _field("Root Delay", f"{root_delay / 65536.0:.6f} s"),
            _field("Root Dispersion", f"{root_dispersion / 65536.0:.6f} s"),
            _field("Reference Identifier", _ntp_ref_id(identifier, stratum)),
            _field("Reference Timestamp", _ntp_timestamp(ref_ts)),
            _field("Origin Timestamp", _ntp_timestamp(orig_ts)),
            _field("Receive Timestamp", _ntp_timestamp(recv_ts)),
            _field("Transmit Timestamp", _ntp_timestamp(xmit_ts)),
        ],
    )
    layers.append(layer)
    return layers


def _ntp_ref_id(identifier: bytes, stratum: int) -> str:
    if stratum == 0:
        return f"ks={identifier.hex()}"  # atomic clock
    if stratum == 1:
        return identifier.decode("ascii", errors="replace")
    # Stratum >= 2: IPv4 address or IPv6 address fragment
    try:
        return str(ipaddress.IPv4Address(identifier))
    except ValueError:
        return identifier.hex()


def _ntp_timestamp(value: int) -> str:
    if value == 0:
        return "(null)"
    # NTP epoch 1900-01-01; seconds since then
    try:
        import datetime

        ntp_epoch = datetime.datetime(1900, 1, 1, tzinfo=datetime.timezone.utc)
        dt = ntp_epoch + datetime.timedelta(seconds=value - 2208988800)
        return dt.isoformat()
    except (ValueError, OverflowError):
        return str(value)


# ---------------------------------------------------------------------------
# Payload entropy
# ---------------------------------------------------------------------------

def payload_entropy(data: bytes) -> float:
    """Shannon entropy (bits per byte) of the payload, 0.0 for empty input."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def classify_entropy(data: bytes) -> str:
    """Classify a payload as text/binary/encrypted/compressed by entropy."""
    if not data:
        return "empty"
    entropy = payload_entropy(data)
    if entropy < 4.0:
        return "low (text-like)"
    if entropy < 6.5:
        return "medium (structured binary)"
    if entropy < 7.5:
        return "high (compressed/encrypted?)"
    return "very high (encrypted/random)"
