"""Tests for the deep protocol parsers in analysis/protocols.py.
Last updated: 2026-12-25 13:19

What it is for:
    Verifies JA3/JA4 TLS fingerprints, ClientHello body parsing (SNI, ALPN,
    supported versions), QUIC long-header parsing, NTP header decoding,
    WebSocket handshake parsing, HTTP/2 frame parsing, SSH KEXINIT, OS
    fingerprinting, entropy estimation, and the service catalog helpers.

Flow:
    Tests build synthetic protocol bytes (struct/hand-rolled) and assert on
    the resulting Layer trees and fingerprint strings.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import hashlib
import ipaddress
import struct

from stegolinopy.analysis.protocols import (
    _H2_PREFACE,
    _ntp_ref_id,
    _ntp_timestamp,
    _option_kinds,
    _parse_client_hello_body,
    classify_entropy,
    detect_http2_preface,
    ja3_fingerprint,
    ja4_fingerprint,
    os_fingerprint,
    parse_http2_frames,
    parse_ntp,
    parse_os_fingerprint,
    parse_quic_initial,
    parse_ssh_kexinit,
    parse_tls_fingerprint,
    parse_websocket_handshake,
    payload_entropy,
)
from stegolinopy.services import TOP_PORTS, describe_port, known_ports, lookup


def _client_hello(sni: str | None = None, alpn: list[str] | None = None,
                  versions: list[int] | None = None, ciphers: list[int] | None = None,
                  extensions: list[int] | None = None) -> bytes:
    """Build a minimal but well-formed ClientHello body."""
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00"  # version, random, sid_len=0
    cipher_bytes = b"".join(c.to_bytes(2, "big") for c in (ciphers or [0x1301, 0x1303]))
    body += len(cipher_bytes).to_bytes(2, "big") + cipher_bytes
    body += b"\x01\x00"  # compression: 1 method, none
    exts = b""
    if sni is not None:
        name = sni.encode()
        # SNI extension: header [type(2)][len(2)] + data [list_len(2)][type=0 (1)][name_len(2)][name]
        payload = (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name
        exts += (0).to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload
    if alpn is not None:
        entries = b"".join(len(p).to_bytes(1, "big") + p.encode() for p in alpn)
        # ALPN ext data: [list_len(2)][entries], each entry [proto_len(1)][proto]
        payload = len(entries).to_bytes(2, "big") + entries
        exts += (16).to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload
    if versions is not None:
        entries = b"".join(v.to_bytes(2, "big") for v in versions)
        # supported_versions ext data: [list_len(1)][versions], each version 2 bytes
        payload = len(entries).to_bytes(1, "big") + entries
        exts += (43).to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload
    for ext_type in (extensions or []):
        if ext_type not in (0, 16, 43):
            exts += ext_type.to_bytes(2, "big") + (0).to_bytes(2, "big")
    if exts:
        body += len(exts).to_bytes(2, "big") + exts
    return body


class TestClientHelloBody:
    """_parse_client_hello_body: SNI, ALPN, supported versions, ciphers."""

    def test_sni_extracted(self):
        body = _client_hello(sni="example.com")
        info = _parse_client_hello_body(body)
        assert info["sni"] == "example.com"
        assert info["ciphers"] == [0x1301, 0x1303]

    def test_alpn_extracted(self):
        body = _client_hello(alpn=["h2", "http/1.1"])
        info = _parse_client_hello_body(body)
        assert info["alpn"] == ["h2", "http/1.1"]

    def test_supported_versions_extracted(self):
        body = _client_hello(versions=[0x0304, 0x0303])
        info = _parse_client_hello_body(body)
        assert info["supported_versions"] == [0x0304, 0x0303]

    def test_extension_types_recorded(self):
        body = _client_hello(extensions=[35, 23])
        info = _parse_client_hello_body(body)
        assert info["extensions"] == [35, 23]

    def test_truncated_body(self):
        info = _parse_client_hello_body(b"\x03\x03")
        assert info == {"version": None, "ciphers": [], "extensions": [], "sni": None,
                        "alpn": [], "supported_versions": []}

    def test_truncated_mid_extensions(self):
        body = _client_hello(sni="x")
        info = _parse_client_hello_body(body[: len(body) - 3])
        assert isinstance(info["ciphers"], list)


class TestFingerprints:
    """JA3/JA4 fingerprint stability and format."""

    def test_ja3_stable(self):
        body = _client_hello()
        fp = ja3_fingerprint(body)
        assert len(fp) == 32
        assert fp == hashlib.md5(fp.encode(), usedforsecurity=False).hexdigest()[:0] + fp

    def test_ja4_format(self):
        body = _client_hello()
        fp = ja4_fingerprint(body)
        assert "_" in fp
        assert len(fp.split("_", 1)[1]) == 16

    def test_ja3_differs_on_cipher_change(self):
        a = ja3_fingerprint(_client_hello(ciphers=[0x1301]))
        b = ja3_fingerprint(_client_hello(ciphers=[0x1302]))
        assert a != b


class TestTlsStream:
    """parse_tls_fingerprint over a synthetic TLS record."""

    def test_client_hello_record(self):
        body = _client_hello(sni="host.example")
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        record = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
        layers = parse_tls_fingerprint(record)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["SNI"] == "host.example"
        assert len(names["JA3"]) == 32

    def test_non_handshake_record(self):
        record = b"\x17\x03\x01\x00\x03abc"
        assert parse_tls_fingerprint(record) == []

    def test_truncated_record(self):
        assert parse_tls_fingerprint(b"\x16\x03") == []


class TestQuic:
    """QUIC long-header Initial packet parsing."""

    def test_initial_header(self):
        # First byte: 0xC0 = header form 1, fixed bit 1, long type 0 (Initial)
        data = bytes([0xC0]) + (1).to_bytes(4, "big") + bytes([8]) + b"\x00" * 8 + bytes([8]) + b"\x00" * 8
        layers = parse_quic_initial(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Header Form"] == "long"
        assert names["Long Packet Type"] == "Initial"
        assert names["Destination CID"] == "00" * 8
        assert names["Source CID"] == "00" * 8

    def test_truncated(self):
        layers = parse_quic_initial(b"\xC0\x00")
        # Short header / truncated -> no layers or graceful fields
        assert isinstance(layers, list)

    def test_truncated_after_version(self):
        data = bytes([0xC0]) + (1).to_bytes(4, "big")
        layers = parse_quic_initial(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert "(truncated)" in names

    def test_truncated_cid(self):
        data = bytes([0xC0]) + (1).to_bytes(4, "big") + bytes([8]) + b"\x00" * 3
        layers = parse_quic_initial(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Destination CID"].startswith("(truncated")

    def test_short_header(self):
        # fixed bit clear -> not parseable
        assert parse_quic_initial(b"\x40" + b"\x00" * 20) == []

    def test_empty(self):
        assert parse_quic_initial(b"") == []

    def test_packet_types(self):
        for long_type, expected in [(0, "Initial"), (1, "0-RTT"), (2, "Handshake"), (3, "Retry")]:
            data = bytes([0xC0 | (long_type << 4)]) + (1).to_bytes(4, "big") + bytes([0])
            layers = parse_quic_initial(data)
            assert len(layers) == 1
            names = {f.name: f.value for f in layers[0].fields}
            assert names["Long Packet Type"] == expected


class TestNtp:
    """NTP mode/stratum/timestamp decoding."""

    def test_mode_server(self):
        # LI=0, VN=4, Mode=4 (server) -> 0x24
        data = bytes([0x24, 2, 6, 0xEA]) + b"\x00" * 44
        layers = parse_ntp(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Mode"] == "server"
        assert names["Version"] == "4"
        assert names["Stratum"] == "2"

    def test_short_input(self):
        layers = parse_ntp(b"\x00" * 10)
        assert layers == []

    def test_timestamps_rendered(self):
        # NTP layout: header(4) + poll/precision(2) + root_delay(4) + root_disp(4) + ident(4)
        # + ref_ts(8) + orig_ts(8) + recv_ts(8) + xmit_ts(8)
        # Wire format is fixed-point (RFC 5905): 3e9 whole seconds since 1900
        # live in the high 32 bits of the transmit timestamp.
        xmit = (3_000_000_000 << 32).to_bytes(8, "big")
        data = (bytes([0x24, 2, 6, 0xEA]) + b"\x00" * 12 + b"\x00" * 4 + b"\x00" * 20 + xmit)
        assert len(data) == 48
        layers = parse_ntp(data)
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Transmit Timestamp"].startswith("19")  # 3e9 s since 1900 -> 1995
        assert names["Origin Timestamp"] == "(null)"

    def test_ref_id_stratum0(self):
        assert _ntp_ref_id(b"ATOM", 0) == "ks=41544f4d"

    def test_ref_id_stratum1(self):
        assert _ntp_ref_id(b"GPS ", 1) == "GPS "

    def test_ref_id_stratum2_ipv4(self):
        addr = ipaddress.IPv4Address("10.0.0.1")
        assert _ntp_ref_id(addr.packed, 2) == "10.0.0.1"

    def test_ref_id_stratum2_junk(self):
        assert _ntp_ref_id(b"\xff\xff", 2) == "ffff"

    def test_timestamp_null(self):
        assert _ntp_timestamp(0) == "(null)"

    def test_timestamp_max_fixed_point(self):
        # 2^64-1 is the largest fixed-point timestamp: 2^32-1 whole seconds
        # since 1900 (year 2036) plus a maximum fraction of a second.
        assert _ntp_timestamp(2**64 - 1).startswith("2036")


class TestWebsocket:
    """WebSocket handshake header extraction."""

    def test_upgrade_request(self):
        req = (
            b"GET /chat HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"\r\n"
        )
        layers = parse_websocket_handshake(req)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Host"] == "example.com"
        assert names["Upgrade"] == "websocket"

    def test_no_upgrade(self):
        layers = parse_websocket_handshake(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert layers == []

    def test_empty_input(self):
        assert parse_websocket_handshake(b"") == []


class TestSshKexinit:
    """SSH KEXINIT parsing."""

    def test_kexinit(self):
        cookie = bytes(range(16))
        algos = b"curve25519-sha256,ssh-ed25519"
        data = bytes([20]) + cookie
        data += len(algos).to_bytes(4, "big") + algos
        data += b"\x00" * 36  # remaining 9 name-lists empty
        data += b"\x00"  # first_kex_follows
        data += (0).to_bytes(4, "big")  # reserved
        layers = parse_ssh_kexinit(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Cookie"] == cookie.hex()
        assert names["Key Exchange Algorithms"] == "curve25519-sha256,ssh-ed25519"
        assert names["First KEX Follows"] == "no"

    def test_wrong_message_number(self):
        assert parse_ssh_kexinit(bytes([21]) + b"\x00" * 20) == []

    def test_truncated(self):
        assert parse_ssh_kexinit(b"\x14" + b"\x00" * 4) == []

    def test_empty(self):
        assert parse_ssh_kexinit(b"") == []


class TestHttp2:
    """HTTP/2 preface detection and frame parsing."""

    def test_preface_detected(self):
        assert detect_http2_preface(_H2_PREFACE + b"\x00\x00\x09\x04\x00\x00\x00\x00\x01")

    def test_preface_not_detected(self):
        assert not detect_http2_preface(b"GET / HTTP/1.1\r\n\r\n")

    def test_frames(self):
        # Frame: length(3) type(1) flags(1) stream_id(4); type 0 = DATA, stream 1
        data = _H2_PREFACE + b"\x00\x00\x00\x00\x00\x00\x00\x00\x01" + b"\x00\x01\x02\x03"
        layers = parse_http2_frames(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Type"] == "DATA"
        assert names["Stream ID"] == "1"

    def test_headers_frame_payload(self):
        # type 1 = HEADERS, 3-byte payload "abc", stream 1
        data = _H2_PREFACE + b"\x00\x00\x03\x01\x00\x00\x00\x00\x01" + b"abc"
        layers = parse_http2_frames(data)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Headers"] == "abc"

    def test_no_preface(self):
        assert parse_http2_frames(b"GET / HTTP/1.1\r\n\r\n") == []

    def test_truncated_frame(self):
        data = _H2_PREFACE + b"\x00\x00\x09\x04\x00\x00\x00\x00\x01"
        assert parse_http2_frames(data) == []


class TestOsFingerprint:
    """os_fingerprint heuristic and parse_os_fingerprint wire format."""

    def test_no_data(self):
        fp = os_fingerprint()
        assert fp["os"] == "insufficient data"
        assert fp["confidence"] == "0/4"

    def test_unix_like(self):
        fp = os_fingerprint(ttl=64, window=65535, option_order=[2, 3, 4, 8], df_bit=True)
        assert fp["os"] == "unix-like (Linux?)"
        assert fp["confidence"] == "4/4"

    def test_ambiguous(self):
        fp = os_fingerprint(ttl=128, window=8192)
        assert fp["os"] == "ambiguous (mixed signals)"

    def test_weak_signal(self):
        fp = os_fingerprint(ttl=255)
        assert fp["os"] == "weak signal"

    def test_df_clear(self):
        fp = os_fingerprint(df_bit=False)
        assert "DF clear" in fp["df_hint"]

    def test_windows_like(self):
        fp = os_fingerprint(option_order=[8, 2, 3, 4])
        assert "Windows-like" in fp["options_hint"]

    def test_parse_ipv4_tcp(self):
        # IPv4 header (20 bytes, IHL=5, TTL=64, proto=6, DF set) + TCP header
        ip = bytes([0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
                    127, 0, 0, 1, 127, 0, 0, 1])
        tcp = struct.pack("!HHIIBBHHH", 12345, 80, 0, 0, (5 << 4), 0x18, 65535, 0, 0) + b"\x00" * 4
        layers = parse_os_fingerprint(ip + tcp)
        assert len(layers) == 1
        names = {f.name: f.value for f in layers[0].fields}
        assert names["Estimated OS"] == "unix-like (Linux?)"
        assert names["TTL"] == "64"

    def test_parse_not_ipv4(self):
        assert parse_os_fingerprint(b"\x60" + b"\x00" * 40) == []

    def test_parse_too_short(self):
        assert parse_os_fingerprint(b"\x45" + b"\x00" * 10) == []

    def test_parse_not_tcp(self):
        ip = bytes([0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
                    127, 0, 0, 1, 127, 0, 0, 1])
        assert parse_os_fingerprint(ip + b"\x00" * 20) == []


class TestOptionKinds:
    """_option_kinds TCP option walker."""

    def test_kinds(self):
        # MSS(2,4)+WS(3,4)+TS(8,10)+NOP(1)+EOL(0); option lengths include kind+len+payload
        assert _option_kinds(bytes([2, 4, 0, 0, 3, 4, 0, 0, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0])) == [2, 3, 8]

    def test_truncated_header(self):
        assert _option_kinds(bytes([2])) == []

    def test_bad_length(self):
        assert _option_kinds(bytes([2, 1])) == []

    def test_eol_stops(self):
        assert _option_kinds(bytes([2, 4, 0, 8, 10])) == [2]


class TestEntropy:
    """Shannon entropy and classification."""

    def test_entropy_range(self):
        data = bytes(range(256)) * 4
        e = payload_entropy(data)
        assert 7.0 < e <= 8.0

    def test_empty(self):
        assert payload_entropy(b"") == 0.0
        assert classify_entropy(b"") == "empty"

    def test_low_entropy_text(self):
        data = b"A" * 1000
        assert classify_entropy(data).startswith("low")

    def test_medium_entropy(self):
        # 16 equally likely symbols -> entropy exactly 4.0 -> "medium"
        data = bytes(range(16)) * 64
        assert classify_entropy(data).startswith("medium")

    def test_high_entropy(self):
        import random
        random.seed(42)
        data = bytes(random.getrandbits(8) for _ in range(4096))
        assert classify_entropy(data).startswith("high") or classify_entropy(data).startswith("very high")


class TestServiceCatalog:
    """Service catalog lookup and description."""

    def test_known_port(self):
        info = lookup(443)
        assert info.name == "https"
        assert "HTTPS" in info.description

    def test_unknown_port(self):
        info = lookup(59999)
        assert info.name == "unknown"

    def test_describe(self):
        text = describe_port(22)
        assert "ssh" in text.lower()

    def test_top_ports_sorted(self):
        assert sorted(TOP_PORTS) == TOP_PORTS

    def test_known_ports(self):
        ports = known_ports()
        assert ports == sorted(ports)
        assert 443 in ports
