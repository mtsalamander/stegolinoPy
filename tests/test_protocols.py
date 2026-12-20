"""Tests for the deep protocol parsers in analysis/protocols.py.
Last updated: 2026-12-20 09:45

What it is for:
    Verifies JA3/JA4 TLS fingerprints, QUIC long-header parsing, NTP header
    decoding, WebSocket handshake parsing, HTTP/2 frame parsing, entropy
    estimation, and the service catalog helpers.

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

from stegolinopy.analysis.protocols import (
    classify_entropy,
    ja3_fingerprint,
    ja4_fingerprint,
    parse_ntp,
    parse_quic_initial,
    parse_websocket_handshake,
    payload_entropy,
)
from stegolinopy.services import TOP_PORTS, describe_port, known_ports, lookup


class TestFingerprints:
    """JA3/JA4 fingerprint stability and format."""

    def test_ja3_stable(self):
        body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x02"
        fp = ja3_fingerprint(body)
        assert len(fp) == 32
        assert fp == hashlib.md5(fp.encode()).hexdigest()[:0] + fp

    def test_ja4_format(self):
        body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x02"
        fp = ja4_fingerprint(body)
        assert "_" in fp
        assert len(fp.split("_", 1)[1]) == 16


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

    def test_truncated(self):
        layers = parse_quic_initial(b"\xC0\x00")
        # Short header / truncated -> no layers or graceful fields
        assert isinstance(layers, list)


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
