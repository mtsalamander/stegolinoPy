"""Tests for packet-level header parsing (IPv4/TCP/UDP/ICMP).
Last updated: 2026-12-20 09:45

What it is for:
    Verifies analysis/packets.py: IPv4 header decoding, TCP segment
    headers (ports/flags/window), UDP datagram headers, ICMP echo, and
    the parse_packets() framing scanner over raw captures.

Flow:
    Tests build synthetic packet bytes with struct and assert on the
    resulting Layer trees (field names/values).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import ipaddress
import struct

from stegolinopy.analysis.packets import (
    parse_ipv4_header,
    parse_ipv6_header,
    parse_packets,
    parse_packets_v6,
    parse_tcp_segment,
    parse_udp_datagram,
)


def _ipv4(src: str, dst: str, protocol: int, payload: bytes, ttl: int = 64) -> bytes:
    """Build a minimal IPv4 header with the given transport payload."""
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # version 4, IHL 5
        0x00,
        20 + len(payload),
        0x1234,  # identification
        0x0000,  # flags/fragment
        ttl,
        protocol,
        0x0000,  # checksum
        ipaddress.ip_address(src).packed,
        ipaddress.ip_address(dst).packed,
    )
    return header + payload


def _ipv6(src: str, dst: str, next_header: int = 59, payload: bytes = b"") -> bytes:
    """Build a minimal IPv6 fixed header (40 bytes) with the given payload."""
    header = struct.pack(
        "!B3sHBB",
        0x60,  # version 6, traffic class 0
        b"\x00\x00\x00",  # flow label
        len(payload),
        next_header,
        64,  # hop limit
    )
    return header + ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + payload


def _tcp(src_port: int, dst_port: int, seq: int, ack: int, flags: int, window: int = 64240) -> bytes:
    return struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        0x50,  # data offset 20 bytes
        flags,
        window,
        0x0000,  # checksum
        0,  # urgent
    )


def _udp(src_port: int, dst_port: int, payload: bytes = b"") -> bytes:
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0x0000) + payload


class TestIpv4:
    """Test IPv4 header parsing."""

    def test_parse_basic(self):
        data = _ipv4("10.0.0.1", "10.0.0.2", 6, b"\x00" * 20)
        layer = parse_ipv4_header(data, offset=0)
        assert layer is not None
        names = {f.name: f.value for f in layer.fields}
        assert names["Version"] == "4"
        assert names["Source"] == "10.0.0.1"
        assert names["Destination"] == "10.0.0.2"
        assert names["Protocol"] == "TCP"
        assert names["TTL"] == "64"

    def test_rejects_non_ipv4(self):
        layer = parse_ipv4_header(b"\x60\x00" + b"\x00" * 18, offset=0)
        assert layer is None

    def test_rejects_short(self):
        layer = parse_ipv4_header(b"\x45\x00", offset=0)
        assert layer is None

    def test_tcp_child_layer(self):
        tcp = _tcp(1234, 80, 100, 0, 0x02)  # SYN
        data = _ipv4("10.0.0.1", "93.184.216.34", 6, tcp)
        layer = parse_ipv4_header(data, offset=0)
        assert layer is not None
        assert len(layer.children) == 1
        tcp_layer = layer.children[0]
        assert tcp_layer.name == "TCP"
        names = {f.name: f.value for f in tcp_layer.fields}
        assert "1234" in names["Source Port"]
        assert "80" in names["Destination Port"]
        assert names["Flags"] == "SYN"
        assert names["Sequence Number"] == "100"


class TestTcpSegment:
    """Test TCP segment header decoding."""

    def test_flags(self):
        seg = _tcp(80, 1234, 0, 1, 0x12)  # SYN + ACK
        layer = parse_tcp_segment(seg)
        names = {f.name: f.value for f in layer.fields}
        assert names["Flags"] == "SYN ACK"

    def test_psh_ack(self):
        seg = _tcp(443, 5555, 42, 7, 0x18)  # PSH + ACK
        layer = parse_tcp_segment(seg)
        names = {f.name: f.value for f in layer.fields}
        assert names["Flags"] == "PSH ACK"
        assert names["Window"] == "64240"


class TestUdp:
    """Test UDP datagram header decoding."""

    def test_basic(self):
        datagram = _udp(5353, 53, b"\x00" * 12)
        layer = parse_udp_datagram(datagram)
        names = {f.name: f.value for f in layer.fields}
        assert "5353" in names["Source Port"]
        assert "53" in names["Destination Port"]
        assert names["Length"] == "20"


class TestParsePackets:
    """Test the capture framing scanner."""

    def test_finds_ipv4(self):
        pkt = _ipv4("192.168.1.5", "192.168.1.1", 17, _udp(5353, 53))
        layers = parse_packets(pkt)
        assert len(layers) == 1
        assert layers[0].name == "IPv4"

    def test_skips_non_ip_bytes(self):
        layers = parse_packets(b"HTTP/1.1 200 OK\r\n\r\n")
        assert layers == []

    def test_multiple_datagrams(self):
        pkt1 = _ipv4("10.0.0.1", "10.0.0.2", 6, _tcp(1000, 80, 0, 0, 0x02))
        pkt2 = _ipv4("10.0.0.2", "10.0.0.1", 6, _tcp(80, 1000, 0, 1, 0x12))
        layers = parse_packets(pkt1 + pkt2)
        assert len(layers) == 2
        assert all(layer.name == "IPv4" for layer in layers)

    def test_dns_child_layer_on_port_53(self):
        dns_query = (
            struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            + b"\x07example\x03com\x00"
            + struct.pack("!HH", 1, 1)
        )
        pkt = _ipv4("10.0.0.1", "10.0.0.2", 17, _udp(5353, 53, dns_query))
        layers = parse_packets(pkt)
        assert len(layers) == 1
        child_names = [child.name for child in layers[0].children]
        assert "DNS" in child_names
        dns_layer = next(c for c in layers[0].children if c.name == "DNS")
        names = {f.name: f.value for f in dns_layer.fields}
        assert names["Transaction ID"] == "0x1234"
        assert names["Questions"] == "1"

    def test_no_dns_child_on_other_ports(self):
        pkt = _ipv4("10.0.0.1", "10.0.0.2", 17, _udp(1234, 5678, b"\x00" * 12))
        layers = parse_packets(pkt)
        child_names = [child.name for child in layers[0].children]
        assert "DNS" not in child_names


class TestIpv6:
    """Test IPv6 fixed-header parsing."""

    def test_parse_basic(self):
        data = _ipv6("fe80::1", "ff02::1")
        layer = parse_ipv6_header(data, offset=0)
        assert layer is not None
        names = {f.name: f.value for f in layer.fields}
        assert names["Version"] == "6"
        assert names["Source"] == "fe80::1"
        assert names["Destination"] == "ff02::1"
        assert names["Next Header"] == "0x3b"  # 59 = no next header
        assert names["Hop Limit"] == "64"

    def test_next_header_name(self):
        data = _ipv6("2001:db8::1", "2001:db8::2", next_header=6)
        layer = parse_ipv6_header(data, offset=0)
        assert layer is not None
        names = {f.name: f.value for f in layer.fields}
        assert names["Next Header"] == "TCP"

    def test_rejects_non_ipv6(self):
        layer = parse_ipv6_header(b"\x45\x00" + b"\x00" * 38, offset=0)
        assert layer is None

    def test_rejects_short(self):
        layer = parse_ipv6_header(b"\x60" + b"\x00" * 20, offset=0)
        assert layer is None

    def test_scan_finds_ipv6(self):
        pkt = _ipv6("fe80::1", "ff02::1")
        layers = parse_packets_v6(pkt + pkt)
        assert len(layers) == 2
        assert all(layer.name == "IPv6" for layer in layers)
