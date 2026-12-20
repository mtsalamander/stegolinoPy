"""Tests for DNS message parsing (RFC 1035).
Last updated: 2026-12-20 09:45

What it is for:
    Verifies analysis/dns.py: header decoding, name compression,
    question sections, and A/AAAA/NS/MX/TXT resource records.

Flow:
    Tests build synthetic DNS messages with struct and assert on the
    resulting Layer trees (field names/values).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import ipaddress
import struct

from stegolinopy.analysis.dns import QTYPE_NAMES, parse_dns


def _name(labels: str) -> bytes:
    """Encode a DNS name like 'example.com' into wire format."""
    out = b""
    for label in labels.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _question(qname: bytes, qtype: int = 1, qclass: int = 1) -> bytes:
    return qname + struct.pack("!HH", qtype, qclass)


def _header(tid: int, flags: int, qd: int, an: int = 0, ns: int = 0, ar: int = 0) -> bytes:
    return struct.pack("!HHHHHH", tid, flags, qd, an, ns, ar)


class TestQueryParsing:
    """Test DNS query decoding."""

    def test_basic_query(self):
        msg = _header(0x1234, 0x0100, 1) + _question(_name("example.com"))
        layer = parse_dns(msg)
        names = {f.name: f.value for f in layer.fields}
        assert layer.name == "DNS"
        assert names["Transaction ID"] == "0x1234"
        assert names["Type"] == "Query"
        assert names["Questions"] == "1"
        assert names["Response Code"] == "No error"
        assert names["Question 0"] == "example.com A class 1"

    def test_short_message_reports_error(self):
        layer = parse_dns(b"\x00" * 8)
        names = {f.name: f.value for f in layer.fields}
        assert "Error" in names
        assert layer.children == []

    def test_truncated_flag(self):
        msg = _header(0x0001, 0x0200, 0)
        layer = parse_dns(msg)
        names = {f.name: f.value for f in layer.fields}
        assert names["Truncated"].startswith("yes")


class TestResponseParsing:
    """Test DNS response decoding with resource records."""

    def test_a_record(self):
        rr_rdata = ipaddress.IPv4Address("93.184.216.34").packed
        rr = _name("example.com") + struct.pack("!HHIH", 1, 1, 300, 4) + rr_rdata
        msg = _header(0x4321, 0x8180, 1, 1) + _question(_name("example.com")) + rr
        layer = parse_dns(msg)
        names = {f.name: f.value for f in layer.fields}
        assert names["Type"] == "Response"
        assert names["Answer RRs"] == "1"
        assert len(layer.children) == 1
        rr_names = {f.name: f.value for f in layer.children[0].fields}
        assert layer.children[0].name == "Answer RR"
        assert rr_names["Type"] == "A"
        assert rr_names["Address"] == "93.184.216.34"

    def test_aaaa_record(self):
        rr_rdata = ipaddress.IPv6Address("2001:db8::1").packed
        rr = _name("example.com") + struct.pack("!HHIH", 28, 1, 300, 16) + rr_rdata
        msg = _header(0x0001, 0x8180, 1, 1) + _question(_name("example.com")) + rr
        layer = parse_dns(msg)
        assert len(layer.children) == 1
        rr_names = {f.name: f.value for f in layer.children[0].fields}
        assert rr_names["Type"] == "AAAA"
        assert rr_names["Address"] == "2001:db8::1"

    def test_cname_record(self):
        cname_rdata = _name("cdn.example.net")
        rr = _name("www.example.com") + struct.pack("!HHIH", 5, 1, 300, len(cname_rdata)) + cname_rdata
        msg = _header(0x0002, 0x8180, 1, 1) + _question(_name("www.example.com")) + rr
        layer = parse_dns(msg)
        rr_names = {f.name: f.value for f in layer.children[0].fields}
        assert rr_names["Type"] == "CNAME"
        assert rr_names["Target"] == "cdn.example.net"

    def test_mx_record(self):
        mx_rdata = struct.pack("!H", 10) + _name("mail.example.org")
        rr = _name("example.com") + struct.pack("!HHIH", 15, 1, 300, len(mx_rdata)) + mx_rdata
        msg = _header(0x0003, 0x8180, 1, 1) + _question(_name("example.com")) + rr
        layer = parse_dns(msg)
        rr_names = {f.name: f.value for f in layer.children[0].fields}
        assert rr_names["Type"] == "MX"
        assert rr_names["Preference"] == "10"
        assert rr_names["Exchange"] == "mail.example.org"

    def test_txt_record(self):
        txt_rdata = bytes([11]) + b"v=spf1 -all"
        rr = _name("example.com") + struct.pack("!HHIH", 16, 1, 300, len(txt_rdata)) + txt_rdata
        msg = _header(0x0004, 0x8180, 1, 1) + _question(_name("example.com")) + rr
        layer = parse_dns(msg)
        rr_names = {f.name: f.value for f in layer.children[0].fields}
        assert rr_names["Type"] == "TXT"
        assert "v=spf1 -all" in rr_names["Strings"]

    def test_nxdomain_rcode(self):
        msg = _header(0x0005, 0x8183, 1, 0) + _question(_name("nope.example.com"))
        layer = parse_dns(msg)
        names = {f.name: f.value for f in layer.fields}
        assert names["Response Code"] == "Name error"


class TestNameCompression:
    """Test pointer handling in _decode_name."""

    def test_pointer_compression(self):
        # Answer RR name points back to the question name at offset 12.
        ptr = bytes([0xC0, 0x0C])
        rr = ptr + struct.pack("!HHIH", 5, 1, 300, 2) + ptr
        msg = _header(0x0006, 0x8180, 1, 1) + _question(_name("example.com")) + rr
        layer = parse_dns(msg)
        assert len(layer.children) == 1
        rr_names = {f.name: f.value for f in layer.children[0].fields}
        assert rr_names["Name"] == "example.com"
        assert rr_names["Type"] == "CNAME"
        assert rr_names["Target"] == "example.com"

    def test_qtype_names_mapping(self):
        assert QTYPE_NAMES[1] == "A"
        assert QTYPE_NAMES[28] == "AAAA"
        assert QTYPE_NAMES[15] == "MX"

