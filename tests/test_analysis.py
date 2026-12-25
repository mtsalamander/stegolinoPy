"""Tests for the protocol parser and hexdump.
Last updated: 2026-12-25 00:53

What it is for:
    Verifies analysis/parser.py: TLS record/handshake parsing, HTTP/SSH
    sniffing, generic raw fallback, and hexdump rendering.

Flow:
    Tests build synthetic byte payloads (helper functions like
    _tls_record/_tls_handshake_msg) and assert on the resulting Layer tree.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from stegolinopy.analysis.parser import Field, Layer, hexdump, parse_bytes


def _tls_record(content_type: int, version: bytes, payload: bytes) -> bytes:
    return bytes([content_type]) + version + len(payload).to_bytes(2, "big") + payload


def _tls_handshake_msg(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


class TestParseBytes:
    """Test byte-level protocol parsing."""

    def test_empty_data(self):
        layer = parse_bytes(b"")
        assert layer.name == "Empty"
        assert layer.fields == []

    def test_http_response(self):
        data = b"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Length: 0\r\n\r\n"
        layer = parse_bytes(data)
        assert layer.name == "HTTP Response"
        field_names = [f.name for f in layer.fields]
        assert "Status Line" in field_names
        assert "Protocol" in field_names
        assert "Status Code" in field_names
        assert "Server" in field_names

    def test_http_status_code(self):
        data = b"HTTP/1.1 404 Not Found\r\n\r\n"
        layer = parse_bytes(data)
        status_code = next(f for f in layer.fields if f.name == "Status Code")
        assert status_code.value == "404"

    def test_ssh_banner(self):
        data = b"SSH-2.0-OpenSSH_8.9\r\n"
        layer = parse_bytes(data)
        assert layer.name == "SSH Banner"
        banner_field = next(f for f in layer.fields if f.name == "Banner")
        assert "SSH-2.0" in banner_field.value

    def test_tls_record(self):
        content_type = 0x16
        version = b"\x03\x03"
        length = 100
        payload = b"\x00" * length
        data = bytes([content_type]) + version + length.to_bytes(2, "big") + payload
        layer = parse_bytes(data)
        assert "TLS" in layer.name
        record = layer.children[0]
        assert len(record.fields) >= 3

    def test_tls_multi_record_stream(self):
        """Two TLS records in one capture should parse as sibling children."""
        version = b"\x03\x03"
        rec1 = _tls_record(0x16, version, _tls_handshake_msg(1, b"\x00" * 32))
        rec2 = _tls_record(0x16, version, _tls_handshake_msg(2, b"\x00" * 32))
        layer = parse_bytes(rec1 + rec2)
        assert layer.name == "TLS Stream"
        assert len(layer.children) == 2

    def test_tls_handshake_messages_in_record(self):
        """ClientHello/ServerHello handshake messages should be child layers."""
        version = b"\x03\x03"
        rec = _tls_record(0x16, version, _tls_handshake_msg(1, b"\x00" * 32))
        layer = parse_bytes(rec)
        record = layer.children[0]
        assert "Handshake" in record.children[0].name

    def test_tls_hello_fields(self):
        """ClientHello body should expose version, random, cipher, SNI fields."""
        version = b"\x03\x03"
        # RFC 6066 server_name extension payload: server name list length
        # (uint16) + entries of name_type (uint8) + name length (uint16) +
        # name bytes. The extension itself is framed type (uint16) + length.
        sni_payload = (14).to_bytes(2, "big") + b"\x00" + (11).to_bytes(2, "big") + b"example.com"
        sni_ext = (0).to_bytes(2, "big") + len(sni_payload).to_bytes(2, "big") + sni_payload
        ch_body = (
            b"\x03\x03"
            + bytes(32)
            + b"\x00"
            + b"\x00\x02\x00\x2f"
            + b"\x01\x00"
            + len(sni_ext).to_bytes(2, "big")
            + sni_ext
        )
        rec = _tls_record(0x16, version, _tls_handshake_msg(1, ch_body))
        layer = parse_bytes(rec)
        hello = layer.children[0].children[0]
        names = {f.name: f.value for f in hello.fields}
        assert names["Version"] == "TLS 1.2"
        assert names["Session ID Length"] == "0"
        assert names["Cipher Suites Length"] == "2"
        # The SNI extension must decode to the actual hostname, not just be
        # recognised by type: this exercises the uint16 length walk.
        assert names["Server Name"] == "example.com"
        ext_names = {f.name for f in hello.fields if f.name.startswith("Extension:")}
        assert "Extension: server_name" in ext_names

    def test_parse_frames(self):
        """parse_frames summarizes direction/size of each captured segment."""
        from stegolinopy.analysis.parser import parse_frames

        frames = [("c2s", 512), ("s2c", 1024), ("c2s", 128)]
        root = parse_frames(frames)
        assert root.name == "TCP Frames"
        names = {f.name: f.value for f in root.fields}
        assert names["Segment count"] == "3"
        assert names["Client -> Server"] == "640 B in 2 segment(s)"
        assert names["Server -> Client"] == "1024 B in 1 segment(s)"
        assert len(root.children) == 3

    def test_generic_data(self):
        data = b"\x01\x02\x03\x04\x05"
        layer = parse_bytes(data)
        assert layer.name == "Raw Data"
        size_field = next(f for f in layer.fields if f.name == "Size")
        assert size_field.value == "5"

    def test_printable_ratio(self):
        data = b"Hello World"
        layer = parse_bytes(data)
        ratio_field = next(f for f in layer.fields if f.name == "Printable")
        assert "100.0%" in ratio_field.value


class TestHexdump:
    """Test hexdump formatting."""

    def test_empty(self):
        assert hexdump(b"") == ""

    def test_short_data(self):
        output = hexdump(b"\x01\x02\x03")
        assert "01 02 03" in output
        assert "00000000" in output

    def test_longer_data(self):
        data = bytes(range(32))
        output = hexdump(data, width=16)
        lines = output.split("\n")
        assert len(lines) == 2
        assert "00000000" in lines[0]
        assert "00000010" in lines[1]

    def test_ascii_column(self):
        data = b"ABC"
        output = hexdump(data)
        assert "|ABC|" in output


class TestLayer:
    """Test Layer dataclass."""

    def test_empty_layer(self):
        layer = Layer(name="test")
        assert layer.name == "test"
        assert layer.fields == []
        assert layer.children == []

    def test_layer_with_fields(self):
        layer = Layer(
            name="test",
            fields=[Field("name", "value", 0, 4)],
        )
        assert len(layer.fields) == 1
        assert layer.fields[0].name == "name"

    def test_layer_with_children(self):
        child = Layer(name="child")
        parent = Layer(name="parent", children=[child])
        assert len(parent.children) == 1
        assert parent.children[0].name == "child"


class TestField:
    """Test Field dataclass."""

    def test_field_basic(self):
        field = Field("name", "value")
        assert field.name == "name"
        assert field.value == "value"
        assert field.offset == 0
        assert field.length == 0

    def test_field_with_position(self):
        field = Field("name", "value", offset=4, length=8)
        assert field.offset == 4
        assert field.length == 8
