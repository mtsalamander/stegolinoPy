"""Tests for X.509 certificate (DER) decoding.
Last updated: 2026-12-25 22:09

What it is for:
    Verifies analysis/certs.py: DER TLV walking, OID decoding, DN
    decoding, validity times, SPKI key-size extraction, SAN decoding,
    the cert_facts() machine-readable projection, and the TLS
    Certificate handshake body framing in parse_certificate_chain().

Flow:
    Tests build minimal synthetic DER structures with hand-rolled TLV
    encoding, plus one real openssl-generated certificate, and assert on
    the resulting Layer trees and CertFacts records.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import datetime
import socket

from stegolinopy.analysis.certs import (
    CertFacts,
    _read_oid,
    _read_time,
    _read_tlv,
    cert_facts,
    parse_certificate_chain,
)


def _tlv(tag: int, value: bytes) -> bytes:
    """Encode a DER TLV with short-form (or long-form) length."""
    length = len(value)
    if length < 0x80:
        return bytes([tag, length]) + value
    length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + value


def _integer(value: int) -> bytes:
    if value == 0:
        return _tlv(0x02, b"\x00")
    length = (value.bit_length() + 8) // 8  # one leading zero byte when high bit set
    value_bytes = value.to_bytes(length, "big")
    return _tlv(0x02, value_bytes)


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part < 128:
            body += bytes([part])
        else:
            chunks = []
            while part:
                chunks.insert(0, part & 0x7F)
                part >>= 7
            body += bytes([c | 0x80 for c in chunks[:-1]] + [chunks[-1]])
    return _tlv(0x06, body)


def _utf8_string(text: str) -> bytes:
    return _tlv(0x0C, text.encode("utf-8"))


def _printable_string(text: str) -> bytes:
    return _tlv(0x13, text.encode("ascii"))


def _sequence(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _set(*parts: bytes) -> bytes:
    return _tlv(0x31, b"".join(parts))


def _explicit(tag_num: int, value: bytes) -> bytes:
    return bytes([0xA0 | tag_num, len(value)]) + value


def _rsa_spki(modulus: bytes) -> bytes:
    """Build an SPKI structure for an RSA key with the given modulus bytes."""
    rsa_pub = _sequence(_integer(int.from_bytes(modulus, "big")), _integer(65537))
    alg = _sequence(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b""))  # NULL params
    bit_string = _tlv(0x03, b"\x00" + rsa_pub)  # unused bits = 0
    return _sequence(alg, bit_string)


def _san_extension(dns: list[str], ips: list[bytes]) -> bytes:
    """Build a subjectAltName extension, wrapped as [3] EXPLICIT."""
    names = b"".join(_tlv(0x82, name.encode("ascii")) for name in dns)
    names += b"".join(_tlv(0x87, ip) for ip in ips)
    ext = _sequence(_oid("2.5.29.17"), _tlv(0x04, _sequence(names)))
    return _explicit(3, _sequence(ext))


def _minimal_cert(modulus: bytes = b"\xa7\xf1" + bytes(254), san: bytes | None = None) -> bytes:
    """Build a minimal but structurally valid v3 certificate with an RSA key."""
    version = _explicit(0, _tlv(0x02, b"\x02"))  # v3
    serial = _integer(0x0102030405060708)
    sig_alg = _sequence(_oid("1.2.840.113549.1.1.11"), _tlv(0x05, b""))
    issuer_dn = _set(
        _set(_sequence(_oid("2.5.4.6"), _printable_string("US")))  # C
    )
    validity = _sequence(
        _tlv(0x17, b"260101000000Z"),  # UTCTime notBefore
        _tlv(0x17, b"270101000000Z"),  # UTCTime notAfter
    )
    subject_dn = _set(
        _set(_sequence(_oid("2.5.4.3"), _utf8_string("example.com")))  # CN
    )
    spki = _rsa_spki(modulus)
    tbs_parts = [version, serial, sig_alg, issuer_dn, validity, subject_dn, spki]
    if san is not None:
        tbs_parts.append(san)
    tbs = _sequence(*tbs_parts)
    cert = _sequence(tbs, sig_alg, _tlv(0x03, b"\x00" + bytes(4)))  # signature value
    return cert


class TestTlv:
    """Test the DER TLV reader."""

    def test_short_form_length(self):
        data = _tlv(0x02, b"\x01\x02")
        tag, value, pos = _read_tlv(data, 0)
        assert tag == 0x02
        assert value == b"\x01\x02"
        assert pos == len(data)

    def test_long_form_length(self):
        value = bytes(200)
        data = _tlv(0x04, value)
        tag, inner, pos = _read_tlv(data, 0)
        assert tag == 0x04
        assert inner == value
        assert pos == len(data)

    def test_raises_on_truncated(self):
        import pytest

        with pytest.raises(ValueError):
            _read_tlv(b"\x30\x82\x00\x05", 0)


class TestOid:
    """Test OID decoding."""

    def test_two_part_oid(self):
        # 0x2a is the first two arcs (1.2) of the RSA OID; a bare 0x2a is valid DER.
        assert _read_oid(b"\x2a") == "1.2"

    def test_read_oid_from_tlv(self):
        encoded = _oid("1.2.840.113549.1.1.11")
        _tag, value, _pos = _read_tlv(encoded, 0)
        assert _read_oid(value) == "1.2.840.113549.1.1.11"

    def test_high_byte_oid(self):
        encoded = _oid("2.5.4.3")
        _tag, value, _pos = _read_tlv(encoded, 0)
        assert _read_oid(value) == "2.5.4.3"


class TestCertParsing:
    """Test full certificate decoding."""

    def test_minimal_cert_fields(self):
        der = _minimal_cert()
        body = (3 + 3 + len(der)).to_bytes(3, "big") + (len(der).to_bytes(3, "big") + der)
        layer = parse_certificate_chain(body)
        assert layer.name == "Certificate Chain"
        count_field = next(f for f in layer.fields if f.name == "Certificate Count")
        assert count_field.value == "1"
        assert len(layer.children) == 1
        cert = layer.children[0]
        assert cert.name == "Certificate 0"
        names = {f.name: f.value for f in cert.fields}
        assert names["Version"] == "v3"
        assert names["Serial Number"] == "72623859790382856"
        assert names["Signature Algorithm"] == "sha256WithRSAEncryption"
        assert "commonName=example.com" in names["Subject"]
        assert "countryName=US" in names["Issuer"]
        assert names["Not Before"] == "2026-01-01 00:00:00 UTC"
        assert names["Not After"] == "2027-01-01 00:00:00 UTC"
        assert names["Public Key Algorithm"] == "rsaEncryption"
        assert names["Public Key"] == "RSA 2048 bits"

    def test_rsa_modulus_sign_padding(self):
        # A modulus whose top bit is set gets a 0x00 sign-padding byte in DER;
        # _describe_key must strip it and still report 2048 bits.
        modulus = bytes([0xA7]) + bytes(255)  # 256-byte modulus, top bit set
        der = _minimal_cert(modulus)
        body = (3 + 3 + len(der)).to_bytes(3, "big") + (len(der).to_bytes(3, "big") + der)
        layer = parse_certificate_chain(body)
        cert = layer.children[0]
        names = {f.name: f.value for f in cert.fields}
        assert names["Public Key"] == "RSA 2048 bits"

    def test_truncated_cert_len_yields_no_children(self):
        # A per-cert length that overruns the body is clamped; a zero-length
        # entry stops the walk, so the chain simply yields no certificates.
        body = (3).to_bytes(3, "big") + (2).to_bytes(3, "big") + b"\x00\x00"
        layer = parse_certificate_chain(body)
        assert layer.children == []

    def test_short_body_reports_error(self):
        layer = parse_certificate_chain(b"\x00")
        names = {f.name: f.value for f in layer.fields}
        assert "Error" in names
        assert layer.children == []

    def test_multiple_certificates(self):
        der1 = _minimal_cert()
        der2 = _minimal_cert(bytes([0xB0]) + bytes(255))
        body = (6 + len(der1) + len(der2)).to_bytes(3, "big")
        body += (len(der1).to_bytes(3, "big") + der1)
        body += (len(der2).to_bytes(3, "big") + der2)
        layer = parse_certificate_chain(body)
        assert len(layer.children) == 2
        assert layer.children[0].name == "Certificate 0"
        assert layer.children[1].name == "Certificate 1"


class TestCertFacts:
    """cert_facts(): the machine-readable projection of a DER certificate."""

    def test_minimal_cert_facts(self):
        facts = cert_facts(_minimal_cert())
        assert facts is not None
        assert facts.version == 3
        assert facts.serial == 0x0102030405060708
        assert facts.signature_algorithm == "sha256WithRSAEncryption"
        assert facts.subject == [("commonName", "example.com")]
        assert facts.issuer == [("countryName", "US")]
        utc = datetime.timezone.utc
        assert facts.not_before == datetime.datetime(2026, 1, 1, tzinfo=utc)
        assert facts.not_after == datetime.datetime(2027, 1, 1, tzinfo=utc)
        assert facts.spki_algorithm == "rsaEncryption"
        assert facts.key_bits == 2048
        assert facts.san_dns == []
        assert facts.san_ips == []

    def test_san_extension_decodes_dns_and_ips(self):
        san = _san_extension(
            ["example.com", "www.example.com"],
            [
                socket.inet_pton(socket.AF_INET, "127.0.0.1"),
                socket.inet_pton(socket.AF_INET6, "::1"),
            ],
        )
        facts = cert_facts(_minimal_cert(san=san))
        assert facts is not None
        assert facts.san_dns == ["example.com", "www.example.com"]
        assert facts.san_ips == ["127.0.0.1", "::1"]

    def test_unreadable_outer_structure_returns_none(self):
        assert cert_facts(b"") is None
        assert cert_facts(b"\x00\x00") is None

    def test_garbage_inner_structure_degrades_not_raises(self):
        # Outer SEQUENCE parses, but the TBS content is nonsense: every
        # field must degrade to its zero value instead of raising.
        facts = cert_facts(_sequence(_sequence(bytes(10))))
        assert isinstance(facts, CertFacts)
        assert facts.serial == 0
        assert facts.subject == []
        assert facts.not_before is None
        assert facts.key_bits is None


class TestTimeParsing:
    """Validity-time decoding (analysis/certs._read_time), RFC 5280 rules."""

    def test_utctime_two_digit_year_uses_rfc5280_window(self):
        # RFC 5280: YY 50-99 -> 19xx, YY 00-49 -> 20xx. Python's %y maps
        # 00-68 -> 20xx, contradicting the RFC for 50-68; the decoder must
        # apply the RFC rule, not Python's.
        assert _read_time(b"550101000000Z", 0x17) == "1955-01-01 00:00:00 UTC"
        assert _read_time(b"990101000000Z", 0x17) == "1999-01-01 00:00:00 UTC"
        assert _read_time(b"490101000000Z", 0x17) == "2049-01-01 00:00:00 UTC"
        assert _read_time(b"260101000000Z", 0x17) == "2026-01-01 00:00:00 UTC"

    def test_generalized_time_four_digit_year(self):
        assert _read_time(b"20260101120000Z", 0x18) == "2026-01-01 12:00:00 UTC"

    def test_unparseable_time_falls_back_to_text(self):
        assert _read_time(b"not-a-time", 0x17) == "not-a-time"

