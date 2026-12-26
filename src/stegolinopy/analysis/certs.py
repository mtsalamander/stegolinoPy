"""X.509 certificate (DER) field decoding.
Last updated: 2026-12-25 22:09

What it is for:
    Minimal, dependency-free reader for the fields a network analyst cares
    about in a TLS certificate: version, serial, signature algorithm,
    issuer/subject DN, validity period, SPKI algorithm, and key size.
    Used by parser.py when a TLS Certificate handshake message (type 11) is
    decoded, so the GUI can show the chain without any crypto library.
    cert_facts() projects the same DER into a machine-readable CertFacts
    record (datetimes, key bits, SAN names) that tlsprobe turns into
    severity-rated findings — decoding stays here, severity policy lives in
    the probe.

Flow:
    parse_certificate_chain(body) consumes the TLS Certificate body
    (3-byte total length + list of 3-byte-length-prefixed DER certs);
    _parse_cert(der) walks the ASN.1 DER structure with _read_tlv() and
    extracts the named fields. cert_facts(der) walks the same TBS structure
    into CertFacts. Unknown OIDs are shown as dotted decimals.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import datetime
import socket
from dataclasses import dataclass, field

from .parser import Field, Layer

OID_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.6.1.5.5.7.3.1": "id-kp-serverAuth",
    "1.3.6.1.5.5.7.3.2": "id-kp-clientAuth",
    "1.3.6.1.5.5.7.3.3": "id-kp-codeSigning",
    "2.5.4.3": "commonName",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
}

EXTENSION_NAMES = {
    "2.5.29.15": "keyUsage",
    "2.5.29.17": "subjectAlternativeName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.31": "cRLDistributionPoints",
    "2.5.29.32": "certificatePolicies",
    "2.5.29.35": "authorityKeyIdentifier",
    "2.5.29.37": "extKeyUsage",
    "2.5.29.54": "inhibitAnyPolicy",
    "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.4.1.11129.2.4.2": "Certificate Transparency SCT list",
}


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one DER TLV at `offset`. Returns (tag, value, next_offset)."""
    if offset >= len(data):
        raise ValueError("truncated TLV")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated length")
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80 == 0:
        length = length_byte
    else:
        count = length_byte & 0x7F
        if count > 4 or offset + count > len(data):
            raise ValueError("unsupported long-form length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("value extends past end of data")
    return tag, data[offset:end], end


def _read_oid(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    parts = [str(first // 40), str(first % 40)]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            parts.append(str(current))
            current = 0
    return ".".join(parts)


def _read_int(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True)


def _decode_time(value: bytes, tag: int) -> datetime.datetime | None:
    """Parse an ASN.1 time (UTCTime/GeneralizedTime) into an aware UTC datetime.

    Returns None for anything that does not parse; callers decide how to
    present the failure (the display path falls back to the raw text).
    """
    text = value.decode("ascii", errors="replace")
    try:
        if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
            moment = datetime.datetime.strptime(text, "%y%m%d%H%M%SZ")
            # RFC 5280 sliding window: YY 50-99 -> 19xx, YY 00-49 -> 20xx.
            # Python's %y maps 00-68 -> 20xx and 69-99 -> 19xx, which
            # contradicts the RFC for 50-68; apply the rule explicitly.
            yy = moment.year % 100
            expected = 1900 + yy if yy >= 50 else 2000 + yy
            if moment.year != expected:
                moment = moment.replace(year=expected)
        elif tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSSZ
            moment = datetime.datetime.strptime(text, "%Y%m%d%H%M%SZ")
        else:
            return None
    except ValueError:
        return None
    return moment.replace(tzinfo=datetime.timezone.utc)


def _read_time(value: bytes, tag: int) -> str:
    text = value.decode("ascii", errors="replace")
    moment = _decode_time(value, tag)
    if moment is not None:
        return f"{moment:%Y-%m-%d %H:%M:%S} UTC"
    return text


def _decode_dn(value: bytes) -> list[tuple[str, str]]:
    """Decode an X.509 Name: the DER bytes are already the inner SEQUENCE content."""
    entries: list[tuple[str, str]] = []
    outer = value
    pos = 0
    while pos < len(outer):
        try:
            _set_tag, rdn_set, pos = _read_tlv(outer, pos)
        except ValueError:
            break
        rdn_pos = 0
        while rdn_pos < len(rdn_set):
            try:
                _seq_tag, atv, rdn_pos = _read_tlv(rdn_set, rdn_pos)
            except ValueError:
                break
            try:
                _oid_tag, oid_bytes, body_pos = _read_tlv(atv, 0)
                value_tag, value_bytes, _end = _read_tlv(atv, body_pos)
            except ValueError:
                continue
            oid = _read_oid(oid_bytes)
            name = OID_NAMES.get(oid, oid)
            try:
                text = value_bytes.decode("utf-8", errors="replace")
            except Exception:
                text = value_bytes.hex()
            entries.append((name, text))
    return entries


def _decode_algorithm(value: bytes) -> str:
    """Decode an AlgorithmIdentifier into a friendly name.

    `value` may be the AlgorithmIdentifier SEQUENCE itself or its content
    ([OID][optional params]); both forms are unwrapped to the first OID.
    """
    try:
        _tag, first, _next = _read_tlv(value, 0)
        if _tag == 0x30:  # value is the SEQUENCE itself; read its OID
            _oid_tag, oid_bytes, _next = _read_tlv(first, 0)
        else:
            oid_bytes = first
    except ValueError:
        return "(malformed)"
    oid = _read_oid(oid_bytes)
    return OID_NAMES.get(oid, oid)


def _spki_bits(spki: bytes) -> bytes:
    """Extract the public key bytes from an SPKI structure.

    `spki` is the SubjectPublicKeyInfo SEQUENCE *value*:
    [AlgorithmIdentifier][BIT STRING]. The BIT STRING value carries the key
    material (first byte = unused-bit count): for RSA the DER RSAPublicKey
    SEQUENCE, for EC an OCTET STRING holding the compressed point.
    """
    try:
        _alg_tag, _alg_content, body_pos = _read_tlv(spki, 0)
        _bits_tag, bitstring, _end = _read_tlv(spki, body_pos)
    except ValueError:
        return b""
    if _bits_tag != 0x03 or not bitstring:
        return b""
    return bitstring[1:]


def is_rsa_algorithm(alg: str) -> bool:
    """True for the RSA key/signature algorithm names ("rsaEncryption",
    "*WithRSAEncryption"). Shared by the display path and the probe's
    severity policy so both judge the same certificates the same way."""
    return alg == "rsaEncryption" or alg.endswith("WithRSAEncryption")


def _key_material_bits(alg: str, key_bytes: bytes) -> int | None:
    """Size of the key material behind an SPKI algorithm, in bits.

    RSA: the modulus length; EC: the compressed-point length (note: that is
    not the curve's security level — a P-256 point is 33 bytes yet offers
    ~128-bit security, so EC keys are never judged weak by bit count alone).
    None when the structure does not decode.
    """
    if is_rsa_algorithm(alg):
        try:
            _seq_tag, seq, _pos = _read_tlv(key_bytes, 0)
            _int_tag, n_bytes, _end = _read_tlv(seq, 0)
            return len(n_bytes.lstrip(b"\x00") or b"\x00") * 8
        except ValueError:
            return None
    if alg == "id-ecPublicKey":
        try:
            _oct_tag, point, _pos = _read_tlv(key_bytes, 0)
            return len(point) * 8
        except ValueError:
            return None
    return None


def _describe_key(alg: str, key_bytes: bytes) -> str:
    """Describe the public key behind an SPKI algorithm.

    `key_bytes` is the key material from the SPKI BIT STRING: for RSA the
    DER RSAPublicKey SEQUENCE content (first INTEGER is the modulus); for EC
    an OCTET STRING holding the compressed point.
    """
    if is_rsa_algorithm(alg):
        bits = _key_material_bits(alg, key_bytes)
        return f"RSA {bits} bits" if bits is not None else "RSA (undecodable)"
    if alg == "id-ecPublicKey":
        bits = _key_material_bits(alg, key_bytes)
        return f"EC key ({bits} bits)" if bits is not None else "EC key (undecodable)"
    return alg or "(unknown)"


def _parse_cert(der: bytes) -> Layer:
    """Decode an X.509 Certificate structure from DER bytes."""
    layer = Layer(name="X.509 Certificate")
    try:
        _cert_tag, cert, _next = _read_tlv(der, 0)
    except ValueError:
        layer.fields.append(Field("Error", "malformed DER (no outer SEQUENCE)"))
        return layer

    try:
        _tbs_tag, tbs, _next = _read_tlv(cert, 0)
    except ValueError:
        layer.fields.append(Field("Error", "malformed DER (no TBSCertificate)"))
        return layer

    pos = 0
    version = 0
    try:
        _tag, value, pos = _read_tlv(tbs, pos)
        if _tag == 0xA0:  # [0] EXPLICIT version: INTEGER wrapper
            _inner_tag, inner, _next = _read_tlv(value, 0)
            version = inner[0] + 1 if inner else 0
    except ValueError:
        layer.fields.append(Field("Error", "malformed DER version"))
        return layer

    try:
        _tag, serial_bytes, pos = _read_tlv(tbs, pos)
        serial = _read_int(serial_bytes)
    except ValueError:
        serial = 0
    layer.fields.append(Field("Version", f"v{version}"))
    layer.fields.append(Field("Serial Number", str(serial)))

    try:
        _tag, sig_alg, pos = _read_tlv(tbs, pos)
        layer.fields.append(Field("Signature Algorithm", _decode_algorithm(sig_alg)))
    except ValueError:
        pass

    try:
        _tag, issuer_dn, pos = _read_tlv(tbs, pos)
        entries = _decode_dn(issuer_dn)
        layer.fields.append(Field("Issuer", ", ".join(f"{n}={v}" for n, v in entries) or "(empty)"))
    except ValueError:
        pass

    try:
        _tag, validity, pos = _read_tlv(tbs, pos)
        _not_before_tag, not_before, _vpos = _read_tlv(validity, 0)
        _not_after_tag, not_after, _vend = _read_tlv(validity, _vpos)
        layer.fields.append(Field("Not Before", _read_time(not_before, _not_before_tag)))
        layer.fields.append(Field("Not After", _read_time(not_after, _not_after_tag)))
    except ValueError:
        pass

    try:
        _tag, subject_dn, pos = _read_tlv(tbs, pos)
        entries = _decode_dn(subject_dn)
        layer.fields.append(Field("Subject", ", ".join(f"{n}={v}" for n, v in entries) or "(empty)"))
    except ValueError:
        pass

    try:
        _tag, spki, pos = _read_tlv(tbs, pos)
        alg = _decode_algorithm(spki)
        layer.fields.append(Field("Public Key Algorithm", alg))
        key_bytes = _spki_bits(spki)
        if key_bytes:
            layer.fields.append(Field("Public Key", _describe_key(alg, key_bytes)))
    except ValueError:
        pass

    extensions: list[tuple[str, str]] = []
    try:
        while pos < len(tbs):
            _tag, ext, pos = _read_tlv(tbs, pos)
            if _tag != 0xA3:  # [3] EXPLICIT extensions
                continue
            _seq_tag, ext_seq, _next = _read_tlv(ext, 0)
            epos = 0
            while epos < len(ext_seq):
                try:
                    _seq_tag, ext_seq_inner, epos = _read_tlv(ext_seq, epos)
                except ValueError:
                    break
                try:
                    _oid_tag, oid_bytes, _next = _read_tlv(ext_seq_inner, 0)
                except ValueError:
                    break
                oid = _read_oid(oid_bytes)
                name = EXTENSION_NAMES.get(oid, OID_NAMES.get(oid, oid))
                extensions.append((name, oid))
    except ValueError:
        pass
    if extensions:
        layer.fields.append(Field("Extensions", ", ".join(f"{n} ({o})" for n, o in extensions)))
    return layer


def _decode_general_names(data: bytes) -> tuple[list[str], list[str]]:
    """Decode a subjectAltName GeneralNames structure: (dns names, ip addresses).

    Only the two name forms hostname policy needs are decoded — dNSName [2]
    (IA5String) and iPAddress [7] (4- or 16-byte OCTET STRING); other
    GeneralName forms (email, URI, ...) are ignored.
    """
    dns: list[str] = []
    ips: list[str] = []
    try:
        _seq_tag, names, _end = _read_tlv(data, 0)
    except ValueError:
        return dns, ips
    if _seq_tag != 0x30:
        return dns, ips
    pos = 0
    while pos < len(names):
        try:
            tag, value, pos = _read_tlv(names, pos)
        except ValueError:
            break
        if tag == 0x82:  # dNSName [2] IA5String
            dns.append(value.decode("ascii", errors="replace"))
        elif tag == 0x87:  # iPAddress [7] OCTET STRING
            family = (
                socket.AF_INET
                if len(value) == 4
                else socket.AF_INET6
                if len(value) == 16
                else 0
            )
            if family:
                ips.append(socket.inet_ntop(family, value))
    return dns, ips


@dataclass(frozen=True, slots=True)
class CertFacts:
    """Machine-readable view of one X.509 certificate (no severity policy).

    Every field is best-effort: undecodable pieces keep their zero value, so
    a malformed certificate degrades gracefully instead of raising. The
    severity policy that turns these facts into findings lives in the probe
    (modules/tlsprobe.py), not here — decoding stays in the analysis layer.
    """

    version: int = 0
    serial: int = 0
    signature_algorithm: str = ""
    issuer: list[tuple[str, str]] = field(default_factory=list)
    subject: list[tuple[str, str]] = field(default_factory=list)
    not_before: datetime.datetime | None = None
    not_after: datetime.datetime | None = None
    spki_algorithm: str = ""
    key_bits: int | None = None
    san_dns: list[str] = field(default_factory=list)
    san_ips: list[str] = field(default_factory=list)


def cert_facts(der: bytes) -> CertFacts | None:
    """Decode one DER certificate into machine-readable facts.

    Returns None when the outer structure cannot be read at all; individual
    fields degrade gracefully (never raises on malformed input).
    """
    version = 0
    serial = 0
    signature_algorithm = ""
    issuer: list[tuple[str, str]] = []
    subject: list[tuple[str, str]] = []
    not_before: datetime.datetime | None = None
    not_after: datetime.datetime | None = None
    spki_algorithm = ""
    key_bits: int | None = None
    san_dns: list[str] = []
    san_ips: list[str] = []

    try:
        _cert_tag, cert, _next = _read_tlv(der, 0)
    except ValueError:
        return None
    try:
        _tbs_tag, tbs, _next = _read_tlv(cert, 0)
    except ValueError:
        return None

    pos = 0
    try:
        _tag, value, pos = _read_tlv(tbs, pos)
        if _tag == 0xA0:  # [0] EXPLICIT version: INTEGER wrapper
            _inner_tag, inner, _next = _read_tlv(value, 0)
            version = inner[0] + 1 if inner else 0
    except ValueError:
        pass
    try:
        _tag, serial_bytes, pos = _read_tlv(tbs, pos)
        serial = _read_int(serial_bytes)
    except ValueError:
        pass
    try:
        _tag, sig_alg, pos = _read_tlv(tbs, pos)
        signature_algorithm = _decode_algorithm(sig_alg)
    except ValueError:
        pass
    try:
        _tag, issuer_dn, pos = _read_tlv(tbs, pos)
        issuer = _decode_dn(issuer_dn)
    except ValueError:
        pass
    try:
        _tag, validity, pos = _read_tlv(tbs, pos)
        _nb_tag, not_before_raw, _vpos = _read_tlv(validity, 0)
        _na_tag, not_after_raw, _vend = _read_tlv(validity, _vpos)
        not_before = _decode_time(not_before_raw, _nb_tag)
        not_after = _decode_time(not_after_raw, _na_tag)
    except ValueError:
        pass
    try:
        _tag, subject_dn, pos = _read_tlv(tbs, pos)
        subject = _decode_dn(subject_dn)
    except ValueError:
        pass
    try:
        _tag, spki, pos = _read_tlv(tbs, pos)
        spki_algorithm = _decode_algorithm(spki)
        key_bytes = _spki_bits(spki)
        if key_bytes:
            key_bits = _key_material_bits(spki_algorithm, key_bytes)
    except ValueError:
        pass

    # Extensions: [3] EXPLICIT -> SEQUENCE OF Extension; pull the SAN value.
    try:
        while pos < len(tbs):
            _tag, ext, pos = _read_tlv(tbs, pos)
            if _tag != 0xA3:  # [3] EXPLICIT extensions
                continue
            _seq_tag, ext_seq, _next = _read_tlv(ext, 0)
            epos = 0
            while epos < len(ext_seq):
                try:
                    _seq_tag, ext_inner, epos = _read_tlv(ext_seq, epos)
                except ValueError:
                    break
                try:
                    _oid_tag, oid_bytes, body_pos = _read_tlv(ext_inner, 0)
                except ValueError:
                    continue
                if _read_oid(oid_bytes) != "2.5.29.17":
                    continue
                # Extension ::= SEQUENCE { OID, BOOLEAN critical?, OCTET STRING }
                try:
                    _vtag, value, body_pos = _read_tlv(ext_inner, body_pos)
                    if _vtag == 0x01:  # critical BOOLEAN
                        _vtag, value, body_pos = _read_tlv(ext_inner, body_pos)
                    if _vtag == 0x04:
                        san_dns, san_ips = _decode_general_names(value)
                except ValueError:
                    pass
    except ValueError:
        pass

    return CertFacts(
        version=version,
        serial=serial,
        signature_algorithm=signature_algorithm,
        issuer=issuer,
        subject=subject,
        not_before=not_before,
        not_after=not_after,
        spki_algorithm=spki_algorithm,
        key_bits=key_bits,
        san_dns=san_dns,
        san_ips=san_ips,
    )


def parse_certificate_chain(body: bytes) -> Layer:
    """Parse a TLS Certificate handshake body into one layer per certificate."""
    root = Layer(name="Certificate Chain")
    if len(body) < 3:
        root.fields.append(Field("Error", "message too short for certificate list"))
        return root
    total = int.from_bytes(body[:3], "big")
    pos = 3
    end = min(len(body), 3 + total)
    index = 0
    while pos + 3 <= end:
        cert_len = int.from_bytes(body[pos : pos + 3], "big")
        pos += 3
        if pos + cert_len > end:
            cert_len = end - pos
        if cert_len <= 0:
            break
        der = body[pos : pos + cert_len]
        pos += cert_len
        cert_layer = _parse_cert(der)
        cert_layer.name = f"Certificate {index}"
        root.children.append(cert_layer)
        index += 1
    root.fields.append(Field("Certificate Count", str(index)))
    return root
