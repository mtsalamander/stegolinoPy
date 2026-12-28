"""Fuzz tests for every parser that accepts untrusted input.
Last updated: 2026-12-28 22:10

What it is for:
    Phase 11 of the enhancement plan: prove that the analysis stack fails
    safely on arbitrary garbage. Every parser either returns a result or
    raises only its documented exception type (SnmpError, ValueError,
    ScanPolicyError) — never an incidental IndexError/TypeError/struct.error.
    The fuzz corpus is deterministic (seeded RNG), so CI is reproducible;
    set STEGOLINOPYPY_FUZZ_SEED to explore different corpora locally.

Flow:
    1. Random bytes of random length are fed to every byte-level parser.
    2. Valid synthetic packets are truncated at every prefix and mutated
       (bit flips, splices, insertions) and re-fed to the same parsers.
    3. Random text/JSON/host/port strings are fed to the importer, the
       target parser and the NVD text helpers.
    4. A valid multi-protocol libpcap capture is truncated at every prefix
       and mutated, and re-fed to read_pcap() (ValueError-only contract).
    5. A few structural properties (TLV chain termination, entropy range)
       are checked alongside the no-crash contract.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import json
import os
import random
import struct

import pytest

from stegolinopy.analysis import packets, protocols
from stegolinopy.analysis import parser as frame_parser
from stegolinopy.analysis.certs import cert_facts
from stegolinopy.analysis.dns import parse_dns
from stegolinopy.analysis.pcapreader import PcapFile, read_pcap
from stegolinopy.analysis.snmp import SnmpError, decode_integer, decode_oid, decode_tag_length
from stegolinopy.core.models import Finding, Target
from stegolinopy.engine.restriction import ScanPolicyError
from stegolinopy.engine.targets import parse_targets
from stegolinopy.importer import findings_from_json
from stegolinopy.output import findings_to_pcap

SEED = int(os.environ.get("STEGOLINOPYPY_FUZZ_SEED", "20261226"))
ROUNDS = 120  # random inputs per parser
MUTANTS_PER_PACKET = 40


def _rng(salt: int = 0) -> random.Random:
    """Independent RNG per test area so failures stay reproducible."""
    return random.Random(SEED + salt)


def _rand_bytes(rng: random.Random, max_len: int = 600) -> bytes:
    return rng.randbytes(rng.randint(0, max_len))


def _assert_safe(fn, *args, allowed: tuple[type[BaseException], ...] = (), **kwargs) -> object:
    """Call fn and require that it raises nothing outside `allowed`."""
    try:
        return fn(*args, **kwargs)
    except allowed:
        return None
    except Exception as exc:  # the whole point: nothing incidental may escape
        raise AssertionError(f"{getattr(fn, '__name__', fn)} raised {type(exc).__name__}: {exc}") from exc


# ---------------------------------------------------------------------------
# Valid synthetic packets used as mutation/truncation seeds
# ---------------------------------------------------------------------------


def _ipv4(src: str = "10.0.0.1", dst: str = "10.0.0.2", protocol: int = 6, payload: bytes = b"") -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0x00,
        20 + len(payload),
        0x1234,
        0x0000,
        64,
        protocol,
        0x0000,
        ipaddress.ip_address(src).packed,
        ipaddress.ip_address(dst).packed,
    )
    return header + payload


def _ipv6(src: str = "fd00::1", dst: str = "fd00::2", next_header: int = 59, payload: bytes = b"") -> bytes:
    header = struct.pack("!B3sHBB", 0x60, b"\x00\x00\x00", len(payload), next_header, 64)
    return header + ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + payload


def _tcp_payload() -> bytes:
    """A TCP segment: 20-byte header, options, some payload."""
    header = struct.pack("!HHIIBBHHH", 12345, 80, 1000, 2000, 0x50, 0x18, 64240, 0, 0)
    options = struct.pack("!BB", 2, 4) + struct.pack("!I", 0x020405b4)  # MSS
    return header + options + b"GET / HTTP/1.1\r\nHost: fuzz\r\n\r\n"


def _dns_query() -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"\x04example\x03com\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return header + question


def _tls_record() -> bytes:
    """A TLS record carrying a minimal ClientHello body."""
    body = b"\x03\x03" + bytes(32) + b"\x00"  # legacy_version, random, session_id_len=0
    body += struct.pack("!H", 2) + b"\x00\x2f"  # one cipher suite
    body += b"\x01\x00"  # compression: none
    body += struct.pack("!H", 0)  # no extensions
    record = b"\x16\x03\x01" + struct.pack("!H", len(body)) + body
    return record


def _ssh_kexinit() -> bytes:
    cookie = bytes(range(16))
    name_list = b"\x00\x00\x00\x04ssh-rsa\x00\x00\x00\x00"
    return bytes([20]) + cookie + name_list * 10 + b"\x00\x00\x00\x00\x00"


def _ntp_packet() -> bytes:
    header = struct.pack("!BBbb", 0x23, 3, 0, -20)  # LI/VN/Mode, stratum, poll, precision
    rest = bytes(44)
    return header + rest


def _http2_preface() -> bytes:
    frame = struct.pack("!IBB", 0x000000 << 8, 0x04, 0x00) + b"\x00\x00\x00\x00"
    return b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame


def _websocket_frame() -> bytes:
    # FIN+text opcode, masked client frame
    mask = b"\x01\x02\x03\x04"
    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(b"hello"))
    return b"\x81\x82" + mask + payload


def _quic_initial() -> bytes:
    # long header, fixed bit set, Initial type, non-zero version
    first = 0xC0 | 0x00
    version = struct.pack("!I", 0x00000001)
    return bytes([first]) + version + bytes(20)


def _valid_pcap_bytes() -> bytes:
    """A small multi-protocol classic libpcap file, used as a fuzz seed."""
    findings = [
        Finding(module="tlsprobe", target=Target(host="10.0.0.1", port=443), severity="info",
                summary="seed", data={}, capture=b"C" * 35, frames=[("c2s", 35)]),
        Finding(module="dnsprobe", target=Target(host="10.0.0.2"), severity="info",
                summary="seed", data={}, capture=_dns_query(), frames=[]),
        Finding(module="icmp", target=Target(host="10.0.0.3"), severity="info",
                summary="seed", data={}, capture=_ipv4(protocol=1, payload=b"\x08\x00" + bytes(6)), frames=[]),
    ]
    return findings_to_pcap(findings, base_time=0)


VALID_PACKETS: list[tuple[str, bytes]] = [
    ("ipv4-tcp", _ipv4(payload=_tcp_payload())),
    ("ipv4-udp-dns", _ipv4(protocol=17, payload=_dns_query())),
    ("ipv4-icmp", _ipv4(protocol=1, payload=b"\x08\x00\xf3\xbf\x00\x01\x02\x03" + bytes(56))),
    ("ipv6-tcp", _ipv6(next_header=6, payload=_tcp_payload())),
    ("tls-record", _tls_record()),
    ("ssh-kexinit", _ssh_kexinit()),
    ("ntp", _ntp_packet()),
    ("http2", _http2_preface()),
    ("websocket", _websocket_frame()),
    ("quic", _quic_initial()),
]

# Every byte-level parser that documents "never raises on malformed input".
NEVER_RAISES_PARSERS = [
    packets.parse_ipv4_header,
    packets.parse_ipv6_header,
    packets.parse_tcp_segment,
    packets.parse_udp_datagram,
    packets.parse_icmp,
    packets.parse_packets,
    packets.parse_packets_v6,
    parse_dns,
    frame_parser.parse_bytes,
    protocols.parse_tls_fingerprint,
    protocols.parse_ssh_kexinit,
    protocols.parse_http2_frames,
    protocols.parse_websocket_handshake,
    protocols.parse_quic_initial,
    protocols.parse_ntp,
    protocols.ja3_fingerprint,
    protocols.ja4_fingerprint,
    protocols.payload_entropy,
    protocols.classify_entropy,
    cert_facts,
]


# ---------------------------------------------------------------------------
# Random bytes
# ---------------------------------------------------------------------------


PARSER_CASES = list(enumerate(NEVER_RAISES_PARSERS))
PARSER_IDS = [fn.__name__ for fn in NEVER_RAISES_PARSERS]


@pytest.mark.parametrize("index,parser_fn", PARSER_CASES, ids=PARSER_IDS)
def test_random_bytes_never_crash(index: int, parser_fn) -> None:
    """Arbitrary garbage must not produce incidental exceptions."""
    rng = _rng(salt=index)
    for _ in range(ROUNDS):
        _assert_safe(parser_fn, _rand_bytes(rng))


def test_random_bytes_never_crash_bytes_parsers_hexdump() -> None:
    """hexdump accepts any width >= 1 and any payload."""
    rng = _rng(salt=7)
    for _ in range(ROUNDS):
        data = _rand_bytes(rng, max_len=200)
        width = rng.randint(1, 64)
        text = _assert_safe(frame_parser.hexdump, data, width)
        assert isinstance(text, str)


def test_random_bytes_never_crash_parse_frames() -> None:
    """parse_frames tolerates arbitrary direction labels and sizes."""
    rng = _rng(salt=8)
    directions = ["c2s", "s2c", "", "weird", "C2S"]
    for _ in range(ROUNDS):
        frames = [(rng.choice(directions), rng.randint(-5, 10_000)) for _ in range(rng.randint(0, 20))]
        layer = _assert_safe(frame_parser.parse_frames, frames)
        assert layer.name == "TCP Frames"


# ---------------------------------------------------------------------------
# Truncation and mutation of valid packets
# ---------------------------------------------------------------------------


def _mutate(rng: random.Random, data: bytes) -> bytes:
    """Randomly flip bytes, truncate, splice or extend a packet."""
    if not data:
        return data
    buf = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        action = rng.random()
        if action < 0.4 and buf:
            pos = rng.randrange(len(buf))
            buf[pos] = rng.randrange(256)
        elif action < 0.6 and len(buf) > 1:
            del buf[rng.randrange(len(buf)) :]
        elif action < 0.8 and buf:
            buf.insert(rng.randrange(len(buf) + 1), rng.randrange(256))
        elif buf:
            buf[rng.randrange(len(buf)) : rng.randrange(len(buf) + 1)] = b""
    return bytes(buf)


PACKET_CASES = [(i, n, p) for i, (n, p) in enumerate(VALID_PACKETS)]
PACKET_IDS = [n for n, _ in VALID_PACKETS]


@pytest.mark.parametrize("index,name,packet", PACKET_CASES, ids=PACKET_IDS)
def test_truncated_prefixes_never_crash(index: int, name: str, packet: bytes) -> None:
    """Every truncation of a valid packet must parse safely."""
    for end in range(len(packet) + 1):
        prefix = packet[:end]
        for parser_fn in NEVER_RAISES_PARSERS:
            _assert_safe(parser_fn, prefix)


@pytest.mark.parametrize("index,name,packet", PACKET_CASES, ids=PACKET_IDS)
def test_mutated_packets_never_crash(index: int, name: str, packet: bytes) -> None:
    """Bit flips, splices and insertions must not produce incidental exceptions."""
    rng = _rng(salt=100 + index)
    others = [p for _, p in VALID_PACKETS]
    for _ in range(MUTANTS_PER_PACKET):
        mutant = _mutate(rng, packet)
        if rng.random() < 0.3:  # splice with another valid packet
            mutant = mutant + _mutate(rng, rng.choice(others))
        for parser_fn in NEVER_RAISES_PARSERS:
            _assert_safe(parser_fn, mutant)


# ---------------------------------------------------------------------------
# SNMP BER decoding
# ---------------------------------------------------------------------------


def test_snmp_tlv_chain_terminates() -> None:
    """Chained TLV decoding always advances and terminates (or raises SnmpError)."""
    rng = _rng(salt=11)
    for _ in range(ROUNDS):
        data = _rand_bytes(rng, max_len=200)
        pos = 0
        steps = 0
        while pos < len(data) and steps <= len(data):
            try:
                _tag, _value, pos = decode_tag_length(data, pos)
            except SnmpError:
                break
            assert pos > 0, "each TLV step must make progress"
            steps += 1
        assert steps <= len(data)


def test_snmp_helpers_never_crash() -> None:
    """decode_oid/decode_integer accept arbitrary bytes."""
    rng = _rng(salt=12)
    for _ in range(ROUNDS):
        data = _rand_bytes(rng, max_len=64)
        assert isinstance(_assert_safe(decode_oid, data), str)
        assert isinstance(_assert_safe(decode_integer, data), int)


# ---------------------------------------------------------------------------
# Text-level parsers: importer, targets, NVD helpers
# ---------------------------------------------------------------------------


def _random_text(rng: random.Random) -> str:
    alphabet = "abcXYZ019 \t.:\"'{}[]-,/\n\x00\xff"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))


def _random_json_value(rng: random.Random, depth: int = 0) -> object:
    kinds = ["str", "int", "float", "bool", "none"]
    if depth < 3:
        kinds += ["list", "dict"]
    kind = rng.choice(kinds)
    if kind == "str":
        return _random_text(rng)
    if kind == "int":
        return rng.randint(-(2**63), 2**63)
    if kind == "float":
        return rng.uniform(-1e6, 1e6)
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "none":
        return None
    if kind == "list":
        return [_random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {_random_text(rng): _random_json_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def test_importer_rejects_garbage_with_value_error_only() -> None:
    """findings_from_json raises ValueError — never anything else."""
    rng = _rng(salt=21)
    for _ in range(ROUNDS):
        mode = rng.random()
        if mode < 0.4:
            text = _random_text(rng)
        elif mode < 0.7:
            text = json.dumps(_random_json_value(rng))
        else:
            text = json.dumps([_random_json_value(rng) for _ in range(rng.randint(0, 3))])
        try:
            result = findings_from_json(text)
        except ValueError:
            continue
        assert isinstance(result, list)
        assert all(isinstance(f, Finding) for f in result)


def test_parse_targets_accepts_garbage_with_documented_errors_only() -> None:
    """parse_targets raises ValueError (bad specs) or ScanPolicyError (blocked).

    Only small CIDRs are used as fuzz input on purpose: parse_targets expands
    a CIDR block into one Target per host by design, so a /8 or /0 input would
    legitimately try to materialise billions of targets (resource exhaustion is
    out of scope for this exception-contract fuzz test).
    """
    rng = _rng(salt=22)
    host_parts = [
        "10.0.0.1",
        "192.168.1.0/30",
        "10.99.0.0/31",
        "8.8.8.8",
        "example.com",
        "::1",
        "fd00::/126",
        "",
        " ",
        "-",
        ":::",
        "256.256.256.256",
        "10.0.0.1-10.0.0.4",
        "192.168.0.1-::1",
    ]
    port_parts = ["22", "80,443", "1-64", "0", "65535", "65536", "-1", "abc", "", "1-2-3", "99999999999999"]
    for _ in range(ROUNDS):
        spec = rng.choice(host_parts)
        ports = [rng.choice(port_parts) for _ in range(rng.randint(0, 2))]
        try:
            targets = parse_targets(spec, ports or None)
        except (ValueError, ScanPolicyError):
            continue
        assert isinstance(targets, list)
        assert len(targets) <= 4096
        for target in targets:
            assert target.host


def test_nvd_text_helpers_never_crash() -> None:
    """Banner/service parsing is pure text handling and must not raise."""
    from stegolinopy.analysis.nvd import (
        cpe_match_string,
        product_from_service,
        product_from_text,
        severity_to_finding_severity,
        version_from_banner,
    )

    rng = _rng(salt=23)
    for _ in range(ROUNDS):
        text = _random_text(rng)
        _assert_safe(product_from_service, text)
        _assert_safe(product_from_text, text)
        _assert_safe(version_from_banner, text)
        assert _assert_safe(severity_to_finding_severity, text, None) in ("high", "medium", "low", "info")
        pair = _assert_safe(product_from_service, text)
        if pair is not None:
            vendor, product = pair
            assert isinstance(_assert_safe(cpe_match_string, vendor, product, None), str)


# ---------------------------------------------------------------------------
# PCAP reader: documented ValueError-only exception contract
# ---------------------------------------------------------------------------


def test_read_pcap_rejects_garbage_with_value_error_only() -> None:
    """read_pcap raises ValueError — never anything else."""
    rng = _rng(salt=24)
    for _ in range(ROUNDS):
        try:
            parsed = read_pcap(_rand_bytes(rng, max_len=600))
        except ValueError:
            continue
        assert isinstance(parsed, PcapFile)


def test_read_pcap_truncated_prefixes_are_safe() -> None:
    """Every truncation of a valid capture parses or raises ValueError."""
    data = _valid_pcap_bytes()
    for end in range(len(data) + 1):
        try:
            parsed = read_pcap(data[:end])
        except ValueError:
            continue
        assert isinstance(parsed, PcapFile)


def test_read_pcap_mutated_files_are_safe() -> None:
    """Bit flips, splices and insertions must not produce incidental exceptions."""
    rng = _rng(salt=25)
    data = _valid_pcap_bytes()
    for _ in range(MUTANTS_PER_PACKET):
        try:
            parsed = read_pcap(_mutate(rng, data))
        except ValueError:
            continue
        assert isinstance(parsed, PcapFile)


# ---------------------------------------------------------------------------
# Meta: determinism
# ---------------------------------------------------------------------------


def test_fuzz_corpus_is_deterministic() -> None:
    """The seeded RNG makes every run reproducible (same seed, same bytes)."""
    first = _rng(salt=99).randbytes(64)
    second = _rng(salt=99).randbytes(64)
    assert first == second
    if os.environ.get("STEGOLINOPYPY_FUZZ_SEED") is None:
        assert SEED == 20261226
