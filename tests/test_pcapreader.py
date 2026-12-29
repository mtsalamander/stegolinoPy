"""Tests for the classic-libpcap reader (analysis/pcapreader.py).
Last updated: 2026-12-29 16:58

What it is for:
    Round-trips the writer's output (output/pcap.py) through read_pcap(),
    pins the conversation/reassembly semantics (canonical keys, anchored
    placement, budget-bounded zero-filled gaps), and proves the documented
    ValueError contract on malformed input (bad magic, nanosecond/pcap-ng
    signatures, truncated records, unsupported version/linktype).

Flow:
    Synthetic findings are serialised with findings_to_pcap() and read back;
    hand-built files (little/big endian, truncated, corrupt) exercise the
    error paths. A seeded fuzz loop checks that read_pcap() raises only
    ValueError on arbitrary garbage and on every prefix of a valid file.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import ipaddress
import random
import struct
import zlib

import pytest

from stegolinopy.analysis.pcapreader import _MAX_ZERO_FILL, PcapFile, read_pcap
from stegolinopy.core.models import Finding, Target
from stegolinopy.output.pcap import findings_to_pcap

_SEED = 20261226


def _finding(
    module: str,
    host: str = "10.0.0.1",
    port: int | None = 22,
    capture: bytes | None = None,
    frames: list[tuple[str, int]] | None = None,
) -> Finding:
    return Finding(
        module=module,
        target=Target(host=host, port=port),
        severity="info",
        summary="test",
        data={},
        capture=capture,
        frames=frames or [],
    )


# ---------------------------------------------------------------------------
# Frame/file builders (hand-rolled, independent of the reader)
# ---------------------------------------------------------------------------


def _eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + struct.pack("!H", ethertype) + payload


def _checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _ipv4(proto: int, src: str, dst: str, payload: bytes, total_len: int | None = None) -> bytes:
    body_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0x00,
        body_len if total_len is None else total_len,
        0,
        0x0000,
        64,
        proto,
        0,
        ipaddress.ip_address(src).packed,
        ipaddress.ip_address(dst).packed,
    )
    checksum = _checksum16(header)
    return header[:10] + struct.pack("!H", checksum) + header[12:] + payload


def _tcp(src_port: int, dst_port: int, seq: int, payload: bytes, flags: int = 0x18) -> bytes:
    header = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 0x50, flags, 65535, 0, 0)
    return header + payload


def _udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _pcap_file(
    frames: list[bytes],
    endian: str = "<",
    vmaj: int = 2,
    vmin: int = 4,
    snaplen: int = 65535,
    linktype: int = 1,
    magic: bytes | None = None,
) -> bytes:
    """Assemble a classic libpcap file around the given frame bytes."""
    if magic is None:
        magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
    out = bytearray(magic)
    out += struct.pack(endian + "HHiIII", vmaj, vmin, 0, 0, snaplen, linktype)
    for index, frame in enumerate(frames):
        out += struct.pack(endian + "IIII", 1000 + index, index, len(frame), len(frame))
        out += frame
    return bytes(out)


# ---------------------------------------------------------------------------
# Round trips against the writer
# ---------------------------------------------------------------------------


def test_round_trip_tcp_frames_split_and_reassemble() -> None:
    client_port = 40000 + zlib.crc32(b"10.0.0.1") % 10000
    c2s = b"C" * 30
    s2c = b"S" * 17
    finding = _finding("tlsprobe", capture=c2s + s2c, frames=[("c2s", len(c2s)), ("s2c", len(s2c))])
    parsed = read_pcap(findings_to_pcap([finding], base_time=1000.0))

    assert parsed.packet_count == 2
    assert len(parsed.conversations) == 1
    conv = next(iter(parsed.conversations.values()))
    assert conv.proto == 6
    assert conv.packets == 2
    assert conv.payload_bytes == len(c2s) + len(s2c)
    # Canonical endpoint order: "10.0.0.1" sorts before "127.0.0.1".
    assert (conv.a_ip, conv.a_port) == ("10.0.0.1", 22)
    assert (conv.b_ip, conv.b_port) == ("127.0.0.1", client_port)
    assert conv.first_ts == 1000.0
    # Writer seq numbers are 0-based per direction, so reassembly is exact.
    assert parsed.tcp_streams[("127.0.0.1", "10.0.0.1", client_port, 22)] == c2s
    assert parsed.tcp_streams[("10.0.0.1", "127.0.0.1", 22, client_port)] == s2c

    findings = parsed.to_findings()
    assert len(findings) == 1
    assert findings[0].module == "pcap"
    assert findings[0].severity == "info"
    # The finding carries the A->B wire direction (target -> scanner here).
    assert findings[0].capture == s2c


def test_round_trip_udp_default_ports() -> None:
    client_port = 40000 + zlib.crc32(b"example.com") % 10000
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    finding = _finding("dnsprobe", host="example.com", port=None, capture=query)
    parsed = read_pcap(findings_to_pcap([finding], base_time=500.0))

    assert parsed.packet_count == 1
    pkt = parsed.packets[0]
    assert pkt.proto == 17
    # Single s2c chunk: target side is the source of the datagram.
    assert (pkt.src_ip, pkt.dst_ip) == ("0.0.0.0", "127.0.0.1")
    assert (pkt.src_port, pkt.dst_port) == (53, client_port)
    assert pkt.payload == query
    assert parsed.tcp_streams == {}
    conv = next(iter(parsed.conversations.values()))
    assert conv.proto == 17
    assert conv.payload_bytes == len(query)
    findings = parsed.to_findings()
    assert findings[0].capture == query


def test_round_trip_icmp_capture_is_full_ip_packet() -> None:
    data = b"ping!"
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + data  # echo request: type/code/cksum/id/seq
    ip_packet = _ipv4(1, "10.0.0.1", "127.0.0.1", icmp)
    finding = _finding("icmp", capture=ip_packet)
    parsed = read_pcap(findings_to_pcap([finding], base_time=42.0))

    assert parsed.packet_count == 1
    pkt = parsed.packets[0]
    assert pkt.proto == 1
    assert pkt.src_port is None and pkt.dst_port is None
    assert pkt.icmp_type == 8
    assert pkt.icmp_code == 0
    assert pkt.payload == data  # echo id/seq stripped, body kept
    conv = next(iter(parsed.conversations.values()))
    assert (conv.a_port, conv.b_port) == (0, 0)  # ICMP conversations use port 0
    findings = parsed.to_findings()
    assert findings[0].capture == data


def test_round_trip_hostname_target_has_no_capture_packets_without_ip() -> None:
    # A hostname target is written with the unset IP 0.0.0.0; the reader still
    # groups it into a conversation (0.0.0.0 is a valid address here).
    finding = _finding("ftpprobe", host="router.lan", port=21, capture=b"220 ready")
    parsed = read_pcap(findings_to_pcap([finding], base_time=1.0))
    assert parsed.packet_count == 1
    assert len(parsed.conversations) == 1
    conv = next(iter(parsed.conversations.values()))
    assert {conv.a_ip, conv.b_ip} == {"0.0.0.0", "127.0.0.1"}


# ---------------------------------------------------------------------------
# Byte order and global header validation
# ---------------------------------------------------------------------------


def test_big_endian_file_is_read() -> None:
    frame = _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0, b"hi")))
    parsed = read_pcap(_pcap_file([frame], endian=">"))
    assert parsed.version == (2, 4)
    assert parsed.packet_count == 1
    pkt = parsed.packets[0]
    assert (pkt.src_ip, pkt.dst_ip) == ("10.0.0.1", "10.0.0.2")
    assert (pkt.src_port, pkt.dst_port) == (1111, 2222)
    assert pkt.payload == b"hi"


@pytest.mark.parametrize(
    "magic",
    [b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"],  # nanosecond, both byte orders
)
def test_nanosecond_magic_is_rejected(magic: bytes) -> None:
    with pytest.raises(ValueError, match="nanosecond"):
        read_pcap(_pcap_file([], magic=magic))


def test_pcapng_magic_is_rejected() -> None:
    with pytest.raises(ValueError, match="pcap-ng"):
        read_pcap(_pcap_file([], magic=b"\x0a\x0d\x0d\x0a"))


def test_unknown_magic_is_rejected() -> None:
    with pytest.raises(ValueError, match="not a classic libpcap file"):
        read_pcap(_pcap_file([], magic=b"\x00\x00\x00\x00"))


def test_short_file_is_rejected() -> None:
    with pytest.raises(ValueError, match="too short"):
        read_pcap(b"\xd4\xc3\xb2\xa1" + b"\x00" * 15)


def test_unsupported_version_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported libpcap version 1.0"):
        read_pcap(_pcap_file([], vmaj=1, vmin=0))


def test_unsupported_linktype_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported linktype 0"):
        read_pcap(_pcap_file([], linktype=0))


def test_empty_file_yields_empty_capture() -> None:
    parsed = read_pcap(_pcap_file([]))
    assert parsed.packet_count == 0
    assert parsed.conversations == {}
    assert parsed.tcp_streams == {}
    assert parsed.to_findings() == []


# ---------------------------------------------------------------------------
# Truncation and corrupt records
# ---------------------------------------------------------------------------


def test_truncated_record_header_is_rejected() -> None:
    data = _pcap_file([b"\x00" * 40])
    with pytest.raises(ValueError, match="truncated packet record header"):
        read_pcap(data[:30])  # only 6 of the 16 record-header bytes remain


def test_truncated_packet_data_is_rejected() -> None:
    data = _pcap_file([b"\x00" * 40])
    with pytest.raises(ValueError, match=r"truncated packet #0"):
        read_pcap(data[:-20])


def test_snaplen_truncated_record_is_kept() -> None:
    frame = _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0, b"payload" * 10)))
    data = bytearray(_pcap_file([], snaplen=60))
    data += struct.pack("<IIII", 1000, 0, 60, len(frame))  # incl_len < orig_len
    data += frame[:60]
    parsed = read_pcap(bytes(data))
    pkt = parsed.packets[0]
    assert pkt.incl_len == 60
    assert pkt.orig_len == len(frame)
    assert len(pkt.payload) < len(b"payload" * 10)  # truncated, but recorded


def test_truncated_ipv4_header_keeps_raw_bytes() -> None:
    frame = _eth(b"\x45\x00\x00\x14")  # only 4 bytes of IPv4 header
    parsed = read_pcap(_pcap_file([frame]))
    pkt = parsed.packets[0]
    assert pkt.src_ip is None
    assert pkt.proto is None
    assert pkt.payload == frame[14:]


def test_short_ethernet_frame_is_recorded_raw() -> None:
    parsed = read_pcap(_pcap_file([b"\x01\x02\x03"]))
    pkt = parsed.packets[0]
    assert pkt.dst_mac is None
    assert pkt.ethertype is None
    assert pkt.payload == b"\x01\x02\x03"


def test_non_ipv4_ethertype_has_no_ip_fields() -> None:
    frame = _eth(b"\x00" * 28, ethertype=0x0806)  # ARP
    parsed = read_pcap(_pcap_file([frame]))
    pkt = parsed.packets[0]
    assert pkt.ethertype == 0x0806
    assert pkt.src_ip is None
    assert pkt.payload == b"\x00" * 28
    assert parsed.conversations == {}


# ---------------------------------------------------------------------------
# Conversation and reassembly semantics
# ---------------------------------------------------------------------------


def test_tcp_reassembly_fills_gaps_and_overlaps() -> None:
    def seg(seq: int, payload: bytes) -> bytes:
        return _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, seq, payload)))

    frames = [seg(0, b"A" * 10), seg(10, b"B" * 10), seg(5, b"C" * 10)]
    parsed = read_pcap(_pcap_file(frames))
    stream = parsed.tcp_streams[("10.0.0.1", "10.0.0.2", 1111, 2222)]
    # seg A occupies [0:10), C overwrites [5:15), B fills [10:20).
    assert stream == b"A" * 5 + b"C" * 10 + b"B" * 5
    conv = next(iter(parsed.conversations.values()))
    assert conv.packets == 3


def test_tcp_reversal_direction_groups_into_one_conversation() -> None:
    def frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, seq: int, payload: bytes) -> bytes:
        return _eth(_ipv4(6, src_ip, dst_ip, _tcp(src_port, dst_port, seq, payload)))

    # The reverse-direction packet swaps BOTH the IP pair and the ports, so the
    # canonical endpoint ordering merges it into the same conversation.
    parsed = read_pcap(_pcap_file([frame("10.0.0.1", "10.0.0.2", 1111, 2222, 0, b"aa"),
                                    frame("10.0.0.2", "10.0.0.1", 2222, 1111, 0, b"bb")]))
    assert len(parsed.conversations) == 1
    conv = next(iter(parsed.conversations.values()))
    assert conv.packets == 2
    assert conv.payload_bytes == 4
    assert len(parsed.tcp_streams) == 2  # one stream per wire direction


def test_tcp_syn_only_conversation_has_no_capture() -> None:
    frame = _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0, b"", flags=0x02)))
    parsed = read_pcap(_pcap_file([frame]))
    findings = parsed.to_findings()
    assert len(findings) == 1
    assert findings[0].capture is None  # empty stream collapses to None


def test_tcp_stream_anchors_at_the_first_observed_sequence() -> None:
    """A mid-stream capture starts at its first seq — no leading zero-fill."""
    frame = _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0xFFF00000, b"hi")))
    parsed = read_pcap(_pcap_file([frame]))
    stream = parsed.tcp_streams[("10.0.0.1", "10.0.0.2", 1111, 2222)]
    assert stream == b"hi"


def test_tcp_hole_beyond_the_budget_drops_the_segment() -> None:
    """A crafted sequence jump past the zero-fill budget is dropped."""

    def seg(seq: int, payload: bytes) -> bytes:
        return _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, seq, payload)))

    frames = [seg(0, b"A"), seg(_MAX_ZERO_FILL + 64, b"B")]
    parsed = read_pcap(_pcap_file(frames))
    stream = parsed.tcp_streams[("10.0.0.1", "10.0.0.2", 1111, 2222)]
    assert stream == b"A"
    conv = next(iter(parsed.conversations.values()))
    assert conv.packets == 2  # the dropped segment still counts as observed


def test_tcp_segment_below_the_anchor_is_dropped() -> None:
    """Reordering below the first sequence number cannot be placed."""

    def seg(seq: int, payload: bytes) -> bytes:
        return _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, seq, payload)))

    frames = [seg(100, b"B"), seg(0, b"A")]
    parsed = read_pcap(_pcap_file(frames))
    stream = parsed.tcp_streams[("10.0.0.1", "10.0.0.2", 1111, 2222)]
    assert stream == b"B"


def test_unknown_ip_protocol_payload_is_the_datagram_body() -> None:
    frame = _eth(_ipv4(47, "10.0.0.1", "10.0.0.2", b"\x00" * 12))  # GRE
    parsed = read_pcap(_pcap_file([frame]))
    pkt = parsed.packets[0]
    assert pkt.proto == 47
    assert pkt.src_port is None
    assert pkt.payload == b"\x00" * 12
    conv = next(iter(parsed.conversations.values()))
    assert conv.proto_name == "proto 47"


def test_ip_checksum_flag_follows_the_wire() -> None:
    good = _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1, 2, 0, b"x")))
    parsed = read_pcap(_pcap_file([good]))
    assert parsed.packets[0].ip_checksum_ok is True

    corrupt = bytearray(good)
    corrupt[14 + 10] ^= 0xFF  # flip a byte inside the IPv4 checksum field
    parsed = read_pcap(_pcap_file([bytes(corrupt)]))
    assert parsed.packets[0].ip_checksum_ok is False


# ---------------------------------------------------------------------------
# to_findings() shape and determinism
# ---------------------------------------------------------------------------


def test_to_findings_is_sorted_by_canonical_key() -> None:
    frames = [
        _eth(_ipv4(17, "10.0.0.9", "10.0.0.2", _udp(1, 2, b"a"))),
        _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0, b"b"))),
        _eth(_ipv4(1, "10.0.0.5", "10.0.0.2", struct.pack("!BBHHH", 8, 0, 0, 0, 0) + b"c")),
    ]
    parsed = read_pcap(_pcap_file(frames))
    findings = parsed.to_findings()
    assert len(findings) == 3
    summaries = [f.summary for f in findings]
    assert summaries == sorted(summaries)
    for finding in findings:
        assert finding.module == "pcap"
        assert finding.severity == "info"
        assert isinstance(finding.target, Target)
        assert "proto_name" in finding.data
        assert finding.data["packets"] == 1


def test_to_findings_summary_is_translated() -> None:
    from stegolinopy import i18n

    frame = _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0, b"xy")))
    parsed = read_pcap(_pcap_file([frame]))
    assert "TCP conversation: 1 packets" in parsed.to_findings()[0].summary
    previous = i18n.get_language()
    try:
        i18n.set_language("de")
        assert "TCP-Konversation: 1 Pakete" in parsed.to_findings()[0].summary
        i18n.set_language("fr")
        assert "conversation TCP : 1 paquets" in parsed.to_findings()[0].summary
    finally:
        i18n.set_language(previous)


# ---------------------------------------------------------------------------
# Fuzz contract: only ValueError escapes
# ---------------------------------------------------------------------------


def test_fuzz_random_bytes_raise_only_value_error() -> None:
    rng = random.Random(_SEED)
    for _ in range(300):
        blob = rng.randbytes(rng.randint(0, 400))
        with contextlib.suppress(ValueError):
            read_pcap(blob)


def test_fuzz_every_prefix_of_a_valid_file_is_safe() -> None:
    frames = [
        _eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 0, b"payload"))),
        _eth(_ipv4(17, "10.0.0.1", "10.0.0.2", _udp(53, 1111, b"query"))),
    ]
    data = _pcap_file(frames)
    for cut in range(len(data) + 1):
        try:
            parsed = read_pcap(data[:cut])
        except ValueError:
            continue
        assert isinstance(parsed, PcapFile)
        assert parsed.packet_count <= 2


def test_fuzz_mutated_valid_file_raises_only_value_error() -> None:
    rng = random.Random(_SEED + 1)
    frames = [_eth(_ipv4(6, "10.0.0.1", "10.0.0.2", _tcp(1111, 2222, 7, bytes(rng.randbytes(20)))))]
    data = bytearray(_pcap_file(frames))
    for _ in range(200):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 5)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        with contextlib.suppress(ValueError):
            read_pcap(bytes(mutated))
