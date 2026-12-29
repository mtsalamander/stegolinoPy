"""PCAP (libpcap) reader: turns captured files into typed records.
Last updated: 2026-12-29 19:26

What it is for:
    The reading twin of output/pcap.py: parses classic libpcap files (magic
    0xa1b2c3d4, little- or big-endian byte order, linktype DLT_EN10MB) with
    no third-party dependencies. Every frame is dissected Ethernet -> IPv4 ->
    TCP/UDP/ICMP into a typed PcapPacket record, packets are grouped into
    bidirectional conversations (canonical, direction-independent key), and
    TCP streams are best-effort reassembled per direction.

Flow:
    read_pcap(data) validates the global header (magic, version 2.x, Ethernet
    linktype) and walks the record stream; truncated files, truncated records
    and unsupported formats raise ValueError — the documented failure mode of
    every parser in this package (see tests/test_fuzz.py). Transport headers
    yield the 5-tuples that feed the conversation table; ICMP conversations
    use port 0 for both endpoints. PcapFile.to_findings() converts each
    conversation into an info-level Finding (module "pcap") so imported
    captures flow through the same analysis path as live scan findings.

Scope:
    Classic libpcap only: nanosecond timestamps (magic 0xa1b23c4d), pcap-ng
    (0x0a0d0d0a) and non-Ethernet linktypes are rejected with ValueError.
    TCP reassembly is best effort and memory-bounded: every stream is
    anchored at its first observed sequence number (0 for files written by
    output/pcap.py), gaps become zero-filled holes only while the shared
    _MAX_ZERO_FILL budget lasts, and segments below the anchor or beyond the
    budget are dropped — a crafted file cannot inflate memory through huge
    sequence numbers.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import TypeAlias

from stegolinopy.core.models import Finding, Target
from stegolinopy.i18n import tr

#: The first four raw bytes of a classic libpcap file, per on-disk byte order.
_MAGIC_LITTLE = b"\xd4\xc3\xb2\xa1"  # 0xa1b2c3d4 stored little-endian
_MAGIC_BIG = b"\xa1\xb2\xc3\xd4"  # 0xa1b2c3d4 stored big-endian
#: Nanosecond-precision variant (0xa1b23c4d) — recognised only to reject it.
_MAGIC_NANO_LITTLE = b"\x4d\x3c\xb2\xa1"
_MAGIC_NANO_BIG = b"\xa1\xb2\x3c\x4d"
#: pcap-ng signature (0x0a0d0d0a, palindromic under byte reversal).
_MAGIC_PCAPNG = b"\x0a\x0d\x0d\x0a"

_GLOBAL_HEADER_LEN = 24
_RECORD_HEADER_LEN = 16
_DLT_EN10MB = 1

_ETHERTYPE_IPV4 = 0x0800

_TCP_PROTO = 6
_UDP_PROTO = 17
_ICMP_PROTO = 1

#: Human-readable names for the IP protocol numbers the reader groups on.
_PROTO_NAMES = {_TCP_PROTO: "TCP", _UDP_PROTO: "UDP", _ICMP_PROTO: "ICMP"}

#: Canonical conversation key: (proto, endpoint A, endpoint B) with A <= B,
#: so both directions of one flow share a single table entry.
ConversationKey: TypeAlias = tuple[int, tuple[str, int], tuple[str, int]]

#: TCP stream key: one entry per wire direction (src_ip, dst_ip, src, dst port).
StreamKey: TypeAlias = tuple[str, str, int, int]

#: Zero-fill budget shared by all streams of one read_pcap() call. Reassembled
#: bytes feed display-only captures, so a segment whose hole exceeds the budget
#: is dropped rather than materialising gigabytes of zeros from a crafted seq.
_MAX_ZERO_FILL = 32 * 1024 * 1024


@dataclass(slots=True)
class PcapPacket:
    """One dissected capture frame.

    Fields that depend on bytes the file may not contain (snaplen truncation,
    corrupt records) stay None; ``payload`` always holds the bytes following
    the deepest header that was fully present in the frame.
    """

    index: int
    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int
    dst_mac: bytes | None = None
    src_mac: bytes | None = None
    ethertype: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    proto: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_seq: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    ip_checksum_ok: bool | None = None
    payload: bytes = b""


@dataclass(slots=True)
class Conversation:
    """One bidirectional conversation (canonical endpoint order A <= B).

    ICMP conversations carry port 0 on both endpoints (ICMP has no ports).
    """

    proto: int
    a_ip: str
    a_port: int
    b_ip: str
    b_port: int
    packets: int = 0
    payload_bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None

    @property
    def key(self) -> ConversationKey:
        return (self.proto, (self.a_ip, self.a_port), (self.b_ip, self.b_port))

    @property
    def proto_name(self) -> str:
        return _PROTO_NAMES.get(self.proto, f"proto {self.proto}")


@dataclass(slots=True)
class PcapFile:
    """A parsed classic libpcap file: packets, conversations, TCP streams."""

    version: tuple[int, int]
    snaplen: int
    linktype: int
    packets: list[PcapPacket] = field(default_factory=list)
    conversations: dict[ConversationKey, Conversation] = field(default_factory=dict)
    tcp_streams: dict[StreamKey, bytes] = field(default_factory=dict)

    @property
    def packet_count(self) -> int:
        """Number of packet records in the file."""
        return len(self.packets)

    def to_findings(self) -> list[Finding]:
        """One info-level Finding per conversation, for the import path.

        The Finding's capture is the reassembled TCP stream (endpoint A -> B
        when both directions were seen, else the observed direction) or the
        concatenated datagram payloads for UDP/ICMP conversations; packets
        without IP fields contribute to no conversation and are skipped.
        """
        payloads: dict[ConversationKey, list[bytes]] = {}
        for pkt in self.packets:
            key = _packet_key(pkt)
            if key is not None:
                payloads.setdefault(key, []).append(pkt.payload)
        findings: list[Finding] = []
        for key in sorted(self.conversations):
            conv = self.conversations[key]
            proto, (a_ip, a_port), (b_ip, b_port) = key
            capture: bytes | None
            if proto == _TCP_PROTO:
                capture = self.tcp_streams.get((a_ip, b_ip, a_port, b_port))
                if capture is None:
                    capture = self.tcp_streams.get((b_ip, a_ip, b_port, a_port), b"")
            else:
                capture = b"".join(payloads.get(key, []))
            findings.append(
                Finding(
                    module="pcap",
                    target=Target(host=a_ip, port=a_port or None),
                    severity="info",
                    summary=tr("summary.pcap", proto=conv.proto_name, packets=conv.packets, bytes=conv.payload_bytes),
                    data={
                        "proto": proto,
                        "proto_name": conv.proto_name,
                        "packets": conv.packets,
                        "payload_bytes": conv.payload_bytes,
                        "endpoint_a": [a_ip, a_port],
                        "endpoint_b": [b_ip, b_port],
                    },
                    capture=capture or None,
                )
            )
        return findings


def read_pcap(data: bytes) -> PcapFile:
    """Parse a classic libpcap file from memory.

    Raises ValueError on anything that is not a well-formed classic capture:
    short files, unknown magic (including the nanosecond and pcap-ng formats),
    non-2.x versions, non-Ethernet linktypes, truncated record headers and
    truncated packet data.
    """
    if len(data) < _GLOBAL_HEADER_LEN:
        raise ValueError(f"pcap file too short for a global header ({len(data)} bytes)")
    magic = data[:4]
    if magic == _MAGIC_LITTLE:
        endian = "<"
    elif magic == _MAGIC_BIG:
        endian = ">"
    elif magic in (_MAGIC_NANO_LITTLE, _MAGIC_NANO_BIG):
        raise ValueError("nanosecond-precision pcap (magic 0xa1b23c4d) is not supported; classic files only")
    elif magic == _MAGIC_PCAPNG:
        raise ValueError("pcap-ng (magic 0x0a0d0d0a) is not supported; classic libpcap only")
    else:
        raise ValueError(f"not a classic libpcap file (magic {magic.hex()})")
    _magic, vmaj, vmin, _tz, _sigfigs, snaplen, linktype = struct.unpack(
        endian + "IHHiIII", data[:_GLOBAL_HEADER_LEN]
    )
    if vmaj != 2:
        raise ValueError(f"unsupported libpcap version {vmaj}.{vmin} (expected 2.x)")
    if linktype != _DLT_EN10MB:
        raise ValueError(f"unsupported linktype {linktype} (only DLT_EN10MB=1 Ethernet is supported)")
    result = PcapFile(version=(vmaj, vmin), snaplen=snaplen, linktype=linktype)
    streams: dict[StreamKey, _TcpStream] = {}
    pos = _GLOBAL_HEADER_LEN
    index = 0
    while pos < len(data):
        if len(data) - pos < _RECORD_HEADER_LEN:
            raise ValueError(f"truncated packet record header at byte {pos}")
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[pos : pos + _RECORD_HEADER_LEN])
        pos += _RECORD_HEADER_LEN
        if incl_len > len(data) - pos:
            raise ValueError(
                f"truncated packet #{index}: record claims {incl_len} bytes, only {len(data) - pos} remain"
            )
        frame = data[pos : pos + incl_len]
        pos += incl_len
        result.packets.append(_dissect_frame(frame, index, ts_sec, ts_usec, incl_len, orig_len))
        index += 1
    _index_conversations(result, streams)
    result.tcp_streams = {key: bytes(stream.buf) for key, stream in streams.items()}
    return result


def _dissect_frame(
    frame: bytes, index: int, ts_sec: int, ts_usec: int, incl_len: int, orig_len: int
) -> PcapPacket:
    """One Ethernet-framed record -> typed packet (lenient on truncation)."""
    pkt = PcapPacket(
        index=index,
        ts_sec=ts_sec,
        ts_usec=ts_usec,
        incl_len=incl_len,
        orig_len=orig_len,
        payload=frame,
    )
    if len(frame) < 14:
        return pkt  # too short for an Ethernet header: keep the raw bytes
    pkt.dst_mac = frame[0:6]
    pkt.src_mac = frame[6:12]
    ethertype = struct.unpack("!H", frame[12:14])[0]
    pkt.ethertype = ethertype
    if ethertype == _ETHERTYPE_IPV4:
        _dissect_ipv4(pkt, frame)
    else:
        pkt.payload = frame[14:]
    return pkt


def _dissect_ipv4(pkt: PcapPacket, frame: bytes) -> None:
    """Fill the IP/transport fields of pkt in place (frame[14:] is the datagram)."""
    ip = frame[14:]
    if len(ip) < 20:
        pkt.payload = ip  # truncated IPv4 header: keep bytes, no IP fields
        return
    ihl = max((ip[0] & 0x0F) * 4, 20)  # IHL < 5 is malformed; clamp to the minimum
    total_len = struct.unpack("!H", ip[2:4])[0]
    proto = ip[9]
    pkt.src_ip = str(ipaddress.IPv4Address(ip[12:16]))
    pkt.dst_ip = str(ipaddress.IPv4Address(ip[16:20]))
    pkt.proto = proto
    pkt.ip_checksum_ok = _checksum_ok(ip[:ihl])
    # Clamp the datagram end at the frame end: snaplen may have truncated it.
    datagram_end = min(14 + total_len, len(frame))
    tstart = 14 + ihl
    pkt.payload = frame[tstart:datagram_end]
    if proto == _TCP_PROTO and datagram_end - tstart >= 20:
        pkt.src_port, pkt.dst_port = struct.unpack("!HH", frame[tstart : tstart + 4])
        data_offset = max((frame[tstart + 12] >> 4) * 4, 20)
        pkt.tcp_seq = struct.unpack("!I", frame[tstart + 4 : tstart + 8])[0]
        pkt.payload = frame[min(tstart + data_offset, datagram_end) : datagram_end]
    elif proto == _UDP_PROTO and datagram_end - tstart >= 8:
        pkt.src_port, pkt.dst_port = struct.unpack("!HH", frame[tstart : tstart + 4])
        pkt.payload = frame[tstart + 8 : datagram_end]
    elif proto == _ICMP_PROTO and datagram_end - tstart >= 2:
        pkt.icmp_type = frame[tstart]
        pkt.icmp_code = frame[tstart + 1]
        if datagram_end - tstart >= 8:
            pkt.payload = frame[tstart + 8 : datagram_end]  # skip the 8-byte ICMP header


def _checksum_ok(header: bytes) -> bool:
    """RFC 1071 internet checksum: a correct header sums to zero."""
    if len(header) % 2:
        header += b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total & 0xFFFF) == 0


def _packet_key(pkt: PcapPacket) -> ConversationKey | None:
    """Canonical conversation key for a packet, None without full IP fields."""
    if pkt.src_ip is None or pkt.dst_ip is None or pkt.proto is None:
        return None
    return _conversation_key(pkt.src_ip, pkt.dst_ip, pkt.proto, pkt.src_port or 0, pkt.dst_port or 0)


def _conversation_key(src_ip: str, dst_ip: str, proto: int, src_port: int, dst_port: int) -> ConversationKey:
    """Order the two endpoints so both directions of a flow share one key."""
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a > b:
        a, b = b, a
    return (proto, a, b)


def _index_conversations(result: PcapFile, streams: dict[StreamKey, _TcpStream]) -> None:
    """Group packets into conversations and reassemble TCP streams."""
    budget = _MAX_ZERO_FILL
    for pkt in result.packets:
        key = _packet_key(pkt)
        if key is None:
            continue
        conv = result.conversations.get(key)
        if conv is None:
            _a_ip, a_port = key[1]
            _b_ip, b_port = key[2]
            conv = Conversation(proto=pkt.proto or 0, a_ip=_a_ip, a_port=a_port, b_ip=_b_ip, b_port=b_port)
            result.conversations[key] = conv
        conv.packets += 1
        conv.payload_bytes += len(pkt.payload)
        ts = pkt.ts_sec + pkt.ts_usec / 1_000_000
        conv.first_ts = ts if conv.first_ts is None else min(conv.first_ts, ts)
        conv.last_ts = ts if conv.last_ts is None else max(conv.last_ts, ts)
        if pkt.proto == _TCP_PROTO:
            budget = _record_segment(streams, budget, pkt)


@dataclass(slots=True)
class _TcpStream:
    """Reassembly state of one wire direction: anchor plus placed buffer."""

    base: int | None = None
    buf: bytearray = field(default_factory=bytearray)


def _record_segment(streams: dict[StreamKey, _TcpStream], budget: int, pkt: PcapPacket) -> int:
    """Place one TCP segment relative to its stream's anchor (best effort).

    The first segment anchors the stream at offset 0; a later segment may
    open a zero-filled hole only while the shared budget lasts. Segments
    below the anchor are dropped. Returns the remaining budget.
    """
    if pkt.src_ip is None or pkt.dst_ip is None or pkt.src_port is None or pkt.dst_port is None:
        return budget
    if pkt.tcp_seq is None:
        return budget
    key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port)
    stream = streams.get(key)
    if stream is None:
        stream = _TcpStream()
        streams[key] = stream
    base = pkt.tcp_seq if stream.base is None else stream.base
    stream.base = base
    offset = pkt.tcp_seq - base
    if offset < 0:
        return budget  # reordering below the anchor: dropped
    if offset > len(stream.buf):
        hole = offset - len(stream.buf)
        if hole > budget:
            return budget  # hole beyond the shared budget: segment dropped
        stream.buf.extend(b"\x00" * hole)
        budget -= hole
    stream.buf[offset : offset + len(pkt.payload)] = pkt.payload
    return budget
