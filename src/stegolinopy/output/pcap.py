"""PCAP (libpcap) writer for scan captures.
Last updated: 2026-12-25 20:10

What it is for:
    Turns the raw capture bytes collected by the scan modules into a classic
    libpcap file (magic 0xa1b2c3d4, linktype DLT_EN10MB) that Wireshark,
    tcpdump and friends can open — no third-party dependencies.

Flow:
    findings_to_pcap(findings) skips findings without a capture and writes one
    Ethernet-framed packet per captured chunk. A finding's `frames` records
    (direction, size) split the capture back into its original segments when
    they are consistent with it (tlsprobe); otherwise the whole capture becomes
    one server->client packet.

Framing (what is genuine vs. synthesised):
    - Payload bytes: genuine, exactly as captured.
    - Transport: TCP for the port-scoped probes (the finding's target.port is
      the real service port), UDP for dnsprobe/ntpprobe/quicprobe (default
      ports 53/123/443) and discovery (port from data["service"]).
    - icmp is the exception: its capture IS a full IPv4 packet (raw-socket
      receive), so only the Ethernet frame is synthesised around it.
    - Synthesised and therefore approximate: MAC addresses (02:00:00:00:00:01
      scanner / :02 target), the scanner IP (127.0.0.1), the target IP (the
      host string when it is an IPv4 literal, else 0.0.0.0), ephemeral client
      ports (deterministic per host), sequence numbers (0-based per direction),
      and the UDP/TCP checksums (left 0: optional over IPv4 per RFC 768/9293).
      The IPv4 header checksum is computed properly.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import socket
import struct
import time
import zlib
from collections.abc import Iterable

from stegolinopy.core.models import Finding

#: libpcap global header: magic 0xa1b2c3d4 (little-endian => all fields are
#: little-endian), version 2.4, snaplen 65535, linktype 1 (Ethernet).
_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

_SCANNER_MAC = b"\x02\x00\x00\x00\x00\x01"
_TARGET_MAC = b"\x02\x00\x00\x00\x00\x02"
_SCANNER_IP = b"\x7f\x00\x00\x01"  # 127.0.0.1
_UNSET_IP = b"\x00\x00\x00\x00"

#: UDP-transport probes and their well-known service ports, used when the scan
#: target itself carries no port (the probes fall back to these defaults).
_UDP_DEFAULT_PORTS = {"dnsprobe": 53, "ntpprobe": 123, "quicprobe": 443}

#: discovery probes three services on fixed ports; the finding says which one
#: it observed via data["service"].
_DISCOVERY_PORTS = {"ssdp": 1900, "mdns": 5353, "netbios": 137}

_TCP_PROTOCOL = 6
_UDP_PROTOCOL = 17
_IPV4_HEADER_LEN = 20


def findings_to_pcap(findings: Iterable[Finding], base_time: float | None = None) -> bytes:
    """Serialise the captured bytes of `findings` into one libpcap file.

    base_time fixes the timestamp of the first packet (default: now); packets
    are spaced 1 ms apart so Wireshark's time delta column is meaningful.
    Findings without a capture contribute no packets; the result is always a
    valid (possibly empty) pcap file.
    """
    out = bytearray(_GLOBAL_HEADER)
    seq_counters: dict[tuple[bytes, bytes, int, int, int], int] = {}
    start = time.time() if base_time is None else base_time
    index = 0
    for finding in findings:
        if not finding.capture:
            continue
        for chunk, direction in _split_chunks(finding):
            packet = _build_packet(finding, chunk, direction, seq_counters)
            ts = start + index * 0.001
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            out += struct.pack("<IIII", sec, usec, len(packet), len(packet))
            out += packet
            index += 1
    return bytes(out)


def count_pcap_packets(findings: Iterable[Finding]) -> int:
    """Number of packets findings_to_pcap() would write for these findings."""
    return sum(len(_split_chunks(f)) for f in findings if f.capture)


def _split_chunks(finding: Finding) -> list[tuple[bytes, str]]:
    """Split a finding's capture into (payload, direction) chunks.

    When the finding carries per-segment `frames` records whose sizes exactly
    account for the capture (tlsprobe does), the capture is cut back into the
    original segments in arrival order. Otherwise the whole capture is treated
    as one server->client chunk.
    """
    capture = finding.capture
    if capture is None:
        return []
    frames = finding.frames
    if frames and sum(size for _direction, size in frames) == len(capture):
        chunks: list[tuple[bytes, str]] = []
        pos = 0
        for direction, size in frames:
            chunks.append((capture[pos : pos + size], direction))
            pos += size
        return chunks
    return [(capture, "s2c")]


def _build_packet(
    finding: Finding,
    payload: bytes,
    direction: str,
    seq_counters: dict[tuple[bytes, bytes, int, int, int], int],
) -> bytes:
    """One Ethernet-framed packet: frame + IPv4 + transport + payload."""
    if finding.module == "icmp":
        # The capture is already a full IPv4 packet (raw-socket receive);
        # only the Ethernet frame is synthesised around it.
        return _ethernet(_TARGET_MAC, _SCANNER_MAC, payload)

    proto, service_port = _framing(finding)
    target_ip = _target_ip(finding.target.host)
    client_port = 40000 + zlib.crc32(finding.target.host.encode("utf-8")) % 10000
    # s2c: target -> scanner; anything else in the frames records is treated
    # as client->server (the scanner is always the client side).
    to_server = direction == "c2s"
    src_ip, dst_ip = (_SCANNER_IP, target_ip) if to_server else (target_ip, _SCANNER_IP)
    src_port, dst_port = (client_port, service_port) if to_server else (service_port, client_port)

    transport = _transport_header(proto, src_ip, dst_ip, src_port, dst_port, payload, seq_counters)
    ip = _ipv4_header(_IPV4_HEADER_LEN + len(transport) + len(payload), proto, src_ip, dst_ip)
    src_mac, dst_mac = (_SCANNER_MAC, _TARGET_MAC) if to_server else (_TARGET_MAC, _SCANNER_MAC)
    return _ethernet(dst_mac, src_mac, ip + transport + payload)


def _framing(finding: Finding) -> tuple[int, int]:
    """(IP protocol number, service port) for a finding's transport."""
    module = finding.module
    if module == "discovery":
        service = finding.data.get("service")
        port = _DISCOVERY_PORTS.get(service, 0) if isinstance(service, str) else 0
        return _UDP_PROTOCOL, port
    if module in _UDP_DEFAULT_PORTS:
        target_port = finding.target.port
        return _UDP_PROTOCOL, target_port if target_port is not None else _UDP_DEFAULT_PORTS[module]
    # Everything else with a capture is a port-scoped TCP probe (or a custom
    # module); a missing port degrades to 0 rather than blocking the export.
    return _TCP_PROTOCOL, finding.target.port if finding.target.port is not None else 0


def _target_ip(host: str) -> bytes:
    """The target host as 4 raw IP bytes: the literal when one, else unset."""
    try:
        return socket.inet_aton(host)
    except OSError:
        return _UNSET_IP


def _transport_header(
    proto: int,
    src_ip: bytes,
    dst_ip: bytes,
    src_port: int,
    dst_port: int,
    payload: bytes,
    seq_counters: dict[tuple[bytes, bytes, int, int, int], int],
) -> bytes:
    if proto == _UDP_PROTOCOL:
        # UDP checksum stays 0: optional over IPv4 (RFC 768), and readers
        # treat it as "not computed" rather than invalid.
        return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    # TCP: sequence numbers advance per 5-tuple, so Wireshark sees one
    # contiguous stream per direction instead of "retransmissions".
    key = (src_ip, dst_ip, proto, src_port, dst_port)
    seq = seq_counters.get(key, 0)
    seq_counters[key] = seq + len(payload)
    return struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,  # acknowledgment number
        0x50,  # data offset: 20 bytes, no options
        0x18,  # flags: PSH+ACK
        65535,  # window
        0,  # checksum: optional over IPv4 (RFC 9293)
        0,  # urgent pointer
    )


def _ipv4_header(total_length: int, proto: int, src_ip: bytes, dst_ip: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # version 4, IHL 20 bytes
        0x00,  # DSCP/ECN
        total_length,
        0,  # identification
        0x0000,  # flags/fragmentation
        64,  # TTL
        proto,
        0,  # checksum, filled in below
        src_ip,
        dst_ip,
    )
    checksum = _checksum16(header)
    return header[:10] + struct.pack("!H", checksum) + header[12:]


def _checksum16(data: bytes) -> int:
    """Standard RFC 1071 internet checksum over `data` (must be even-length)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _ethernet(dst_mac: bytes, src_mac: bytes, payload: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + payload
