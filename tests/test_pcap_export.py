"""Tests for output/pcap.py: the libpcap writer for scan captures.
Last updated: 2026-12-25 20:29

What it is for:
    Verifies that findings_to_pcap() produces a file Wireshark/tcpdump can
    open: the classic libpcap global header, one Ethernet/IPv4/TCP-or-UDP
    record per captured chunk, genuine payload bytes, a correct IPv4 header
    checksum, direction-aware ports (frames split into c2s/s2c packets), and
    graceful degradation for hostname targets, discovery services, and the
    raw-socket ICMP capture (which already is a full IP packet).

Flow:
    Every test builds Finding objects by hand, exports them, and parses the
    result back with struct.unpack — no sockets, no external tools. The
    parser helpers below are deliberately independent of the writer's
    internals: they re-derive ports, addresses, and checksums from the wire
    bytes the way a capture reader would.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import struct
import zlib

from stegolinopy.core.models import Finding, Target
from stegolinopy.output.pcap import count_pcap_packets, findings_to_pcap

SCANNER_IP = ipaddress.IPv4Address("127.0.0.1")
SCANNER_MAC = b"\x02\x00\x00\x00\x00\x01"
TARGET_MAC = b"\x02\x00\x00\x00\x00\x02"


def mk_finding(
    module: str,
    host: str = "10.0.0.1",
    port: int | None = 22,
    capture: bytes | None = None,
    frames: list[tuple[str, int]] | None = None,
    data: dict | None = None,
) -> Finding:
    return Finding(
        module=module,
        target=Target(host=host, port=port),
        severity="info",
        summary="test",
        data=data or {},
        capture=capture,
        frames=frames or [],
    )


# ---------------------------------------------------------------------------
# Pcap parsing helpers (independent re-derivation, as a capture reader would)
# ---------------------------------------------------------------------------


def parse_pcap(data: bytes) -> tuple[dict, list[bytes]]:
    """Split a pcap file into its global header fields and packet payloads."""
    assert len(data) >= 24
    magic, vmaj, vmin, _tz, _sig, snaplen, linktype = struct.unpack("<IHHiIII", data[:24])
    header = {
        "magic": magic,
        "version": (vmaj, vmin),
        "snaplen": snaplen,
        "linktype": linktype,
    }
    packets: list[bytes] = []
    pos = 24
    while pos < len(data):
        _ts_sec, _ts_usec, incl_len, orig_len = struct.unpack("<IIII", data[pos : pos + 16])
        assert incl_len == orig_len
        packets.append(data[pos + 16 : pos + 16 + incl_len])
        pos += 16 + incl_len
    assert pos == len(data), "trailing garbage in pcap file"
    return header, packets


def dissect(packet: bytes) -> dict:
    """Ethernet -> IPv4 -> transport dissection of one captured packet."""
    dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", packet[:14])
    assert ethertype == 0x0800
    info: dict = {"dst_mac": dst_mac, "src_mac": src_mac}
    ip = packet[14:]
    assert ip[0] == 0x45, "expected an IPv4 datagram"
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    assert total_len >= ihl
    info.update(
        {
            "total_len": total_len,
            "ttl": ip[8],
            "proto": ip[9],
            "src_ip": ipaddress.IPv4Address(ip[12:16]),
            "dst_ip": ipaddress.IPv4Address(ip[16:20]),
            "ip_checksum_ok": _checksum_valid(ip[:ihl]),
        }
    )
    transport = ip[ihl:total_len]
    if info["proto"] == 6:
        src_port, dst_port, seq, _ack = struct.unpack("!HHII", transport[:12])
        info.update({"src_port": src_port, "dst_port": dst_port, "seq": seq, "tcp_flags": transport[13]})
        info["body"] = transport[20:]
    elif info["proto"] == 17:
        src_port, dst_port, length, checksum = struct.unpack("!HHHH", transport[:8])
        info.update({"src_port": src_port, "dst_port": dst_port, "udp_length": length, "udp_checksum": checksum})
        info["body"] = transport[8:]
    else:
        info["body"] = transport
    return info


def _checksum_valid(header: bytes) -> bool:
    """Recompute the RFC 1071 checksum: a correct header sums to zero."""
    if len(header) % 2:
        header += b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total & 0xFFFF) == 0


def ephemeral_port(host: str) -> int:
    """The writer's documented client-port formula: deterministic per host."""
    return 40000 + zlib.crc32(host.encode("utf-8")) % 10000


# ---------------------------------------------------------------------------
# Global header / empty input
# ---------------------------------------------------------------------------


def test_pcap_global_header_and_empty_export() -> None:
    header, packets = parse_pcap(findings_to_pcap([]))
    assert header["magic"] == 0xA1B2C3D4
    assert header["version"] == (2, 4)
    assert header["linktype"] == 1  # DLT_EN10MB (Ethernet)
    assert packets == []
    assert count_pcap_packets([]) == 0


def test_findings_without_capture_are_skipped() -> None:
    findings = [
        mk_finding("portscan", capture=None),
        mk_finding("smtpprobe", capture=b""),
        mk_finding("smtpprobe", capture=b"220 test ESMTP\r\n"),
    ]
    _header, packets = parse_pcap(findings_to_pcap(findings))
    assert len(packets) == 1
    assert count_pcap_packets(findings) == 1


# ---------------------------------------------------------------------------
# TCP framing (the port-scoped probes)
# ---------------------------------------------------------------------------


def test_tcp_round_trip_preserves_payload_and_ports() -> None:
    capture = b"220 test.local ESMTP stegolinopy\r\nQUIT\r\n221 Bye\r\n"
    _header, packets = parse_pcap(findings_to_pcap([mk_finding("smtpprobe", port=25, capture=capture)]))
    assert len(packets) == 1
    info = dissect(packets[0])
    assert info["proto"] == 6
    assert info["ip_checksum_ok"]
    # s2c direction: the service port is the source, the client is ephemeral.
    assert info["src_port"] == 25
    assert info["dst_port"] == ephemeral_port("10.0.0.1")
    assert 40000 <= info["dst_port"] < 50000
    assert info["src_ip"] == ipaddress.IPv4Address("10.0.0.1")
    assert info["dst_ip"] == SCANNER_IP
    # Ethernet addresses follow the IP direction.
    assert info["src_mac"] == TARGET_MAC
    assert info["dst_mac"] == SCANNER_MAC
    # The payload bytes are the genuine capture, byte for byte.
    assert info["body"] == capture
    # IPv4 total length accounts for header + transport + payload.
    assert info["total_len"] == 20 + 20 + len(capture)
    assert info["ttl"] == 64


def test_tcp_sequence_numbers_advance_per_conversation() -> None:
    capture = b"220 x\r\n"
    findings = [mk_finding("smtpprobe", port=25, capture=capture), mk_finding("smtpprobe", port=25, capture=capture)]
    _header, packets = parse_pcap(findings_to_pcap(findings))
    assert len(packets) == 2
    first, second = dissect(packets[0]), dissect(packets[1])
    assert first["seq"] == 0
    # Same 5-tuple => one TCP conversation => contiguous sequence numbers.
    assert second["seq"] == len(capture)


# ---------------------------------------------------------------------------
# UDP framing (dnsprobe / ntpprobe / quicprobe / discovery)
# ---------------------------------------------------------------------------


def test_udp_default_ports_when_target_has_none() -> None:
    cases = {"dnsprobe": 53, "ntpprobe": 123, "quicprobe": 443}
    for module, port in cases.items():
        _header, packets = parse_pcap(findings_to_pcap([mk_finding(module, port=None, capture=b"\x00" * 16)]))
        info = dissect(packets[0])
        assert info["proto"] == 17, module
        assert info["src_port"] == port
        assert info["dst_port"] == ephemeral_port("10.0.0.1")
        assert info["udp_length"] == 8 + 16


def test_udp_uses_explicit_target_port() -> None:
    _header, packets = parse_pcap(findings_to_pcap([mk_finding("dnsprobe", port=5353, capture=b"\x00" * 8)]))
    info = dissect(packets[0])
    assert info["proto"] == 17
    assert info["src_port"] == 5353


def test_discovery_framing_follows_the_service() -> None:
    cases = {"ssdp": 1900, "mdns": 5353, "netbios": 137, "unknown": 0}
    for service, port in cases.items():
        _header, packets = parse_pcap(
            findings_to_pcap([mk_finding("discovery", port=None, capture=b"\x00" * 8, data={"service": service})])
        )
        info = dissect(packets[0])
        assert info["proto"] == 17
        assert info["src_port"] == port, service


# ---------------------------------------------------------------------------
# ICMP: the capture already is a full IPv4 packet
# ---------------------------------------------------------------------------


def test_icmp_capture_is_wrapped_not_reframed() -> None:
    # A raw-socket ICMP capture: IPv4 header + ICMP echo reply (8-byte header
    # plus 8 bytes of payload; total_len must account for the whole datagram).
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 36, 0, 0, 64, 1, 0, b"\x0a\x00\x00\x01", b"\x7f\x00\x00\x01")
    icmp = struct.pack("!BBHHH", 0, 0, 0, 0x1234, 1) + b"\x00" * 8
    capture = ip_header + icmp
    _header, packets = parse_pcap(findings_to_pcap([mk_finding("icmp", port=None, capture=capture)]))
    assert len(packets) == 1
    # Only the Ethernet frame was synthesised: the IP packet passes through.
    assert packets[0][14:] == capture
    info = dissect(packets[0])
    assert info["proto"] == 1
    assert info["body"] == icmp


# ---------------------------------------------------------------------------
# frames: splitting a capture back into its segments (tlsprobe)
# ---------------------------------------------------------------------------


def test_frames_split_capture_into_directional_packets() -> None:
    capture = b"A" * 10 + b"B" * 20
    frames = [("c2s", 10), ("s2c", 20)]
    _header, packets = parse_pcap(findings_to_pcap([mk_finding("tlsprobe", port=443, capture=capture, frames=frames)]))
    assert len(packets) == 2
    client, server = dissect(packets[0]), dissect(packets[1])
    # c2s: scanner is the source (ephemeral port -> service port).
    assert client["src_port"] == ephemeral_port("10.0.0.1")
    assert client["dst_port"] == 443
    assert client["src_ip"] == SCANNER_IP
    assert client["src_mac"] == SCANNER_MAC
    assert client["body"] == b"A" * 10
    # s2c: the target is the source.
    assert server["src_port"] == 443
    assert server["dst_port"] == ephemeral_port("10.0.0.1")
    assert server["src_mac"] == TARGET_MAC
    assert server["body"] == b"B" * 20


def test_inconsistent_frames_fall_back_to_one_packet() -> None:
    # frames sizes that do not add up to the capture must not lose bytes.
    capture = b"X" * 30
    frames = [("c2s", 10)]  # only accounts for 10 of 30 bytes
    _header, packets = parse_pcap(findings_to_pcap([mk_finding("tlsprobe", port=443, capture=capture, frames=frames)]))
    assert len(packets) == 1
    assert dissect(packets[0])["body"] == capture


# ---------------------------------------------------------------------------
# Addresses, ports, timestamps, ordering
# ---------------------------------------------------------------------------


def test_hostname_target_degrades_to_unset_ip() -> None:
    capture = b"SSH-2.0-openfont"
    findings = [mk_finding("sshprobe", host="example.com", port=22, capture=capture)]
    _header, packets = parse_pcap(findings_to_pcap(findings))
    info = dissect(packets[0])
    assert info["src_ip"] == ipaddress.IPv4Address("0.0.0.0")
    assert info["body"] == capture
    # The client port stays deterministic even for a hostname target.
    assert info["dst_port"] == ephemeral_port("example.com")


def test_ephemeral_port_is_deterministic_per_host() -> None:
    host = "scanme.example.org"
    capture = b"HTTP/1.1 200 OK\r\n\r\n"
    ports = set()
    for _ in range(3):
        _header, packets = parse_pcap(findings_to_pcap([mk_finding("banner", host=host, port=80, capture=capture)]))
        ports.add(dissect(packets[0])["dst_port"])
    assert len(ports) == 1  # same host => same client port, every export


def test_timestamps_are_fixed_with_base_time_and_spaced_1ms() -> None:
    base = 1_700_000_000.25
    findings = [
        mk_finding("smtpprobe", port=25, capture=b"220 a\r\n"),
        mk_finding("ftpprobe", port=21, capture=b"220 b\r\n"),
    ]
    data = findings_to_pcap(findings, base_time=base)
    # Re-read the record headers to check the timestamps.
    ts = []
    pos = 24
    while pos < len(data):
        sec, usec, incl_len, _orig = struct.unpack("<IIII", data[pos : pos + 16])
        ts.append((sec, usec))
        pos += 16 + incl_len
    assert ts[0][0] == 1_700_000_000
    assert ts[0][1] == 250_000
    assert ts[1][0] == 1_700_000_000 and ts[1][1] == 251_000


def test_packets_follow_finding_order() -> None:
    findings = [
        mk_finding("smtpprobe", port=25, capture=b"220 first\r\n"),
        mk_finding("ftpprobe", port=21, capture=b"220 second\r\n"),
    ]
    _header, packets = parse_pcap(findings_to_pcap(findings))
    bodies = [dissect(p)["body"] for p in packets]
    assert bodies == [b"220 first\r\n", b"220 second\r\n"]
