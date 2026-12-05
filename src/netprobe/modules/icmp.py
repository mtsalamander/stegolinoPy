"""ICMP echo (ping) host discovery.
"""

from __future__ import annotations

import socket
import struct
import time

from netprobe.core.models import Finding, ScanContext, Target
from netprobe.core.module import ScanModule

_ECHO_REPLY = 0
_ECHO_REQUEST = 8


def _checksum(data: bytes) -> int:
    """ICMP checksum (RFC 1071) over 16-bit big-endian words."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo_request(ident: int, seq: int) -> bytes:
    """Build a complete ICMP echo request packet."""
    payload = struct.pack("!d", time.time()) + bytes(56)
    header = struct.pack("!BBHHH", _ECHO_REQUEST, 0, 0, ident, seq)
    chk = _checksum(header + payload)
    return struct.pack("!BBHHH", _ECHO_REQUEST, 0, socket.htons(chk), ident, seq) + payload


class IcmpPingModule(ScanModule):
    """Ping a host using ICMP echo request.

    Requires raw-socket privileges (root or CAP_NET_RAW on Linux);
    degrades gracefully to no findings when unavailable.
    """

    name = "icmp"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # ICMP pings hosts, not ports

        findings: list[Finding] = []
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except OSError:
            return findings

        try:
            sock.settimeout(ctx.timeout)
            ident = 0x1234
            packet = build_echo_request(ident, 1)

            start = time.monotonic()
            sock.sendto(packet, (target.host, 0))

            data, addr = sock.recvfrom(1024)
            rtt_ms = (time.monotonic() - start) * 1000

            if len(data) >= 8 and data[0] == _ECHO_REPLY:
                findings.append(
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=f"host is alive (RTT: {rtt_ms:.2f}ms)",
                        data={"rtt_ms": rtt_ms, "addr": addr[0]},
                        capture=data,
                    )
                )
        except (socket.timeout, OSError):
            pass
        finally:
            sock.close()

        return findings