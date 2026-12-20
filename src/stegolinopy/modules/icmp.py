"""ICMP echo (ping) host discovery.
Last updated: 2026-12-20 09:45

What it is for:
    Discovers whether a host is alive by sending an ICMP echo request and
    waiting for the echo reply, measuring the round-trip time. Works for
    hosts that block all TCP ports. Requires raw-socket privileges (root or
    CAP_NET_RAW on Linux); degrades gracefully to no findings otherwise.

Flow:
    1. Target has a port -> ICMP pings hosts, not ports, return [].
    2. Open a raw ICMP socket; if that fails (no privileges) return [].
    3. Build an echo request packet (RFC 1071 checksum) and send it.
    4. Wait for a reply within the timeout; on echo reply, measure RTT and
       emit one Finding carrying the raw reply bytes as the capture.
    5. Timeout or any error -> emit nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import logging
import socket
import struct
import time

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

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
            logger.debug("icmp: raw socket unavailable (no privileges); skipping %s", target.host)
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
                logger.info("icmp: %s alive (RTT %.2f ms)", target.host, rtt_ms)
                findings.append(
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=tr("summary.host_alive", rtt=rtt_ms),
                        data={"rtt_ms": rtt_ms, "addr": addr[0]},
                        capture=data,
                    )
                )
        except (TimeoutError, OSError):
            pass
        finally:
            sock.close()

        return findings
