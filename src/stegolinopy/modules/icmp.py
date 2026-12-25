"""ICMP echo (ping) host discovery.
Last updated: 2026-12-25 00:53

What it is for:
    Discovers whether a host is alive by sending an ICMP echo request and
    waiting for the echo reply, measuring the round-trip time. Works for
    hosts that block all TCP ports. Requires raw-socket privileges (root or
    CAP_NET_RAW on Linux); degrades gracefully to no findings otherwise.

Flow:
    1. Target has a port -> ICMP pings hosts, not ports, return [].
    2. Open a raw ICMP socket; if that fails (no privileges) return [].
    3. Build an echo request packet (RFC 1071 checksum) and send it.
    4. Wait for a reply within the timeout; a raw socket delivers the full
       IP packet (header + ICMP) and sees every ICMP packet on the host,
       so each receive is validated against the sent ident and the expected
       source address before an echo reply is reported.
    5. Timeout or any error -> emit nothing.

The blocking socket work runs in a worker thread (asyncio.to_thread), like
the other host-level modules, so a silent host cannot serialise the scan.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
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

#: Ident stamped into our echo requests so replies can be recognised. Raw
#: sockets receive every ICMP packet on the host, so the ident (plus the
#: source address check) is what separates our traffic from everyone else's.
_IDENT = 0x1234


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


def _raw_reply_matches(data: bytes, ident: int, expect_ip: str | None) -> bool:
    """True if a raw-socket receive is the echo reply this module sent.

    A SOCK_RAW/IPPROTO_ICMP socket delivers the FULL IP packet (IPv4 header
    + ICMP), so the ICMP type sits at data[ihl], not data[0] -- reading
    data[0] directly would compare the IP version/IHL byte (0x45) against
    the echo-reply type and never match. The echo ident is verified as
    well, and the IPv4 source address when it could be resolved: without
    these checks any echo reply from any process on the host would count.
    """
    if len(data) < 28:  # 20-byte IPv4 header + 8-byte ICMP header, minimum
        return False
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 8:
        return False
    if data[ihl] != _ECHO_REPLY:
        return False
    _type, _code, _chk, recv_ident, _seq = struct.unpack("!BBHHH", data[ihl : ihl + 8])
    if recv_ident != ident:
        return False
    return expect_ip is None or socket.inet_ntoa(data[12:16]) == expect_ip


def _ping_once(host: str, timeout: float, ident: int) -> tuple[float, bytes] | None:
    """Blocking one-shot ping; returns (rtt_ms, reply bytes) or None.

    Runs in a worker thread: raw-socket send/recv are blocking syscalls and
    must not stall the event loop (a silent host would otherwise serialise
    the whole scan behind one timeout per target).
    """
    try:
        expect_ip: str | None = socket.gethostbyname(host)
    except OSError:
        expect_ip = None  # unresolvable name; skip the source-address check
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        logger.debug("icmp: raw socket unavailable (no privileges); skipping %s", host)
        return None
    try:
        packet = build_echo_request(ident, 1)
        start = time.monotonic()
        deadline = start + timeout
        try:
            sock.sendto(packet, (host, 0))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                sock.settimeout(remaining)
                try:
                    data, _addr = sock.recvfrom(1024)
                except (TimeoutError, OSError):
                    return None
                if _raw_reply_matches(data, ident, expect_ip):
                    return (time.monotonic() - start) * 1000, data
        except OSError:
            # Unresolvable host, network unreachable, etc.: no findings.
            return None
    finally:
        sock.close()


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
        result = await asyncio.to_thread(_ping_once, target.host, ctx.timeout, _IDENT)
        if result is not None:
            rtt_ms, data = result
            logger.info("icmp: %s alive (RTT %.2f ms)", target.host, rtt_ms)
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.host_alive", rtt=rtt_ms),
                    data={"rtt_ms": rtt_ms, "addr": target.host},
                    capture=data,
                )
            )
        return findings
