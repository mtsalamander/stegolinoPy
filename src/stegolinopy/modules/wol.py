"""Wake-on-LAN magic packet transmission for powering on sleeping hosts.
Last updated: 2026-12-27 23:26

What it is for:
    Sends the classic Wake-on-LAN magic packet — six 0xFF sync bytes followed
    by the target MAC address repeated sixteen times (102 bytes) — three
    times to the IPv4 broadcast address, so NICs with WoL enabled in their
    firmware wake the machine they belong to.

Flow:
    1. Resolve the target MAC: a target whose host is a MAC literal
       (3c:22:fb:00:11:22 or 3c-22-fb-00-11-22) is used as-is; an IP
       literal host is looked up in the OS ARP cache (arpscan.read_arp_cache,
       read once and memoised). Hostnames are not resolved — the scan simply
       skips them (the module help documents the accepted formats).
    2. Build the magic packet: b"\xff" * 6 + mac * 16 (102 bytes).
    3. Send it three times over a broadcast UDP socket (SO_BROADCAST) to
       255.255.255.255:9 in a worker thread — blocking socket work never
       runs on the event loop.
    4. Emit one info-level Finding per target carrying the sent packet as its
       capture. WoL is fire-and-forget: no reply is expected, and a send
       failure (e.g. no route to broadcast) degrades to an empty result with
       a logged warning, the way the icmp module degrades without privileges.

Note:
    Routers do not forward 255.255.255.255, so the magic packet only reaches
    hosts on the directly attached local link; waking hosts across subnets
    needs directed-broadcast/unicast support in network tooling (out of scope).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

from .arpscan import read_arp_cache

logger = logging.getLogger(__name__)

#: Broadcast destination as (address, port); monkeypatchable in tests to
#: redirect the magic packets at a loopback listener.
_BROADCAST_ADDR: tuple[str, int] = ("255.255.255.255", 9)

#: Magic packets sent per target — single datagrams get dropped by sleepy NICs
#: and lossy links, three is the customary redundancy.
_PACKET_COUNT = 3

#: MAC literal: six byte-groups separated by colons or dashes, case-insensitive.
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}$", re.IGNORECASE)


def parse_mac(host: str) -> bytes | None:
    """Normalise a MAC literal (colon- or dash-separated) to six lowercase bytes.

    Returns None when `host` is not a MAC literal — callers decide what that
    means (the WOL module treats it as "not wakeable by MAC").
    """
    text = host.strip()
    if not _MAC_RE.match(text):
        return None
    return bytes(int(part, 16) for part in re.split(r"[:\-]", text))


def magic_packet(mac: bytes) -> bytes:
    """The classic WoL payload: 6x 0xFF sync stream + the MAC repeated 16x.

    Exactly 102 bytes for a six-byte MAC — the layout every NIC firmware
    recognises (RFC-era de facto standard, not an IETF protocol).
    """
    if len(mac) != 6:
        raise ValueError("a MAC address is six bytes")
    return b"\xff" * 6 + mac * 16


def format_mac(mac: bytes) -> str:
    """Six bytes back to the canonical lowercase colon form."""
    return ":".join(f"{byte:02x}" for byte in mac)


def _send_broadcast(payload: bytes, count: int = _PACKET_COUNT) -> None:
    """Blocking: fire `count` copies of payload at the broadcast address.

    Runs in a worker thread (asyncio.to_thread) — never on the event loop.
    Raises OSError when the broadcast cannot be routed; the module catches it
    and degrades to an empty result.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(count):
            sock.sendto(payload, _BROADCAST_ADDR)


class WolModule(ScanModule):
    """Wakes sleeping hosts via the Wake-on-LAN magic packet (OSI L2/L4)."""

    name = "wol"

    def __init__(self) -> None:
        self._cache: list[tuple[str, str]] | None = None

    async def _arp_cache(self) -> list[tuple[str, str]]:
        """The OS ARP cache, read once and memoised (see ArpScanModule for why)."""
        if self._cache is None:
            self._cache = await asyncio.to_thread(read_arp_cache)
        return self._cache

    def _is_ip_literal(self, host: str) -> bool:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return False
        return True

    async def _resolve_mac(self, target: Target) -> bytes | None:
        """MAC literal -> itself; IP literal -> ARP cache; anything else -> None."""
        mac = parse_mac(target.host)
        if mac is not None:
            return mac
        if not self._is_ip_literal(target.host):
            return None
        for ip, entry in await self._arp_cache():
            if ip == target.host:
                return parse_mac(entry)
        return None

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        ctx.check()
        mac = await self._resolve_mac(target)
        if mac is None:
            return []  # not a MAC literal and not a resolvable IP: nothing to wake
        payload = magic_packet(mac)
        mac_text = format_mac(mac)
        addr_text = f"{_BROADCAST_ADDR[0]}:{_BROADCAST_ADDR[1]}"
        try:
            await asyncio.to_thread(_send_broadcast, payload)
        except OSError as exc:
            logger.warning("wol: broadcast to %s failed: %s", addr_text, exc)
            return []
        logger.info("wol: magic packet for %s sent to %s", mac_text, addr_text)
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.wol", mac=mac_text, addr=addr_text),
                data={
                    "mac": mac_text,
                    "packets": _PACKET_COUNT,
                    "bytes_per_packet": len(payload),
                    "destination": addr_text,
                    "transport": "udp-broadcast",
                },
                capture=payload,
            )
        ]
