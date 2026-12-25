"""ARP cache / MAC address discovery for local-network hardware.
Last updated: 2026-12-25 00:53

What it is for:
    Maps IP addresses to MAC addresses (and vendor names) for hosts on the
    local link. Uses the OS ARP cache (no raw sockets, no privileges) and
    optionally a live sweep to populate it first.

Flow:
    1. Read the system ARP cache (mac OS: arp -a, Linux: ip neigh / arp -a,
       Windows: arp -a) and parse (ip, mac, interface) triples.
    2. For each target host that is a local-link IP, look it up in the cache.
    3. Emit a Finding per resolved entry with the MAC and an OUI vendor guess
       from a small built-in vendor table.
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
import platform
import re
import subprocess  # nosec B404

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

# Small OUI vendor table (first 3 bytes of a MAC). Extend as needed.
_OUI_VENDORS: dict[str, str] = {
    "00:1a:1b": "Cisco",
    "00:1c:42": "VMware",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:05:69": "VMware",
    "3c:22:fb": "Apple",
    "a4:83:e7": "Apple",
    "f0:18:98": "Apple",
    "dc:a9:04": "Apple",
    "28:cf:e9": "Apple",
    "00:03:93": "Apple",
    "00:17:f2": "Apple",
    "b8:09:8a": "Apple",
    "00:1d:4d": "Apple",
    "00:26:08": "Sony",
    "00:25:00": "Apple",
    "00:1e:c2": "Apple",
    "00:1f:5b": "Dell",
    "00:14:22": "Dell",
    "f0:4d:a2": "Dell",
    "18:03:73": "Dell",
    "ec:b1:01": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "28:cd:c1": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "00:1a:a6": "Murata",
    "54:75:d0": "Texas Instruments",
    "00:17:88": "Texas Instruments",
    "c8:3a:35": "Texas Instruments",
    "d4:6e:5c": "Espressif",
    "24:0a:c4": "Espressif",
    "24:6f:28": "Espressif",
    "24:62:ab": "Espressif",
    "00:12:37": "IEEE 802.3 (various)",
    "00:90:4c": "Ericsson",
    "00:e0:4c": "Toshiba",
    "e0:d2:b1": "ASRock Robotics",
    "44:85:00": "Intel",
    "48:51:b7": "Intel",
    "50:66:04": "Intel",
    "a4:4e:31": "Intel",
    "94:e6:f7": "Intel",
    "b4:6d:83": "Intel",
    "00:1b:21": "Intel",
    "00:1e:64": "Intel",
    "40:25:c2": "Intel",
    "00:1f:3b": "Intel",
    "d4:3b:04": "Intel",
    "d8:5d:e3": "Intel",
    "34:42:b4": "Intel",
    "4c:cc:6a": "Intel",
    "08:11:96": "Bitdefender",
    "00:1b:77": "Waves Audio",
    "94:de:80": "GigaByte",
    "f4:8e:38": "GigaByte",
    "00:1e:8c": "Leadtek",
    "e0:9d:31": "PCTV",
    "54:be:f7": "Tehneti",
    "64:00:f1": "Seiko Epson",
    "00:1d:e9": "Seiko Epson",
    "00:1f:c6": "Seiko Epson",
    "c8:60:00": "Askey",
    "e8:6a:6b": "Askey",
    "90:84:0d": "Vexata",
    "84:3a:4b": "Vestel",
    "98:5b:fa": "Vestel",
    "00:21:cc": "Murata",
    "00:22:60": "Fatpixel",
    "00:22:a6": "Vizic",
    "34:23:ba": "SanJet",
    "88:53:d4": "Apple",
    "8c:29:37": "Apple",
    "90:b1:34": "Apple",
    "a4:d1:8c": "Apple",
    "ac:de:48": "Apple",
    "b8:53:ac": "Apple",
    "bc:52:b7": "Apple",
    "c0:63:94": "Apple",
    "c4:2c:03": "Apple",
    "cc:08:e0": "Apple",
    "cc:20:e8": "Apple",
    "d0:03:4b": "Apple",
    "d0:23:db": "Apple",
    "d0:4f:7e": "Apple",
    "d0:81:7a": "Apple",
    "d0:91:0f": "Apple",
    "d0:a6:37": "Apple",
    "d0:c4:f2": "Apple",
    "d0:e1:40": "Apple",
    "d4:61:9d": "Apple",
    "d4:f4:be": "Apple",
    "d8:1d:72": "Apple",
    "d8:96:95": "Apple",
    "d8:9e:61": "Apple",
    "e0:5f:b9": "Apple",
    "e0:ac:cb": "Apple",
    "e0:b9:a5": "Apple",
    "e4:25:e9": "Apple",
    "e4:8b:7f": "Apple",
    "e4:c6:3b": "Apple",
    "e4:e0:c5": "Apple",
    "e8:80:2e": "Apple",
    "f0:9e:63": "Apple",
    "f0:db:e2": "Apple",
    "f0:f7:b3": "Apple",
    "00:0a:27": "Apple",
    "00:0a:95": "Apple",
    "00:0d:93": "Apple",
    "00:11:24": "Apple",
    "00:14:51": "Apple",
    "00:16:cb": "Apple",
    "00:1b:63": "Apple",
    "00:1c:b3": "Apple",
    "00:1d:4f": "Apple",
    "00:1e:52": "Apple",
    "00:21:e9": "Apple",
    "00:22:a0": "Apple",
    "00:23:12": "Apple",
    "00:23:32": "Apple",
    "00:23:6c": "Apple",
    "00:24:36": "Apple",
    "00:25:4b": "Apple",
    "00:25:bc": "Apple",
    "00:26:4a": "Apple",
    "00:26:b0": "Apple",
    "00:26:bb": "Apple",
}

# MAC patterns used by the various arp implementations (colon, dash, or
# BSD-style colon-less hex like "0:1:2:3:4:5").
_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{1,2}[:-]){2,5}[0-9a-fA-F]{1,2}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_arp_output(text: str) -> list[tuple[str, str]]:
    """Parse `arp -a`-style output into (ip, mac) pairs (mac normalized to lower colons)."""
    entries: list[tuple[str, str]] = []
    for line in text.splitlines():
        mac_match = _MAC_RE.search(line)
        if not mac_match:
            continue
        mac = mac_match.group(0).lower().replace("-", ":")
        # The regex guarantees at least two separator characters, all of
        # which are now colons; normalise each group to two digits.
        mac = ":".join(p.zfill(2) for p in mac.split(":"))
        # Prefer an IPv4 address that appears before the MAC (the usual
        # "?(1.2.3.4) at aa:bb:..." layout); fall back to any IPv4 on the line.
        before = line[: mac_match.start()]
        ip_match = _IPV4_RE.search(before) or _IPV4_RE.search(line)
        if ip_match:
            entries.append((ip_match.group(0), mac))
    return entries


def read_arp_cache() -> list[tuple[str, str]]:
    """Read the OS ARP cache; returns [] when unavailable/unprivileged."""
    system = platform.system()
    try:
        if system == "Darwin":
            cmd = ["arp", "-a", "-n"]
        elif system == "Linux":
            cmd = ["ip", "neigh"]
        elif system == "Windows":
            cmd = ["arp", "-a"]
        else:
            return []
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)  # nosec B603
        return parse_arp_output(result.stdout)
    except (OSError, subprocess.SubprocessError):
        return []


def lookup_vendor(mac: str) -> str:
    """Return a vendor name for a MAC's OUI prefix, or '' when unknown."""
    prefix = mac[:8].lower()
    return _OUI_VENDORS.get(prefix, "")


def is_local_link(ip: str) -> bool:
    """True when the IP is in a private/link-local range (ARP-reachable)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_link_local


class ArpScanModule(ScanModule):
    """Resolve target IPs to MAC addresses via the OS ARP cache."""

    name = "arpscan"

    def __init__(self) -> None:
        self._cache: list[tuple[str, str]] | None = None

    async def _arp_cache(self) -> list[tuple[str, str]]:
        """The OS ARP cache, read once and memoised for this instance.

        read_arp_cache() shells out to `arp -a`/`ip neigh` (blocking, up to
        5 s): running it directly on the event loop would stall the whole
        scan by that amount per target, and re-shelling once per target in a
        sweep would repeat identical work. The snapshot is taken on first
        use; construct a fresh module to re-read the cache.
        """
        if self._cache is None:
            self._cache = await asyncio.to_thread(read_arp_cache)
        return self._cache

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        ctx.check()
        if not is_local_link(target.host):
            return findings  # ARP only resolves local-link neighbours

        cache = await self._arp_cache()
        for ip, mac in cache:
            if ip == target.host:
                vendor = lookup_vendor(mac)
                logger.info("arpscan: %s -> %s (%s)", ip, mac, vendor or "unknown vendor")
                summary = tr("summary.mac", mac=mac)
                if vendor:
                    summary = tr("summary.mac_vendor", mac=mac, vendor=vendor)
                findings.append(
                    Finding(
                        module=self.name,
                        target=target,
                        severity="info",
                        summary=summary,
                        data={"mac": mac, "vendor": vendor, "source": "arp-cache"},
                    )
                )
        return findings
