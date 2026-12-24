"""Operating-system fingerprinting: IP TTL heuristic + banner patterns.
Last updated: 2026-12-24 16:00

What it is for:
    Guesses the OS family running on a target host from two independent
    signals: the TTL of an ICMP echo reply (initial TTL 64 -> Linux/Unix,
    128 -> Windows, 255 -> network device/embedded) and OS-revealing banner
    strings from well-known service ports (FTP/SSH/Telnet/SMTP/POP3/IMAP/HTTP).
    A heuristic, not a guarantee — but a cheap extra name dimension for the
    scan report.

Flow:
    1. Target has a port -> OS belongs to hosts, not ports, return [].
    2. TTL probe: raw ICMP socket (needs privileges) or DGRAM ping socket;
       observes the reply TTL and infers the initial TTL / OS family.
       Degrades gracefully: the socket capability is checked once per
       process, so platforms without unprivileged ICMP pay nothing per host.
    3. Banner probe: passive read of the well-known ports (plus a minimal
       HEAD request on port 80, which only speaks after a request).
    4. Signals are combined into one OS-family guess with a confidence
       level; no signals at all -> no finding (silence, like the other
       host-level modules).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
import struct
import time

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Fraction of the scan timeout the probes may spend waiting for replies.
#: The module must finish strictly BEFORE the runner's budget (ctx.timeout),
#: otherwise the runner cancels it and the finding is lost; a silent TTL or
#: banner probe must not veto the other signals. 20% headroom absorbs the
#: scheduling overhead.
_PROBE_TIMEOUT_FACTOR = 0.8

#: Well-known ports whose banners reveal OS details (see the module help text).
_DEFAULT_BANNER_PORTS: tuple[int, ...] = (21, 22, 23, 25, 80, 110, 143)

#: Initial TTL -> OS family (the classic fingerprinting heuristic).
_TTL_FAMILIES: dict[int, str] = {64: "Linux/Unix", 128: "Windows", 255: "network device"}

#: Ordered (pattern, OS family) pairs matched against lowercased banner text.
_BANNER_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"microsoft"), "Windows"),
    (re.compile(r"iis/|win32|x86_64.*windows|\bwindows\b|wins-s"), "Windows"),
    (re.compile(r"solaris|sunos|illumos"), "Solaris"),
    (re.compile(r"freebsd|openbsd|netbsd"), "BSD"),
    (re.compile(r"cisco"), "network device"),
    (re.compile(r"ubuntu|debian|vsftpd|proftpd|pure-ftpd|postfix|exim|qmail|dovecot|cyrus|"
                  r"openssh_.*(ubuntu|debian)|busybox|lighttpd|apache.*\(debian\)|linux"), "Linux/Unix"),
)

#: Process-wide cache of the ICMP echo capability check (None = not checked yet).
_ICMP_ECHO_CAPABLE: bool | None = None


def initial_ttl_for(observed: int) -> int | None:
    """Map an observed TTL to the most likely initial TTL (64/128/255).

    observed = initial_ttl - hops, and hops stay small on LANs; the smallest
    standard initial TTL that still explains the observation wins.
    """
    for initial in (64, 128, 255):
        if 0 <= initial - observed <= 40:
            return initial
    return None


def classify_banner(banner: str) -> str | None:
    """OS family suggested by a service banner, or None when nothing matches."""
    text = banner.lower()
    for pattern, family in _BANNER_PATTERNS:
        if pattern.search(text):
            return family
    return None


def _open_ping_socket() -> socket.socket | None:
    """Open an ICMP echo socket: raw when privileged, DGRAM ping socket otherwise."""
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        pass
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return None


def _echo_request(ident: int, seq: int = 0) -> bytes:
    """Build an ICMP echo request packet (RFC 1071 checksum)."""
    payload = struct.pack("!d", time.time()) + bytes(56)
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    total = 0
    data = header + payload
    if len(data) % 2:
        data += b"\x00"
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    chk = ~total & 0xFFFF
    return struct.pack("!BBHHH", 8, 0, socket.htons(chk), ident, seq) + payload


def _probe_ttl_once(host: str, timeout: float, ident: int) -> int | None:
    """Send one echo request and return the reply's TTL, or None."""
    sock = _open_ping_socket()
    if sock is None:
        return None
    try:
        sock.settimeout(timeout)
        try:
            sock.sendto(_echo_request(ident), (host, 0))
        except OSError:
            return None
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            try:
                if sock.type == socket.SOCK_RAW:
                    data = sock.recv(65535)
                    ttl = _ttl_from_raw(data, ident)
                else:
                    data, ancdata, _flags, _addr = sock.recvmsg(65535, socket.CMSG_SPACE(4))
                    ttl = _ttl_from_cmsg(ancdata)
                    if ttl is None:
                        # No TTL cmsg on this platform: a reply arrived, but the
                        # TTL is invisible — treat as "capable but unknown".
                        return -1
            except (TimeoutError, OSError):
                return None
            if ttl is not None and ttl >= 0:
                return ttl
    finally:
        sock.close()


#: socket.IP_RECVTTL exists only on some platforms (Linux: 25); fall back to
#: the Linux value so the module imports everywhere (macOS never delivers the
#: cmsg, so the TTL probe degrades gracefully there).
_IP_RECVTTL: int = getattr(socket, "IP_RECVTTL", 25)


def _ttl_from_raw(data: bytes, ident: int) -> int | None:
    """Extract the TTL from a raw-socket ICMP receive (IP header + payload)."""
    if len(data) < 28:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 8:
        return None
    icmp_type = data[ihl]
    if icmp_type != 0:  # echo reply only
        return None
    recv_ident = struct.unpack("!H", data[ihl + 4 : ihl + 6])[0]
    if recv_ident != ident:
        return None
    return data[8]  # TTL field of the IP header


def _ttl_from_cmsg(ancdata: list[tuple[int, int, bytes]]) -> int | None:
    """Extract the TTL from recvmsg control messages (IP_RECVTTL)."""
    for level, typ, cmsg in ancdata:
        if level == socket.IPPROTO_IP and typ == _IP_RECVTTL and cmsg:
            return cmsg[0]
    return None


def _check_icmp_echo(timeout: float) -> bool:
    """One-shot capability check: can this process receive ICMP echo replies?

    Probes the loopback address once; the result is cached process-wide so
    platforms without unprivileged ICMP (e.g. macOS as a normal user) skip
    the TTL heuristic entirely instead of wasting a timeout per target.
    """
    global _ICMP_ECHO_CAPABLE
    if _ICMP_ECHO_CAPABLE is not None:
        return _ICMP_ECHO_CAPABLE
    ident = (os.getpid() & 0xFFFF) | 0x8000  # keep clear of typical pids
    ttl = _probe_ttl_once("127.0.0.1", max(timeout, 0.05), ident)
    _ICMP_ECHO_CAPABLE = ttl is not None
    logger.debug("osfingerprint: ICMP echo capability check -> %s", _ICMP_ECHO_CAPABLE)
    return _ICMP_ECHO_CAPABLE


class OsFingerprintModule(ScanModule):
    """Estimate the target's OS family from IP TTL and service banners."""

    name = "osfingerprint"

    #: Ports probed for OS-revealing banners (override for testing).
    banner_ports: tuple[int, ...] = _DEFAULT_BANNER_PORTS

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # OS belongs to hosts, not ports

        # Probe waits stay inside the runner's budget (see _PROBE_TIMEOUT_FACTOR).
        timeout = max(ctx.timeout * _PROBE_TIMEOUT_FACTOR, 0.05)
        ident = os.getpid() & 0xFFFF

        # TTL probe only when the platform can actually deliver echo replies.
        # The capability check blocks on a socket timeout — run it in a
        # worker thread so the event loop (and sibling modules) stay free.
        ttl_observed: int | None = None
        if await asyncio.to_thread(_check_icmp_echo, min(timeout, 0.5)):
            try:
                ttl_observed = await asyncio.to_thread(_probe_ttl_once, target.host, timeout, ident)
            except Exception:
                logger.debug("osfingerprint: TTL probe failed on %s", target.host, exc_info=True)
            if ttl_observed is not None and ttl_observed < 0:
                ttl_observed = None  # reply seen but TTL invisible on this platform

        banners = await self._grab_banners(target.host, timeout)

        family, confidence, evidence, ttl_info = self._combine(ttl_observed, banners)
        if family is None:
            return []

        data: dict[str, object] = {
            "os_family": family,
            "confidence": confidence,
            "evidence": evidence,
        }
        if ttl_info is not None:
            data["ttl"] = ttl_info
        if banners:
            data["banners"] = {str(port): text for port, text in banners.items()}

        logger.info("osfingerprint: %s -> family=%s confidence=%s", target.host, family, confidence)
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.os_guess", family=family, confidence=confidence,
                          evidence="; ".join(evidence)),
                data=data,
            )
        ]

    async def _grab_banners(self, host: str, timeout: float) -> dict[int, str]:
        """Passively read banners from the well-known ports (port 80 gets a HEAD)."""
        results = await asyncio.gather(
            *(asyncio.to_thread(self._read_banner, host, port, timeout) for port in self.banner_ports),
            return_exceptions=True,
        )
        banners: dict[int, str] = {}
        for port, result in zip(self.banner_ports, results, strict=True):
            if isinstance(result, bytes) and result:
                banners[port] = result.decode("utf-8", errors="replace").strip()
        return banners

    @staticmethod
    def _read_banner(host: str, port: int, timeout: float) -> bytes:
        """Connect and read whatever the service sends first (HTTP: send HEAD)."""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                if port == 80:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nUser-Agent: stegolinopy\r\n\r\n")
                return sock.recv(1024)
        except OSError:
            return b""

    @staticmethod
    def _combine(
        ttl_observed: int | None, banners: dict[int, str]
    ) -> tuple[str | None, str, list[str], dict[str, object] | None]:
        """Turn raw signals into (family, confidence, evidence, ttl_info).

        Every signal votes for an OS family; the plurality wins (the TTL
        family breaks ties — it is a kernel-level fact). Confidence:
        "low" when signals contradict, "high" when TTL and banners agree,
        "medium" for a single consistent signal source.
        """
        votes: dict[str, int] = {}
        evidence: list[str] = []
        ttl_info: dict[str, object] | None = None
        banner_matched = False

        if ttl_observed is not None:
            initial = initial_ttl_for(ttl_observed)
            if initial is not None:
                ttl_family = _TTL_FAMILIES[initial]
                votes[ttl_family] = votes.get(ttl_family, 0) + 1
                ttl_info = {"observed": ttl_observed, "initial": initial, "family": ttl_family}
                evidence.append(tr("summary.os_ttl_evidence", observed=ttl_observed,
                                  initial=initial, family=ttl_family))

        for port, text in sorted(banners.items()):
            family = classify_banner(text)
            if family is not None:
                banner_matched = True
                votes[family] = votes.get(family, 0) + 1
                evidence.append(tr("summary.os_banner_evidence", port=port, banner=text[:120]))

        if not votes:
            return None, "low", evidence, ttl_info

        best = max(votes, key=lambda fam: (votes[fam], fam == _family_of(ttl_info)))
        contradictory = len(votes) > 1
        if contradictory:
            confidence = "low"
        elif ttl_info is not None and banner_matched:
            confidence = "high"
        else:
            confidence = "medium"
        return best, confidence, evidence, ttl_info


def _family_of(ttl_info: dict[str, object] | None) -> str:
    """The OS family the TTL signal suggests ("" when no TTL signal)."""
    return str(ttl_info["family"]) if ttl_info else ""
