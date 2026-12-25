"""Local discovery services probe: SSDP/UPnP, mDNS, NetBIOS name service.
Last updated: 2026-12-25 00:53

What it is for:
    Asks each target host which local discovery services it offers, using
    three unicast UDP probes that need no privileges:
      * SSDP/UPnP (UDP/1900): M-SEARCH * — routers, media servers, IoT
        devices answer with SERVER/ST/USN headers.
      * mDNS (UDP/5353): a DNS PTR query for the target's own reverse name
        (<reversed octets>.in-addr.arpa.) — macOS/Avahi hosts answer with
        their <hostname>.local name.
      * NetBIOS name service (UDP/137): a NODE STATUS REQUEST (NBSTAT,
        QTYPE 0x0021, the address->name direction of `nbtstat -A`) —
        Windows/Samba hosts answer with their registered name table and
        MAC address.
    Silence is normal on hosts that do not run these services; the module
    simply reports whatever answers.

Flow:
    1. Target has a port -> discovery services belong to hosts, not ports, [].
    2. Build the three probe packets (pure functions, unit-tested).
    3. Send/receive each probe in a worker thread (asyncio.to_thread), all
       three concurrently; UDP sockets are never privileged, but ports
       137/5353 cannot be bound by tests without root -> probe ports are
       class attributes.
    4. One Finding per service that answered; parse failures are logged and
       skipped, never fatal.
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
import socket
import struct

from stegolinopy.analysis.dns import parse_dns
from stegolinopy.analysis.parser import Layer
from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: NetBIOS service-code table (RFC 1001/1002 suffix -> human label), the
#: common subset of nbtscan's table. Keyed by (code, is_group).
_NBNS_SERVICES: dict[tuple[int, bool], str] = {
    (0x00, True): "workstation service",
    (0x00, False): "domain/group name",
    (0x01, True): "messenger service",
    (0x03, True): "messenger service",
    (0x06, True): "RAS server service",
    (0x1B, True): "domain master browser",
    (0x1C, False): "domain controllers",
    (0x1C, True): "master browser",
    (0x1D, True): "master browser",
    (0x1E, False): "browser service elections",
    (0x1F, True): "NetDDE service",
    (0x20, True): "file server service",
    (0x21, True): "RAS client service",
}


#: Fraction of the scan timeout the probes may spend waiting for replies.
#: The module must finish strictly BEFORE the runner's budget (ctx.timeout),
#: otherwise the runner cancels it and every finding — including ones from
#: responsive probes — is lost. A silent probe must not veto a finding from
#: a responsive sibling; 20% headroom absorbs the scheduling overhead.
_PROBE_TIMEOUT_FACTOR = 0.8


def _is_ipv4(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def build_nbns_query(trn_id: int) -> bytes:
    """Build a NetBIOS NODE STATUS REQUEST (NBSTAT) for the wildcard name '*'.

    Wire format (RFC 1001/1002, as sent by nbtscan): 50 bytes —
    DNS-style header, the mangled question name (0x20 length byte + 32
    first-level-encoded bytes + root), QTYPE 0x0021, QCLASS 0x0001.
    """
    question = b"\x20" + _mangle_name("*") + b"\x00"
    header = struct.pack("!HHHHHH", trn_id, 0x0010, 1, 0, 0, 0)
    return header + question + struct.pack("!HH", 0x0021, 0x0001)


def _mangle_name(name: str) -> bytes:
    """RFC 1001/1002 first-level encoding (Samba's name_mangle).

    Each of the 16 name bytes becomes two 'A'-based characters: the high and
    low nibble map onto 0x41..0x50. '*' encodes as 'CK', NUL as 'AA'.
    """
    buf = name.encode("ascii", errors="replace").upper()[:15].ljust(16, b"\x00")
    out = bytearray()
    for ch in buf:
        out.append(0x41 + ((ch >> 4) & 0x0F))
        out.append(0x41 + (ch & 0x0F))
    return bytes(out)


def _skip_dns_name(data: bytes, pos: int) -> int:
    """Return the offset just past a DNS name field (question or RR name).

    DNS names are a sequence of length-prefixed labels ending in a root
    label (0x00); a length byte with the 0xC0 mask is a compression
    pointer (RFC 1035 §4.1.4) and occupies two bytes. NBNS uses
    first-level-encoded names, but the label framing is identical.
    """
    while pos < len(data):
        length = data[pos]
        if length & 0xC0:
            return pos + 2  # compression pointer
        if length == 0:
            return pos + 1  # root label terminates the name
        pos += 1 + length
    raise ValueError("NBNS response ends inside a DNS name")


def parse_nbns_response(data: bytes, expect_trn_id: int) -> tuple[list[dict[str, object]], str]:
    """Parse an NBNS name-service response into (names, mac).

    The packet is walked structurally (RFC 1035): the question section is
    skipped label by label, then each answer RR's fixed header (type,
    class, ttl, rdlength) is consumed, so the first RR's RDATA is found
    however the responder framed the names. Each name entry inside the
    RDATA is 18 bytes: 15 ASCII name characters + service code + a
    2-byte flags field whose 0x80 bit marks group names (the nbtscan
    convention). Raises ValueError on malformed input.
    """
    if len(data) < 12:
        raise ValueError("NBNS response shorter than DNS header (12 bytes)")
    trn_id, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if trn_id != expect_trn_id:
        raise ValueError(f"NBNS transaction ID mismatch: 0x{trn_id:04x} != 0x{expect_trn_id:04x}")

    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(data, pos)
        pos += 4  # QTYPE + QCLASS
        if pos > len(data):
            raise ValueError("NBNS response ends inside the question section")

    rdata = b""
    for i in range(ancount):
        pos = _skip_dns_name(data, pos)
        if pos + 10 > len(data):
            raise ValueError("NBNS response ends inside an answer RR header")
        _rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        if i == 0:
            rdata = data[pos : pos + rdlength]
        pos += rdlength
        if pos > len(data):
            raise ValueError("NBNS response ends inside an answer RDATA")

    names: list[dict[str, object]] = []
    if not rdata:
        return names, ""
    num_names = rdata[0]
    pos = 1  # skip the num_names byte inside the RDATA
    for _ in range(num_names):
        if pos + 18 > len(rdata):
            break
        entry = rdata[pos : pos + 18]
        pos += 18
        name = entry[0:15].decode("ascii", errors="replace").rstrip()
        if not name:
            continue
        code = entry[15]
        is_group = bool(entry[16] & 0x80)
        names.append(
            {
                "name": name,
                "service_code": f"0x{code:02x}",
                "service": _NBNS_SERVICES.get((code, is_group), f"code 0x{code:02x}"),
                "group": is_group,
            }
        )
    mac = ""
    if pos + 6 <= len(rdata):
        mac = ":".join(f"{b:02x}" for b in rdata[pos : pos + 6])
    return names, mac


def build_mdns_ptr_query(trn_id: int, ipv4: str) -> bytes:
    """Build a DNS PTR query for an IPv4 address's reverse name (in-addr.arpa)."""
    octets = ipv4.split(".")
    if len(octets) != 4:
        raise ValueError(f"not an IPv4 address: {ipv4!r}")
    qname = ".".join(reversed(octets)) + ".in-addr.arpa"
    encoded = b""
    for label in qname.split("."):
        encoded += bytes([len(label)]) + label.encode("ascii")
    encoded += b"\x00"
    header = struct.pack("!HHHHHH", trn_id, 0x0000, 1, 0, 0, 0)
    return header + encoded + struct.pack("!HH", 12, 1)  # QTYPE PTR, QCLASS IN


def _extract_ptr_names(tree: Layer) -> list[str]:
    """Pull PTR record targets out of a parse_dns() layer tree."""
    names: list[str] = []
    for child in tree.children:
        fields = {f.name: f.value for f in child.fields}
        if fields.get("Type") == "PTR" and fields.get("Target"):
            names.append(fields["Target"])
    return names


def parse_ssdp_response(data: bytes) -> dict[str, str]:
    """Parse an SSDP/UPnP response's headers (case-insensitive keys)."""
    text = data.decode("utf-8", errors="replace")
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().upper()] = value.strip()
    return headers


def _udp_exchange(payload: bytes, addr: tuple[str, int], timeout: float) -> list[bytes]:
    """Send one UDP probe and return its first reply ([] when silent).

    Returns as soon as a reply arrives — the full timeout is only spent on
    silent probes, so responsive services keep the module well inside the
    runner's budget (see _PROBE_TIMEOUT_FACTOR).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(payload, addr)
        except OSError:
            return []
        try:
            return [sock.recvfrom(65535)[0]]
        except (TimeoutError, OSError):
            return []


class DiscoveryModule(ScanModule):
    """Probe a host's SSDP, mDNS and NetBIOS name service discovery ports."""

    name = "discovery"

    # Probe ports are class attributes so tests can point them at local
    # servers on unprivileged ports (137/5353 need root to bind).
    ssdp_port: int = 1900
    mdns_port: int = 5353
    nbns_port: int = 137

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # discovery services belong to hosts, not ports

        # Probe waits stay inside the runner's budget (see _PROBE_TIMEOUT_FACTOR).
        timeout = max(ctx.timeout * _PROBE_TIMEOUT_FACTOR, 0.05)
        findings: list[Finding] = []

        results = await asyncio.gather(
            asyncio.to_thread(self._probe_ssdp, target, timeout),
            asyncio.to_thread(self._probe_mdns, target, timeout),
            asyncio.to_thread(self._probe_nbns, target, timeout),
            return_exceptions=True,
        )
        for name, result in zip(("ssdp", "mdns", "netbios"), results, strict=True):
            if isinstance(result, BaseException):
                logger.debug("discovery: %s probe failed on %s: %s", name, target.host, result)
                continue
            findings.extend(result)
        if findings:
            logger.info("discovery: %s -> %d finding(s)", target.host, len(findings))
        return findings

    # -- individual probes (blocking, run in worker threads) ------------------

    def _probe_ssdp(self, target: Target, timeout: float) -> list[Finding]:
        host = target.host
        request = (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b'MAN: "ssdp:discover"\r\n'
            b"ST: ssdp:all\r\n"
            b"MX: 2\r\n\r\n"
        )
        findings: list[Finding] = []
        for data in _udp_exchange(request, (host, self.ssdp_port), timeout):
            headers = parse_ssdp_response(data)
            if not headers.get("ST") and not headers.get("SERVER"):
                continue  # not an SSDP response
            server = headers.get("SERVER", "")
            st = headers.get("ST", "")
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.discovery_ssdp", server=server or "(none)", st=st or "(none)"),
                    data={
                        "service": "ssdp",
                        "server": server,
                        "st": st,
                        "usn": headers.get("USN", ""),
                        "headers": headers,
                    },
                    capture=data,
                )
            )
        return findings

    def _probe_mdns(self, target: Target, timeout: float) -> list[Finding]:
        host = target.host
        if not _is_ipv4(host):
            return []  # the reverse-name query needs an IPv4 literal
        trn_id = 0x0000
        try:
            query = build_mdns_ptr_query(trn_id, host)
        except ValueError:
            return []
        findings: list[Finding] = []
        for data in _udp_exchange(query, (host, self.mdns_port), timeout):
            try:
                names = _extract_ptr_names(parse_dns(data))
            except Exception:
                logger.debug("discovery: unparsable mDNS response from %s", host, exc_info=True)
                continue
            if not names:
                continue
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.discovery_mdns", names=", ".join(names)),
                    data={"service": "mdns", "ptr_names": names},
                    capture=data,
                )
            )
        return findings

    def _probe_nbns(self, target: Target, timeout: float) -> list[Finding]:
        host = target.host
        trn_id = (os.getpid() * 2654435761) & 0xFFFF
        query = build_nbns_query(trn_id)
        findings: list[Finding] = []
        for data in _udp_exchange(query, (host, self.nbns_port), timeout):
            try:
                names, mac = parse_nbns_response(data, trn_id)
            except ValueError as exc:
                logger.debug("discovery: malformed NBNS response from %s: %s", host, exc)
                continue
            if not names and not mac:
                continue
            summary_names = ", ".join(str(n["name"]) for n in names[:5])
            if len(names) > 5:
                summary_names += ", ..."
            findings.append(
                Finding(
                    module=self.name,
                    target=target,
                    severity="info",
                    summary=tr("summary.discovery_netbios", count=len(names), names=summary_names or "(none)"),
                    data={"service": "netbios", "names": names, "mac": mac},
                    capture=data,
                )
            )
        return findings
