"""Tests for the detail modules: rdns, osfingerprint and discovery.
Last updated: 2026-12-25 00:53

What it is for:
    Unit-tests the pure protocol builders/parsers (NBNS query/response,
    mDNS PTR query, TTL heuristics, banner classification) and runs the
    three modules end-to-end against real loopback servers (no mocks for
    the network paths; resolver calls are monkeypatched because they
    depend on the ambient DNS setup).

Flow:
    Pure-function tests first, then end-to-end tests that follow the
    test_snmp_arpscan.py pattern: real local servers, asyncio.run on the
    module, port overrides via instance attributes.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib
import socket
import struct
import threading

import pytest

from stegolinopy.core.models import ScanContext, Target
from stegolinopy.modules import discovery as discovery_mod
from stegolinopy.modules import osfingerprint as osf_mod
from stegolinopy.modules.discovery import (
    DiscoveryModule,
    _mangle_name,
    build_mdns_ptr_query,
    build_nbns_query,
    parse_nbns_response,
    parse_ssdp_response,
)
from stegolinopy.modules.osfingerprint import OsFingerprintModule, classify_banner, initial_ttl_for
from stegolinopy.modules.rdns import RdnsModule, _is_ip

LOOPBACK = "127.0.0.1"


def _run_module(module, target: Target, timeout: float = 1.0):
    return asyncio.run(module.run(target, ScanContext(timeout=timeout)))


# ---------------------------------------------------------------------------
# rdns
# ---------------------------------------------------------------------------


def test_rdns_is_ip() -> None:
    assert _is_ip("127.0.0.1")
    assert _is_ip("192.168.1.1")
    assert not _is_ip("localhost")
    assert not _is_ip("example.com")


def test_rdns_module_ip_target(monkeypatch) -> None:
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: ("router.lan", [ip], []))
    monkeypatch.setattr(socket, "gethostbyname", lambda name: "192.168.1.1")
    findings = _run_module(RdnsModule(), Target("192.168.1.1"))
    assert len(findings) == 1
    assert findings[0].module == "rdns"
    assert findings[0].data["hostname"] == "router.lan"
    assert findings[0].data["addresses"] == ["192.168.1.1"]
    assert "router.lan" in findings[0].summary


def test_rdns_module_hostname_target(monkeypatch) -> None:
    calls: list[str] = []

    def fake_gethostbyname(name: str) -> str:
        calls.append(name)
        return "10.0.0.5"

    monkeypatch.setattr(socket, "gethostbyname", fake_gethostbyname)
    findings = _run_module(RdnsModule(), Target("printer.lan"))
    assert len(findings) == 1
    assert findings[0].data["addresses"] == ["10.0.0.5"]
    assert calls == ["printer.lan"]
    assert "hostname" not in findings[0].data  # forward-only path


def test_rdns_module_skips_port_targets() -> None:
    assert _run_module(RdnsModule(), Target("127.0.0.1", 80)) == []


def test_rdns_module_resolver_failure_is_silent(monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "gethostbyaddr", fail)
    monkeypatch.setattr(socket, "gethostbyname", fail)
    assert _run_module(RdnsModule(), Target("192.0.2.1")) == []


def test_rdns_module_deadline_bounds_hanging_resolver(monkeypatch) -> None:
    """A resolver that hangs far beyond the budget must not stall the scan.

    System resolvers can block for tens of seconds (observed on macOS);
    the daemon-thread deadline keeps the module responsive and lets the
    process exit without waiting for the hung lookup.
    """
    import time as _time

    def hang(*_args, **_kwargs):
        _time.sleep(5)  # far beyond the test budget
        return ("slow.lan", [], [])

    monkeypatch.setattr(socket, "gethostbyaddr", hang)
    monkeypatch.setattr(socket, "gethostbyname", hang)
    t0 = _time.monotonic()
    findings = _run_module(RdnsModule(), Target("192.0.2.1"), timeout=0.2)
    elapsed = _time.monotonic() - t0
    assert findings == []  # result discarded when the deadline passes
    assert elapsed < 2.0  # bounded by the deadline, not by the resolver


# ---------------------------------------------------------------------------
# osfingerprint: pure functions
# ---------------------------------------------------------------------------


def test_initial_ttl_for() -> None:
    assert initial_ttl_for(64) == 64
    assert initial_ttl_for(63) == 64  # one hop away
    assert initial_ttl_for(127) == 128
    assert initial_ttl_for(254) == 255
    assert initial_ttl_for(20) is None  # no standard initial TTL explains it
    assert initial_ttl_for(0) is None


def test_classify_banner() -> None:
    assert classify_banner("220 Microsoft FTP Service") == "Windows"
    assert classify_banner("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0") == "Windows"
    assert classify_banner("SSH-2.0-OpenSSH_8.9 Ubuntu") == "Linux/Unix"
    assert classify_banner("220 mail.example.com ESMTP Postfix") == "Linux/Unix"
    assert classify_banner("SSH-2.0-OpenSSH_9.6") is None  # no OS hint
    assert classify_banner("") is None


def test_ttl_from_raw() -> None:
    # Synthetic raw IPv4 receive: IP header (TTL=64) + ICMP echo reply.
    ip_header = bytearray(20)
    ip_header[0] = 0x45  # IHL 20
    ip_header[8] = 64  # TTL
    packet = bytes(ip_header) + struct.pack("!BBHHH", 0, 0, 0, 0x1234, 0)
    assert osf_mod._ttl_from_raw(packet, 0x1234) == 64
    assert osf_mod._ttl_from_raw(packet, 0x9999) is None  # identifier mismatch
    assert osf_mod._ttl_from_raw(b"short", 0x1234) is None


def test_combine_confidence_levels() -> None:
    combine = OsFingerprintModule._combine

    # TTL only -> medium.
    family, confidence, evidence, ttl_info = combine(64, {})
    assert family == "Linux/Unix"
    assert confidence == "medium"
    assert ttl_info == {"observed": 64, "initial": 64, "family": "Linux/Unix"}
    assert len(evidence) == 1

    # TTL + agreeing banners -> high.
    family, confidence, evidence, _ttl = combine(128, {21: "220 Microsoft FTP Service"})
    assert family == "Windows"
    assert confidence == "high"
    assert len(evidence) == 2

    # Contradicting signals -> low.
    family, confidence, _evidence, _ttl = combine(64, {21: "220 Microsoft FTP Service"})
    assert confidence == "low"

    # No signals at all.
    family, _confidence, _evidence, ttl_info = combine(None, {})
    assert family is None
    assert ttl_info is None


# ---------------------------------------------------------------------------
# osfingerprint: end-to-end
# ---------------------------------------------------------------------------


def test_osfingerprint_module_banner_end_to_end(monkeypatch) -> None:
    """A local TCP service whose banner reveals Windows; TTL probe disabled."""
    monkeypatch.setattr(osf_mod, "_check_icmp_echo", lambda _timeout: False)

    port_cell: list[int] = []
    ready = threading.Event()
    stop = threading.Event()

    def banner_server() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((LOOPBACK, 0))
        sock.listen(4)
        sock.settimeout(0.2)
        port_cell.append(sock.getsockname()[1])
        ready.set()
        while not stop.is_set():
            try:
                conn, _addr = sock.accept()
            except (TimeoutError, OSError):
                continue
            with conn, contextlib.suppress(OSError):
                conn.sendall(b"220 Microsoft FTP Service\r\n")
        sock.close()

    thread = threading.Thread(target=banner_server, daemon=True)
    thread.start()
    assert ready.wait(timeout=2), "banner server did not start"
    port = port_cell[0]
    try:
        module = OsFingerprintModule()
        module.banner_ports = (port,)
        findings = _run_module(module, Target(LOOPBACK))
        assert len(findings) == 1
        assert findings[0].module == "osfingerprint"
        assert findings[0].data["os_family"] == "Windows"
        assert findings[0].data["confidence"] == "medium"
        assert findings[0].data["banners"][str(port)].startswith("220 Microsoft")
        assert "ttl" not in findings[0].data  # TTL probe disabled
    finally:
        stop.set()
        thread.join(timeout=2)


def test_osfingerprint_module_silent_without_signals(monkeypatch) -> None:
    monkeypatch.setattr(osf_mod, "_check_icmp_echo", lambda _timeout: False)
    module = OsFingerprintModule()
    module.banner_ports = (1,)  # nothing listens there
    assert _run_module(module, Target(LOOPBACK), timeout=0.3) == []


def test_osfingerprint_module_skips_port_targets() -> None:
    assert _run_module(OsFingerprintModule(), Target("127.0.0.1", 22)) == []


def test_osfingerprint_module_ttl_end_to_end(monkeypatch) -> None:
    """When the platform allows unprivileged ICMP, the loopback TTL is observed."""
    # Force the capability check to run for real; on platforms without
    # unprivileged ICMP it simply disables the TTL probe (and the module
    # stays silent instead of failing).
    osf_mod._ICMP_ECHO_CAPABLE = None  # reset the process-wide cache
    try:
        module = OsFingerprintModule()
        module.banner_ports = ()
        findings = _run_module(module, Target(LOOPBACK), timeout=0.5)
        if osf_mod._ICMP_ECHO_CAPABLE:
            assert len(findings) == 1
            assert findings[0].data["ttl"]["observed"] > 0
            assert findings[0].data["os_family"] in osf_mod._TTL_FAMILIES.values()
        else:
            assert findings == []
    finally:
        osf_mod._ICMP_ECHO_CAPABLE = None


# ---------------------------------------------------------------------------
# discovery: pure functions
# ---------------------------------------------------------------------------


def test_mangle_name() -> None:
    # '*' -> 'CK' plus 15 NUL bytes mangled to 'AA' pairs (nbtscan layout).
    assert _mangle_name("*") == b"CK" + b"AA" * 15
    assert len(_mangle_name("*")) == 32
    # A real name encodes nibble-wise into 'A'-'P' character pairs.
    mangled = _mangle_name("WORKGROUP")
    assert len(mangled) == 32
    assert mangled[:2] == b"FH"  # 'W' = 0x57 -> high 5 ('F'), low 7 ('H')
    # Decode back: each pair of characters holds one byte.
    decoded = bytes(
        ((mangled[i] - 0x41) << 4) | (mangled[i + 1] - 0x41) for i in range(0, 32, 2)
    )
    assert decoded.startswith(b"WORKGROUP")


def test_build_nbns_query_format() -> None:
    query = build_nbns_query(0x1234)
    assert len(query) == 50
    trn_id, flags, qd, an, nsc, ar = struct.unpack("!HHHHHH", query[:12])
    assert trn_id == 0x1234
    assert flags == 0x0010  # FL_BROADCAST, as nbtscan sends
    assert (qd, an, nsc, ar) == (1, 0, 0, 0)
    assert query[12] == 0x20  # question name length byte
    assert query[13:45] == _mangle_name("*")  # CK + AA*15
    assert query[45] == 0x00  # root label
    qtype, qclass = struct.unpack("!HH", query[46:50])
    assert qtype == 0x0021  # NBSTAT / node status request
    assert qclass == 0x0001


def _build_nbns_response(trn_id: int) -> bytes:
    """Synthetic NBNS name-service response, structurally valid per RFC 1035.

    Layout: DNS header (ancount=1), the echoed question (mangled '*'
    name + QTYPE/QCLASS), then one answer RR — NAME (echoed question
    name), TYPE, CLASS, TTL, RDLENGTH — followed by the RDATA: a
    num_names byte, the 18-byte name entries, and the station MAC.
    """

    def entry(name: bytes, code: int, flags: int) -> bytes:
        # 18-byte entry: 15 ASCII name bytes + service code + 2 flag bytes.
        # Group names carry 0x80 in the FIRST flag byte (nbtscan convention).
        assert len(name) == 15
        return name + bytes([code]) + struct.pack("!H", flags)

    entries = b""
    entries += entry(b"TESTHOST       ", 0x00, 0x0000)  # unique name
    entries += entry(b"TESTGROUP      ", 0x00, 0x8000)  # group name
    entries += entry(b"__MSBROWSE__   ", 0x1B, 0x8000)  # group (master browser)
    rdata = bytes([len(entries) // 18]) + entries + bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
    qname = b"\x20" + _mangle_name("*") + b"\x00"  # first-level-encoded '*'
    header = struct.pack("!HHHHHH", trn_id, 0x8010, 1, 1, 0, 0)
    header += qname + struct.pack("!HH", 0x0021, 0x0001)  # question section
    header += qname  # answer RR NAME (echoed, as every DNS server does)
    header += struct.pack("!HHIH", 0x0021, 0x0001, 0, len(rdata))
    return header + rdata


def test_parse_nbns_response_roundtrip() -> None:
    names, mac = parse_nbns_response(_build_nbns_response(0x1234), 0x1234)
    assert mac == "aa:bb:cc:dd:ee:ff"
    assert len(names) == 3
    by_name = {n["name"]: n for n in names}
    assert by_name["TESTHOST"]["group"] is False
    assert by_name["TESTGROUP"]["group"] is True
    assert by_name["__MSBROWSE__"]["service_code"] == "0x1b"
    assert by_name["__MSBROWSE__"]["service"] == "domain master browser"


def test_parse_nbns_response_compressed_rr_name() -> None:
    # Responders may compress the answer RR name to a pointer (0xC00C);
    # the structural walk must handle that framing like any other.
    data = bytearray(_build_nbns_response(0x1234))
    question_end = 12 + 34 + 4  # DNS header + question name + QTYPE/QCLASS
    data[question_end : question_end + 2] = b"\xc0\x0c"
    del data[question_end + 2 : question_end + 34]  # echoed name -> pointer
    names, mac = parse_nbns_response(bytes(data), 0x1234)
    assert mac == "aa:bb:cc:dd:ee:ff"
    assert len(names) == 3


def test_parse_nbns_response_rejects_bad_trn() -> None:
    with pytest.raises(ValueError, match="transaction ID"):
        parse_nbns_response(_build_nbns_response(0x1234), 0x9999)


def test_parse_nbns_response_rejects_short() -> None:
    with pytest.raises(ValueError, match="shorter than DNS header"):
        parse_nbns_response(b"too short", 0)


def _build_mdns_ptr_response(ptr_name: str, queried: str = "1.0.0.127.in-addr.arpa") -> bytes:
    """Synthetic DNS response with one PTR answer (no compression)."""

    def encode(name: str) -> bytes:
        out = b""
        for label in name.split("."):
            if label:
                out += bytes([len(label)]) + label.encode("ascii")
        return out + b"\x00"

    header = struct.pack("!HHHHHH", 0, 0x8400, 1, 1, 0, 0)
    question = encode(queried) + struct.pack("!HH", 12, 1)
    answer = encode(queried) + struct.pack("!HHIH", 12, 1, 10, len(encode(ptr_name)))
    return header + question + answer + encode(ptr_name)


def test_build_mdns_ptr_query() -> None:
    query = build_mdns_ptr_query(0, "127.0.0.1")
    from stegolinopy.analysis.dns import parse_dns

    tree = parse_dns(query)
    # The question field should name the reverse zone and PTR type
    # (the header field "Questions" must not be confused with "Question 0").
    question_fields = [f for f in tree.fields if f.name.startswith("Question ")]
    assert question_fields
    assert "1.0.0.127.in-addr.arpa" in question_fields[0].value
    assert "PTR" in question_fields[0].value
    with pytest.raises(ValueError):
        build_mdns_ptr_query(0, "not-an-ip")


def test_extract_ptr_names() -> None:
    from stegolinopy.analysis.dns import parse_dns

    tree = parse_dns(_build_mdns_ptr_response("testhost.local"))
    assert discovery_mod._extract_ptr_names(tree) == ["testhost.local"]
    # A response without PTR answers yields nothing.
    empty = struct.pack("!HHHHHH", 0, 0x8400, 0, 0, 0, 0)
    assert discovery_mod._extract_ptr_names(parse_dns(empty)) == []


def test_parse_ssdp_response() -> None:
    data = (
        b"HTTP/1.1 200 OK\r\n"
        b"CACHE-CONTROL: max-age=1800\r\n"
        b"ST: uuid:abc123\r\n"
        b"SERVER: Linux/5.4 UPnP/1.0 Test/1.0\r\n"
        b"USN: uuid:abc123\r\n\r\n"
    )
    headers = parse_ssdp_response(data)
    assert headers["ST"] == "uuid:abc123"
    assert headers["SERVER"].startswith("Linux/")
    assert headers["USN"] == "uuid:abc123"


# ---------------------------------------------------------------------------
# discovery: end-to-end against real local UDP servers
# ---------------------------------------------------------------------------


def _udp_server(responses: dict[str, bytes], stop: threading.Event) -> int:
    """Run a loopback UDP echo-ish server; returns its bound port.

    responses maps a substring found in the request to the reply bytes.
    A callable value is invoked with the request and must return bytes.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOOPBACK, 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    _UDP_PORTS.append(port)

    def serve() -> None:
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except (TimeoutError, OSError):
                continue
            reply: bytes | None = None
            for needle, value in responses.items():
                if needle.encode() in data:
                    reply = value(data) if callable(value) else value
                    break
            if reply:
                with contextlib.suppress(OSError):
                    sock.sendto(reply, addr)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port


_UDP_PORTS: list[int] = []


@pytest.fixture(autouse=True)
def _reset_udp_ports():
    _UDP_PORTS.clear()
    yield


def test_discovery_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        # SSDP: answer M-SEARCH with a synthetic response.
        ssdp_port = _udp_server(
            {
                "M-SEARCH": (
                    b"HTTP/1.1 200 OK\r\n"
                    b"ST: uuid:test-device-1\r\n"
                    b"SERVER: TestUPnP/1.0 Linux\r\n"
                    b"USN: uuid:test-device-1\r\n\r\n"
                )
            },
            stop,
        )
        # mDNS: answer any query with a PTR response. The needle matches the
        # label-encoded query ("in-addr" appears as raw ASCII between labels).
        mdns_port = _udp_server({"in-addr": lambda data: _build_mdns_ptr_response("testhost.local")}, stop)
        # NBNS: answer any query by echoing its transaction ID.
        def nbns_reply(data: bytes) -> bytes:
            trn_id = struct.unpack("!H", data[:2])[0]
            return _build_nbns_response(trn_id)

        nbns_port = _udp_server({"": nbns_reply}, stop)

        module = DiscoveryModule()
        module.ssdp_port = ssdp_port
        module.mdns_port = mdns_port
        module.nbns_port = nbns_port
        findings = _run_module(module, Target(LOOPBACK), timeout=0.4)

        services = {f.data["service"] for f in findings}
        assert services == {"ssdp", "mdns", "netbios"}
        by_service = {f.data["service"]: f for f in findings}
        assert by_service["ssdp"].data["st"] == "uuid:test-device-1"
        assert by_service["mdns"].data["ptr_names"] == ["testhost.local"]
        netbios = by_service["netbios"].data
        assert netbios["mac"] == "aa:bb:cc:dd:ee:ff"
        assert len(netbios["names"]) == 3
        for finding in findings:
            assert finding.module == "discovery"
            assert finding.severity == "info"
            assert finding.capture  # raw response bytes captured
    finally:
        stop.set()


def test_discovery_module_skips_port_targets() -> None:
    assert _run_module(DiscoveryModule(), Target("127.0.0.1", 80)) == []


def test_discovery_module_silence_is_not_an_error() -> None:
    """Probing a dead port yields no findings and never raises."""
    stop = threading.Event()
    try:
        # Bind a UDP socket, read its port, then close it: the port is dead.
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind((LOOPBACK, 0))
        dead_port = dead.getsockname()[1]
        dead.close()

        module = DiscoveryModule()
        module.ssdp_port = dead_port
        module.mdns_port = dead_port
        module.nbns_port = dead_port
        assert _run_module(module, Target(LOOPBACK), timeout=0.3) == []
    finally:
        stop.set()


def test_discovery_module_hostname_target_skips_mdns() -> None:
    """A hostname target cannot be reverse-queried via mDNS; the other probes still run."""
    stop = threading.Event()
    try:
        ssdp_port = _udp_server(
            {"M-SEARCH": b"HTTP/1.1 200 OK\r\nST: uuid:host-test\r\nSERVER: T/1.0\r\n\r\n"}, stop
        )
        module = DiscoveryModule()
        module.ssdp_port = ssdp_port
        module.mdns_port = 1  # unreachable on purpose
        module.nbns_port = 1
        findings = _run_module(module, Target("localhost"), timeout=0.3)
        assert [f.data["service"] for f in findings] == ["ssdp"]
    finally:
        stop.set()


def test_discovery_registered_in_default_registry() -> None:
    from stegolinopy.modules import default_registry

    names = default_registry().names()
    assert {"rdns", "osfingerprint", "discovery"} <= set(names)
    assert len(names) == 11
