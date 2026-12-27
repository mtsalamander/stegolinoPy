"""Tests for the detail modules: rdns, osfingerprint, discovery and the
protocol probes (sshprobe, ntpprobe, quicprobe, wsprobe, dnsprobe, smtpprobe,
ftpprobe, redisprobe, mqttprobe, modbusprobe, vncprobe, ldapprobe).
Last updated: 2026-12-27 20:32

What it is for:
    Unit-tests the pure protocol builders/parsers (NBNS query/response,
    mDNS PTR query, TTL heuristics, banner classification, SSH KEXINIT,
    NTP/QUIC/DNS responses) and runs the modules end-to-end against real
    loopback servers (no mocks for the network paths; resolver calls are
    monkeypatched because they depend on the ambient DNS setup).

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
import base64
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
from stegolinopy.modules.dnsprobe import DnsProbeModule
from stegolinopy.modules.ftpprobe import FtpProbeModule
from stegolinopy.modules.ldapprobe import LdapProbeModule
from stegolinopy.modules.modbusprobe import ModbusProbeModule
from stegolinopy.modules.mqttprobe import MqttProbeModule
from stegolinopy.modules.ntpprobe import NtpProbeModule
from stegolinopy.modules.osfingerprint import OsFingerprintModule, classify_banner, initial_ttl_for
from stegolinopy.modules.quicprobe import QuicProbeModule
from stegolinopy.modules.rdns import RdnsModule, _is_ip
from stegolinopy.modules.redisprobe import RedisProbeModule
from stegolinopy.modules.smtpprobe import SmtpProbeModule
from stegolinopy.modules.sshprobe import SshProbeModule
from stegolinopy.modules.vncprobe import VncProbeModule
from stegolinopy.modules.wsprobe import WsProbeModule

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
        if osf_mod._ICMP_ECHO_CAPABLE and not findings:
            # The capability probe succeeded but the real echo timed out under
            # load; one retry with a generous timeout keeps this deterministic.
            findings = _run_module(module, Target(LOOPBACK), timeout=2.0)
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
    assert {
        "rdns", "osfingerprint", "discovery",
        "sshprobe", "ntpprobe", "quicprobe", "wsprobe", "dnsprobe",
        "smtpprobe", "ftpprobe", "redisprobe", "mqttprobe",
        "modbusprobe", "vncprobe", "ldapprobe", "wol",
    } <= set(names)
    assert len(names) == 24


# ---------------------------------------------------------------------------
# shared helpers for the protocol-probe end-to-end tests
# ---------------------------------------------------------------------------


_TCP_PORTS: list[int] = []


@pytest.fixture(autouse=True)
def _reset_tcp_ports():
    _TCP_PORTS.clear()
    yield


def _tcp_server(handler, stop: threading.Event) -> int:
    """Run a loopback TCP server; `handler(conn)` runs per connection.

    Same contract as _udp_server: returns the bound port, daemon thread,
    handler exceptions are swallowed (a hostile/broken handler must not
    break the test runner).
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LOOPBACK, 0))
    srv.listen(8)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    _TCP_PORTS.append(port)

    def guard(h, conn: socket.socket) -> None:
        try:
            h(conn)
        except Exception:  # noqa: BLE001 - test server, errors are the client's problem
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _addr = srv.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=guard, args=(handler, conn), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port


def _build_kexinit() -> bytes:
    """A syntactically valid SSH_MSG_KEXINIT payload (message number 20)."""
    lists = [
        b"curve25519-sha256,ecdh-sha2-nistp256",  # key exchange
        b"ssh-ed25519,rsa-sha2-256",  # host key
        b"aes256-ctr,aes128-cbc",  # encryption c->s
        b"hmac-sha2-256",  # MAC c->s
        b"none",  # compression c->s
        b"",  # language c->s (empty)
        b"aes256-ctr",  # encryption s->c
        b"hmac-sha2-256",  # MAC s->c
        b"none",  # compression s->c
        b"",  # language s->c (empty)
    ]
    payload = bytearray([20])  # SSH_MSG_KEXINIT
    payload += bytes(range(16))  # deterministic cookie 00..0f
    for raw in lists:
        payload += struct.pack(">I", len(raw)) + raw
    payload += b"\x00"  # first_kex_follows = false
    payload += b"\x00\x00\x00\x00"  # reserved
    return bytes(payload)


def _ssh_frame(payload: bytes) -> bytes:
    """Wrap a KEXINIT payload in the SSH binary-packet framing (len + frame)."""
    return struct.pack(">I", len(payload) + 1) + b"\x00" + payload


def _build_ntp_response() -> bytes:
    """A 48-byte NTPv4 server response: LI=0, VN=4, mode=4, stratum 2."""
    packet = bytearray(48)
    packet[0] = (4 << 3) | 4  # leap 0, version 4, mode 4 (server)
    packet[1] = 2  # stratum
    packet[2] = 6  # poll interval
    packet[3] = 0xEA  # precision: 2^-22 s (signed byte)
    packet[12:16] = socket.inet_aton("192.0.2.1")  # reference id (stratum >= 2)
    # RFC 5905 fixed-point transmit timestamp: 4e9 whole seconds since 1900
    # live in the high 32 bits (low 32 bits = fraction, here zero).
    packet[40:48] = (4_000_000_000 << 32).to_bytes(8, "big")
    return bytes(packet)


def _build_quic_response() -> bytes:
    """A long-header Initial (version 1) packet with fixed connection IDs."""
    return (
        bytes([0xC0])  # header form 1, fixed bit set, long type 0 (Initial)
        + (1).to_bytes(4, "big")  # version: QUIC v1
        + bytes([8]) + b"\x11" * 8  # DCID
        + bytes([8]) + b"\x22" * 8  # SCID
    )


def _build_dns_response(query: bytes, address: str = "93.184.216.34") -> bytes:
    """A DNS response echoing the query's transaction ID, question and one A record."""
    tid = struct.unpack("!H", query[:2])[0]
    header = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0)  # QR/RD/RA, RCODE 0
    question = query[12:]  # qname + QTYPE/QCLASS, copied from the query
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(address)
    return header + question + answer


# ---------------------------------------------------------------------------
# sshprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_sshprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        frame = _ssh_frame(_build_kexinit())

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            buf = b""
            while b"\n" not in buf:  # consume the client identification line
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            conn.sendall(b"SSH-2.0-testserver_1.0\r\n")
            conn.sendall(frame)
            while conn.recv(4096):
                pass  # drain until the probe closes its side

        port = _tcp_server(handler, stop)
        findings = _run_module(SshProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "sshprobe"
        assert finding.severity == "info"
        assert finding.data["server_banner"] == "SSH-2.0-testserver_1.0"
        kex = finding.data["kexinit"]
        assert kex["Cookie"] == bytes(range(16)).hex()
        assert kex["Key Exchange Algorithms"] == "curve25519-sha256,ecdh-sha2-nistp256"
        assert kex["Encryption Algorithms (client->server)"] == "aes256-ctr,aes128-cbc"
        # The capture keeps the full wire exchange: banner line + the raw
        # KEXINIT binary-packet frame (length header + payload + padding).
        assert finding.capture == b"SSH-2.0-testserver_1.0\r\n" + frame
    finally:
        stop.set()


def test_sshprobe_module_ignores_non_ssh_service() -> None:
    """A non-SSH service on the port must not produce a finding."""
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            conn.sendall(b"NOTSSH 1.0\r\n")

        port = _tcp_server(handler, stop)
        assert _run_module(SshProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_sshprobe_module_skips_portless_target() -> None:
    assert _run_module(SshProbeModule(), Target(LOOPBACK)) == []


def test_sshprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(SshProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# ntpprobe: end-to-end against a real loopback UDP server
# ---------------------------------------------------------------------------


def test_ntpprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        response = _build_ntp_response()
        port = _udp_server({"": response}, stop)
        module = NtpProbeModule()
        module.port = port
        findings = _run_module(module, Target(LOOPBACK), timeout=0.4)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "ntpprobe"
        assert finding.severity == "info"
        fields = finding.data["fields"]
        assert fields["Stratum"] == "2"
        assert fields["Mode"] == "server"
        assert fields["Version"] == "4"
        assert fields["Reference Identifier"] == "192.0.2.1"
        # Fixed-point round trip: 4e9 s since 1900 -> 2026.
        assert fields["Transmit Timestamp"].startswith("2026")
        assert finding.capture == response
    finally:
        stop.set()


def test_ntpprobe_module_skips_port_targets() -> None:
    assert _run_module(NtpProbeModule(), Target(LOOPBACK, 123)) == []


def test_ntpprobe_module_silence_is_not_an_error() -> None:
    stop = threading.Event()
    try:
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind((LOOPBACK, 0))
        dead_port = dead.getsockname()[1]
        dead.close()

        module = NtpProbeModule()
        module.port = dead_port
        assert _run_module(module, Target(LOOPBACK), timeout=0.3) == []
    finally:
        stop.set()


# ---------------------------------------------------------------------------
# quicprobe: end-to-end against a real loopback UDP server
# ---------------------------------------------------------------------------


def test_quicprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        response = _build_quic_response()
        port = _udp_server({"": response}, stop)
        module = QuicProbeModule()
        module.port = port
        findings = _run_module(module, Target(LOOPBACK), timeout=0.4)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "quicprobe"
        assert finding.severity == "info"
        fields = finding.data["fields"]
        assert fields["Long Packet Type"] == "Initial"
        assert fields["Version"] == "QUIC v1 (RFC 9000)"
        assert fields["Destination CID"] == "1111111111111111"
        assert finding.capture == response
    finally:
        stop.set()


def test_quicprobe_module_skips_port_targets() -> None:
    assert _run_module(QuicProbeModule(), Target(LOOPBACK, 443)) == []


def test_quicprobe_module_ignores_non_quic_reply() -> None:
    """A server answering with non-QUIC bytes must not produce a finding."""
    stop = threading.Event()
    try:
        port = _udp_server({"": b"NOT-QUIC-AT-ALL"}, stop)
        module = QuicProbeModule()
        module.port = port
        assert _run_module(module, Target(LOOPBACK), timeout=0.4) == []
    finally:
        stop.set()


# ---------------------------------------------------------------------------
# wsprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_wsprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        captured: list[bytes] = []
        response = (
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
            b"\r\n"
        )

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            captured.append(buf)
            conn.sendall(response)
            with contextlib.suppress(OSError, TimeoutError):
                conn.recv(4096)  # observe the probe closing its side

        port = _tcp_server(handler, stop)
        findings = _run_module(WsProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "wsprobe"
        assert finding.severity == "info"
        assert finding.data["status_line"] == "HTTP/1.1 101 Switching Protocols"
        assert finding.data["websocket_upgrade"] is True
        assert finding.capture == response
        # The request the server saw must be a valid RFC 6455 handshake.
        assert len(captured) == 1
        request = captured[0]
        assert request.startswith(b"GET / HTTP/1.1\r\n")
        assert b"Upgrade: websocket\r\n" in request
        assert b"Sec-WebSocket-Version: 13\r\n" in request
        key_line = next(
            line for line in request.split(b"\r\n") if line.startswith(b"Sec-WebSocket-Key: ")
        )
        key = key_line.split(b": ", 1)[1]
        assert len(base64.b64decode(key)) == 16  # RFC 6455: 16 random bytes
    finally:
        stop.set()


def test_wsprobe_module_reports_refusal() -> None:
    """A server that declines the upgrade (400) is still reported, flagged False."""
    stop = threading.Event()
    try:
        response = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            conn.sendall(response)
            with contextlib.suppress(OSError, TimeoutError):
                conn.recv(4096)

        port = _tcp_server(handler, stop)
        findings = _run_module(WsProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        assert findings[0].data["websocket_upgrade"] is False
        assert findings[0].data["status_line"] == "HTTP/1.1 400 Bad Request"
    finally:
        stop.set()


def test_wsprobe_module_skips_portless_target() -> None:
    assert _run_module(WsProbeModule(), Target(LOOPBACK)) == []


def test_wsprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(WsProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# dnsprobe: end-to-end against a real loopback UDP server
# ---------------------------------------------------------------------------


def test_dnsprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def reply(data: bytes) -> bytes:
            received.append(data)
            return _build_dns_response(data)

        port = _udp_server({"example": reply}, stop)
        module = DnsProbeModule()
        module.port = port
        findings = _run_module(module, Target(LOOPBACK), timeout=0.4)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "dnsprobe"
        assert finding.severity == "info"
        assert finding.data["query_name"] == "example.com"
        assert finding.data["record_count"] == 1
        fields = finding.data["fields"]
        assert fields["Type"] == "Response"
        assert fields["Response Code"] == "No error"
        assert fields["Answer RRs"] == "1"
        assert fields["Question 0"] == "example.com A class 1"
        # The query on the wire must carry the label-encoded name.
        assert len(received) == 1
        assert b"\x07example\x03com\x00" in received[0]
        assert finding.capture is not None
    finally:
        stop.set()


def test_dnsprobe_module_custom_query_name() -> None:
    stop = threading.Event()
    try:
        port = _udp_server({"stegolino": lambda data: _build_dns_response(data)}, stop)
        module = DnsProbeModule()
        module.port = port
        module.query_name = "stegolino.test"
        findings = _run_module(module, Target(LOOPBACK), timeout=0.4)

        assert len(findings) == 1
        assert findings[0].data["query_name"] == "stegolino.test"
        assert findings[0].data["fields"]["Question 0"] == "stegolino.test A class 1"
    finally:
        stop.set()


def test_dnsprobe_module_skips_port_targets() -> None:
    assert _run_module(DnsProbeModule(), Target(LOOPBACK, 53)) == []


def test_dnsprobe_module_silence_is_not_an_error() -> None:
    stop = threading.Event()
    try:
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind((LOOPBACK, 0))
        dead_port = dead.getsockname()[1]
        dead.close()

        module = DnsProbeModule()
        module.port = dead_port
        assert _run_module(module, Target(LOOPBACK), timeout=0.3) == []
    finally:
        stop.set()


# ---------------------------------------------------------------------------
# smtpprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_smtpprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"220 test.local ESMTP stegolinopy-test\r\n")
            buf = b""
            while b"EHLO" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            received.append(buf)
            # RFC 5321 multi-line reply: every continuation line carries "-"
            # in the fourth position, the final line carries a space.
            conn.sendall(
                b"250-test.local\r\n"
                b"250-STARTTLS\r\n"
                b"250-AUTH PLAIN LOGIN\r\n"
                b"250 SIZE 35882496\r\n"
            )
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(SmtpProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "smtpprobe"
        assert finding.severity == "info"
        assert finding.data["greeting"] == "220 test.local ESMTP stegolinopy-test"
        assert finding.data["extensions"] == ["test.local", "STARTTLS", "AUTH", "SIZE"]
        assert "STARTTLS" in finding.data["ehlo_response"]
        # The probe must announce itself with a syntactically valid EHLO.
        assert received and received[0].startswith(b"EHLO stegolinopy\r\n")
        assert finding.capture is not None and finding.capture.startswith(b"220")
    finally:
        stop.set()


def test_smtpprobe_module_ignores_non_smtp_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"NOT-SMTP 1.0\r\n")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(SmtpProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_smtpprobe_module_skips_portless_target() -> None:
    assert _run_module(SmtpProbeModule(), Target(LOOPBACK)) == []


def test_smtpprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(SmtpProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# ftpprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_ftpprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"220 test.local FTP server (StegolinoFTPD 1.0)\r\n")
            for expected, reply in ((b"SYST", b"213 UNIX Type: L8\r\n"), (b"QUIT", b"221 Goodbye.\r\n")):
                buf = b""
                while expected not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                received.append(buf)
                conn.sendall(reply)
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(FtpProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "ftpprobe"
        assert finding.severity == "info"
        assert finding.data["greeting"] == "220 test.local FTP server (StegolinoFTPD 1.0)"
        assert finding.data["system"] == "213 UNIX Type: L8"
        assert finding.data["quit"] == "221 Goodbye."
        # Exactly the two read-only commands, in order — never USER/PASS.
        assert received == [b"SYST\r\n", b"QUIT\r\n"]
        assert finding.capture is not None and finding.capture.startswith(b"220")
    finally:
        stop.set()


def test_ftpprobe_module_ignores_non_ftp_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"NOT-FTP 1.0\r\n")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(FtpProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_ftpprobe_module_skips_portless_target() -> None:
    assert _run_module(FtpProbeModule(), Target(LOOPBACK)) == []


def test_ftpprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(FtpProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# redisprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_redisprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []
        info_payload = (
            b"# Server\r\n"
            b"redis_version:7.2.4\r\n"
            b"redis_mode:standalone\r\n"
            b"os:Linux 5.15.0\r\n"
            b"connected_clients:1\r\n"
            b"no-colon-line-is-skipped\r\n"
        )

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            buf = b""
            while b"PING" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            received.append(buf)
            conn.sendall(b"+PONG\r\n")
            buf = b""
            while b"INFO" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            received.append(buf)
            # One sendall: bulk header and payload coalesce into a single
            # TCP segment — the case a raw reader.readexactly() would
            # strand inside BoundedLineReader's buffer (see netio.py).
            conn.sendall(b"$" + str(len(info_payload)).encode() + b"\r\n" + info_payload + b"\r\n")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(RedisProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "redisprobe"
        assert finding.severity == "info"
        assert finding.data["ping"] == "+PONG"
        assert finding.data["info"]["redis_version"] == "7.2.4"
        assert finding.data["info"]["redis_mode"] == "standalone"
        assert finding.data["info"]["os"] == "Linux 5.15.0"
        assert finding.data["info"]["connected_clients"] == "1"
        assert received == [b"PING\r\n", b"INFO server\r\n"]
        assert finding.capture == b"+PONG\r\n"
    finally:
        stop.set()


def test_redisprobe_module_ignores_non_resp_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"NOT-RESP\r\n")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(RedisProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_redisprobe_module_skips_portless_target() -> None:
    assert _run_module(RedisProbeModule(), Target(LOOPBACK)) == []


def test_redisprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(RedisProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# mqttprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_mqttprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            received.append(conn.recv(4096))
            # CONNACK: fixed header 0x20, remaining length 2, session
            # present 0, return code 0 (accepted).
            conn.sendall(b"\x20\x02\x00\x00")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(MqttProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "mqttprobe"
        assert finding.severity == "info"
        assert finding.data["return_code"] == 0
        assert finding.data["return_code_name"] == "connection accepted"
        assert finding.data["session_present"] is False
        # The CONNECT must be a MQTT 3.1.1 packet with our client id.
        assert received and received[0].startswith(b"\x10")
        assert b"\x00\x04MQTT\x04" in received[0]
        assert b"stegolinopy" in received[0]
        # Capture is fixed header + body (remaining-length byte excluded).
        assert finding.capture == b"\x20\x00\x00"
    finally:
        stop.set()


def test_mqttprobe_module_decodes_rejected_connect() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            conn.sendall(b"\x20\x02\x00\x05")  # return code 5: not authorized
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(MqttProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        assert findings[0].data["return_code"] == 5
        assert findings[0].data["return_code_name"] == "not authorized"
    finally:
        stop.set()


def test_mqttprobe_module_ignores_non_mqtt_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(MqttProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_mqttprobe_module_skips_portless_target() -> None:
    assert _run_module(MqttProbeModule(), Target(LOOPBACK)) == []


def test_mqttprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(MqttProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# modbusprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_modbusprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            received.append(conn.recv(4096))
            # MBAP reply: tid 1, protocol 0, length 3 (unit + 2-byte PDU),
            # unit 0xFF, function 0x07, exception status 0x00.
            conn.sendall(b"\x00\x01\x00\x00\x00\x03\xff\x07\x00")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(ModbusProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "modbusprobe"
        assert finding.severity == "info"
        assert finding.data["unit_id"] == 0xFF
        assert finding.data["exception_status"] == 0x00
        assert "exception_code" not in finding.data
        # The request must be the documented MBAP frame with function 0x07.
        request = received[0]
        assert request[:2] == b"\x00\x01"  # transaction id
        assert request[2:4] == b"\x00\x00"  # protocol identifier
        assert request[4:6] == b"\x00\x02"  # length: unit id + PDU
        assert request[6] == 0xFF  # unit identifier
        assert request[7] == 0x07  # function code
        assert finding.capture is not None
    finally:
        stop.set()


def test_modbusprobe_module_decodes_exception_reply() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            conn.sendall(b"\x00\x01\x00\x00\x00\x03\xff\x87\x04")  # function 0x87, code 4
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(ModbusProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        assert findings[0].data["exception_code"] == 0x04
        assert "exception_status" not in findings[0].data
    finally:
        stop.set()


def test_modbusprobe_module_ignores_non_modbus_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            # Protocol identifier 1 (not 0) marks this as not Modbus TCP.
            conn.sendall(b"\x00\x01\x00\x01\x00\x03\xff\x07\x00")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(ModbusProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_modbusprobe_module_skips_portless_target() -> None:
    assert _run_module(ModbusProbeModule(), Target(LOOPBACK)) == []


def test_modbusprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(ModbusProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# vncprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def test_vncprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"RFB 003.008\n")
            received.append(conn.recv(4096))  # the echoed client version
            conn.sendall(b"\x02\x01\x02")  # 2 types: None, VNC Auth
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(VncProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "vncprobe"
        assert finding.severity == "info"
        assert finding.data["version"] == "003.008"
        assert finding.data["security_types"] == [1, 2]
        assert finding.data["security_type_names"] == [
            "None (no authentication)",
            "VNC Authentication",
        ]
        # The client must echo the server's own version greeting back.
        assert received == [b"RFB 003.008\n"]
        assert finding.capture == b"RFB 003.008\n"
    finally:
        stop.set()


def test_vncprobe_module_ignores_non_rfb_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.sendall(b"NOT-RFB-GREET!!")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(VncProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_vncprobe_module_skips_portless_target() -> None:
    assert _run_module(VncProbeModule(), Target(LOOPBACK)) == []


def test_vncprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(VncProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []


# ---------------------------------------------------------------------------
# ldapprobe: end-to-end against a real loopback TCP server
# ---------------------------------------------------------------------------


def _ber_response(result_code: int) -> bytes:
    """Hand-built BER LDAPMessage BindResponse (independent of the module).

    Layout: SEQUENCE { messageID INTEGER 1, [APPLICATION 1] BindResponse {
    resultCode ENUMERATED, matchedDN OCTET STRING "", diagnosticMessage "" } }.
    """
    bind_response = (
        bytes([0x0A, 0x01, result_code])  # resultCode ENUMERATED
        + bytes([0x04, 0x00])  # matchedDN: empty
        + bytes([0x04, 0x00])  # diagnosticMessage: empty
    )
    body = bytes([0x02, 0x01, 0x01]) + bytes([0x61, len(bind_response)]) + bind_response
    return bytes([0x30, len(body)]) + body


def test_ldapprobe_module_end_to_end() -> None:
    stop = threading.Event()
    try:
        received: list[bytes] = []

        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            received.append(conn.recv(4096))
            conn.sendall(_ber_response(0))  # success
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(LdapProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.module == "ldapprobe"
        assert finding.severity == "info"
        assert finding.data["result_code"] == 0
        assert finding.data["result_name"] == "success"
        assert finding.data["matched_dn"] == ""
        assert finding.data["diagnostic_message"] == ""
        # The request must be a BER SEQUENCE (LDAPMessage).
        assert received and received[0][:1] == b"\x30"
        assert finding.capture is not None
    finally:
        stop.set()


def test_ldapprobe_module_decodes_invalid_credentials() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            conn.sendall(_ber_response(49))  # invalid credentials
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        findings = _run_module(LdapProbeModule(), Target(LOOPBACK, port), timeout=1.0)

        assert len(findings) == 1
        assert findings[0].data["result_code"] == 49
        assert findings[0].data["result_name"] == "invalid credentials"
    finally:
        stop.set()


def test_ldapprobe_module_ignores_non_ldap_service() -> None:
    stop = threading.Event()
    try:
        def handler(conn: socket.socket) -> None:
            conn.settimeout(2.0)
            conn.recv(4096)
            conn.sendall(b"NOT-LDAP-AT-ALL\r\n")
            while conn.recv(4096):
                pass

        port = _tcp_server(handler, stop)
        assert _run_module(LdapProbeModule(), Target(LOOPBACK, port), timeout=0.5) == []
    finally:
        stop.set()


def test_ldapprobe_module_skips_portless_target() -> None:
    assert _run_module(LdapProbeModule(), Target(LOOPBACK)) == []


def test_ldapprobe_module_silent_on_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    assert _run_module(LdapProbeModule(), Target(LOOPBACK, port), timeout=0.3) == []
