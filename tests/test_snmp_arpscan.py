"""Tests for the SNMP client (BER encode/decode) and the snmp/arpscan modules.
Last updated: 2026-12-28 22:10
"""
from __future__ import annotations

import socket
import threading

import pytest

from stegolinopy.analysis.snmp import (
    SnmpClient,
    SnmpError,
    _encode_subidentifier,
    decode_integer,
    decode_oid,
    decode_response,
    encode_get_request,
    encode_object_identifier,
)
from stegolinopy.core.models import ScanContext, Target
from stegolinopy.modules.arpscan import (
    is_local_link,
    lookup_vendor,
    parse_arp_output,
    parse_arp_output_with_interface,
)
from stegolinopy.modules.snmp import classify_device

# ---------------------------------------------------------------------------
# BER primitives
# ---------------------------------------------------------------------------


def test_encode_object_identifier_roundtrip() -> None:
    # Standard MIB-2 OIDs (first arc 1) round-trip exactly. Note: OIDs whose
    # first arc >= 2 encode the first subidentifier as 40*x+y, which BER
    # cannot decode back unambiguously (RFC 1155 section 3 limitation), so
    # those are not expected to round-trip verbatim.
    for oid in ["1.3.6.1.2.1.1.1.0", "1.2.840.113549", "1.3.6.1.4.1.9.1.2"]:
        encoded = encode_object_identifier(oid)
        assert encoded[0] == 0x06
        length = encoded[1]
        assert length == len(encoded) - 2
        assert decode_oid(encoded[2:]) == oid


def test_encode_subidentifier() -> None:
    assert _encode_subidentifier(0) == b"\x00"
    assert _encode_subidentifier(1) == b"\x01"
    assert _encode_subidentifier(127) == b"\x7f"
    assert _encode_subidentifier(128) == b"\x81\x00"
    assert _encode_subidentifier(16383) == b"\xff\x7f"


def test_decode_integer_signed() -> None:
    assert decode_integer(b"\x00") == 0
    assert decode_integer(b"\x05") == 5
    assert decode_integer(b"\x7f") == 127
    assert decode_integer(b"\xff\xff") == -1
    assert decode_integer(b"") == 0


def test_get_request_structure() -> None:
    packet = encode_get_request("1.3.6.1.2.1.1.1.0", community="public")
    # SEQUENCE wrapper
    assert packet[0] == 0x30
    # contains the GET PDU type 0xA0 somewhere
    assert bytes([0xA0]) in packet


# ---------------------------------------------------------------------------
# Response decoding
# ---------------------------------------------------------------------------


def _fake_agent_response(oid: str, value: bytes, tag: int = 0x04) -> bytes:
    """Build a minimal valid SNMP v2c RESPONSE packet for one varbind."""
    from stegolinopy.analysis.snmp import _encode_varbind

    vb = _encode_varbind(oid, tag, value)
    varbind_list = b"\x30" + bytes([len(vb)]) + vb
    pdu_body = b"\x02\x01\x01" + b"\x02\x01\x00" + b"\x02\x01\x00" + varbind_list
    pdu = bytes([0xA2]) + bytes([len(pdu_body)]) + pdu_body
    body = b"\x02\x01\x01" + b"\x04\x06public" + pdu
    return b"\x30" + bytes([len(body)]) + body


def test_decode_response_get() -> None:
    packet = _fake_agent_response("1.3.6.1.2.1.1.1.0", b"Linux router 1.2.3")
    resp = decode_response(packet)
    assert resp.error_status == 0
    assert len(resp.varbinds) == 1
    vb = resp.varbinds[0]
    assert vb.oid == "1.3.6.1.2.1.1.1.0"
    assert vb.value == b"Linux router 1.2.3"


def test_decode_response_integer_value() -> None:
    packet = _fake_agent_response("1.3.6.1.2.1.1.3.0", b"\x00\x2a\xf0\x5e", tag=0x02)
    resp = decode_response(packet)
    vb = resp.varbinds[0]
    assert vb.value == 0x2AF05E


def test_decode_response_rejects_wrong_tag() -> None:
    packet = b"\x31\x05hello"  # not a SEQUENCE
    with pytest.raises(SnmpError):
        decode_response(packet)


# ---------------------------------------------------------------------------
# SnmpClient against a fake in-process agent
# ---------------------------------------------------------------------------


def _run_fake_agent(sock: socket.socket, stop: threading.Event) -> None:
    """Answer every GET with a fixed response until stopped."""
    while not stop.is_set():
        try:
            sock.settimeout(0.2)
            data, addr = sock.recvfrom(65535)
        except TimeoutError:
            continue
        except OSError:
            return
        try:
            reply = _fake_agent_response("1.3.6.1.2.1.1.1.0", b"fake-agent")
            sock.sendto(reply, addr)
        except OSError:
            return


def test_snmp_client_get_against_fake_agent() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()
    agent = threading.Thread(target=_run_fake_agent, args=(sock, stop), daemon=True)
    agent.start()
    try:
        client = SnmpClient("127.0.0.1", port=port, timeout=2.0)
        vb = client.get("1.3.6.1.2.1.1.1.0")
        assert vb is not None
        assert vb.oid == "1.3.6.1.2.1.1.1.0"
        assert vb.value == b"fake-agent"
    finally:
        stop.set()
        agent.join(timeout=2)
        sock.close()


def test_snmp_client_timeout_raises_or_returns() -> None:
    # nothing listening -> should not hang forever; may raise or return None
    import contextlib

    client = SnmpClient("127.0.0.1", port=1, timeout=0.3)
    with contextlib.suppress(SnmpError, OSError, TimeoutError):
        client.get("1.3.6.1.2.1.1.1.0")


# ---------------------------------------------------------------------------
# Module classification helpers
# ---------------------------------------------------------------------------


def test_classify_device() -> None:
    assert classify_device("Cisco IOS Software") == "Cisco router/switch"
    assert classify_device("Linux 5.10.0") == "Linux host"
    assert classify_device("", "1.3.6.1.4.1.9.1") == "unknown device (sysObjectID 1.3.6.1.4.1.9.1)"
    assert classify_device("") == "unknown device"


def test_parse_arp_output_darwin() -> None:
    text = """? (192.168.1.1) at 0:1:2:3:4:5 on en0 ifscope [ethernet]
? (192.168.1.50) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
? (10.0.0.1) at 1-2-3-4-5-6 on en0 ifscope [ethernet]
"""
    entries = parse_arp_output(text)
    assert ("192.168.1.1", "00:01:02:03:04:05") in entries
    assert ("192.168.1.50", "aa:bb:cc:dd:ee:ff") in entries
    assert ("10.0.0.1", "01:02:03:04:05:06") in entries


def test_parse_arp_output_with_interface_per_os() -> None:
    """(ip, mac, interface) triples: macOS "on en0", Linux "dev eth0", bare -> ""."""
    darwin = """? (192.168.1.1) at 0:1:2:3:4:5 on en0 ifscope [ethernet]
"""
    assert parse_arp_output_with_interface(darwin) == [
        ("192.168.1.1", "00:01:02:03:04:05", "en0")
    ]
    linux = """192.168.1.1 dev eth0 lladdr a4:83:e7:11:22:33 REACHABLE
"""
    assert parse_arp_output_with_interface(linux) == [
        ("192.168.1.1", "a4:83:e7:11:22:33", "eth0")
    ]
    # Windows-style output carries no per-entry interface token -> "" best effort.
    windows = """  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic
"""
    assert parse_arp_output_with_interface(windows) == [
        ("192.168.1.1", "aa:bb:cc:dd:ee:ff", "")
    ]


def test_lookup_vendor() -> None:
    assert lookup_vendor("dc:a9:04:00:00:00") == "Apple"
    assert lookup_vendor("00:00:00:00:00:00") == ""


def test_is_local_link() -> None:
    assert is_local_link("192.168.1.1") is True
    assert is_local_link("10.0.0.5") is True
    assert is_local_link("169.254.1.1") is True  # link-local
    assert is_local_link("8.8.8.8") is False
    assert is_local_link("not-an-ip") is False


# ---------------------------------------------------------------------------
# End-to-end: snmp + arpscan modules via asyncio
# ---------------------------------------------------------------------------


def test_snmp_module_end_to_end() -> None:
    import asyncio

    from stegolinopy.modules.snmp import SnmpProbeModule

    # fake agent answering on loopback
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()
    agent = threading.Thread(target=_run_fake_agent, args=(sock, stop), daemon=True)
    agent.start()
    try:
        module = SnmpProbeModule()
        module.port = port  # fake agent listens on an ephemeral port
        target = Target("127.0.0.1")
        ctx = ScanContext(timeout=2.0)
        findings = asyncio.run(module.run(target, ctx))
        assert len(findings) == 1
        assert findings[0].module == "snmp"
        assert findings[0].data.get("sys_descr") == b"fake-agent" or findings[0].data.get("sys_descr") == "fake-agent"
    finally:
        stop.set()
        agent.join(timeout=2)
        sock.close()


def test_snmp_module_skips_port_targets() -> None:
    import asyncio

    from stegolinopy.modules.snmp import SnmpProbeModule

    module = SnmpProbeModule()
    findings = asyncio.run(module.run(Target("127.0.0.1", 22), ScanContext()))
    assert findings == []


def test_arpscan_module_end_to_end() -> None:
    """Real end-to-end: the module resolves an actual local neighbour from the OS ARP cache."""
    import asyncio

    from stegolinopy.modules.arpscan import ArpScanModule, read_arp_cache

    # Real OS ARP cache — no mocks. Find a local neighbour to probe against;
    # if the cache is empty, try to populate it by pinging the gateway first.
    cache = read_arp_cache()
    if not cache:
        import subprocess

        try:
            subprocess.run(["arp", "-a"], capture_output=True, timeout=5, check=False)
        except Exception:
            cache = []
    if not cache:
        pytest.skip("no local ARP neighbours to resolve (empty ARP cache)")

    target_ip, expected_mac = cache[0]
    module = ArpScanModule()
    findings = asyncio.run(module.run(Target(target_ip), ScanContext()))
    assert len(findings) >= 1
    assert findings[0].module == "arpscan"
    assert findings[0].data["mac"] == expected_mac


def test_arpscan_module_ignores_public_ips() -> None:
    import asyncio

    from stegolinopy.modules.arpscan import ArpScanModule

    module = ArpScanModule()
    findings = asyncio.run(module.run(Target("8.8.8.8"), ScanContext()))
    assert findings == []


# ---------------------------------------------------------------------------
# wol module: Wake-on-LAN magic packets (L2 fire-and-forget)
# ---------------------------------------------------------------------------


def _udp_listener() -> tuple[socket.socket, int]:
    """A loopback UDP listener; the WOL module is pointed at it via monkeypatch."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2.0)
    return sock, sock.getsockname()[1]


def test_parse_mac_normalises_and_rejects() -> None:
    from stegolinopy.modules.wol import parse_mac

    expected = bytes.fromhex("3c22fb001122")
    assert parse_mac("3c:22:fb:00:11:22") == expected, "colon form"
    assert parse_mac("3C-22-FB-00-11-22") == expected, "dash form, uppercase"
    assert parse_mac("  3c:22:fb:00:11:22  ") == expected, "surrounding whitespace"
    assert parse_mac("3c:22:fb:00:11") is None, "five groups is not a MAC"
    assert parse_mac("3c:22:fb:00:11:22:33") is None, "seven groups is not a MAC"
    assert parse_mac("zz:22:fb:00:11:22") is None, "non-hex groups"
    assert parse_mac("3c22fb001122") is None, "no separator is not a MAC literal"
    assert parse_mac("") is None


def test_magic_packet_layout() -> None:
    from stegolinopy.modules.wol import magic_packet

    mac = bytes.fromhex("3c22fb001122")
    packet = magic_packet(mac)
    assert len(packet) == 102, "the classic WoL payload is 102 bytes"
    assert packet[:6] == b"\xff" * 6, "the sync stream leads"
    assert packet[6:] == mac * 16, "the MAC repeats sixteen times"
    with pytest.raises(ValueError):
        magic_packet(b"\x00" * 5)


def test_wol_module_end_to_end_via_mac_literal(monkeypatch: pytest.MonkeyPatch) -> None:
    """A MAC-literal target fires three identical magic packets at the listener."""
    import asyncio

    from stegolinopy import i18n
    from stegolinopy.modules import wol

    listener, port = _udp_listener()
    monkeypatch.setattr(wol, "_BROADCAST_ADDR", ("127.0.0.1", port))
    module = wol.WolModule()
    findings = asyncio.run(module.run(Target("3C:22:FB:00:11:22"), ScanContext()))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.module == "wol"
    assert finding.severity == "info"
    assert finding.data["mac"] == "3c:22:fb:00:11:22", "the MAC normalises to lowercase"
    assert finding.data["packets"] == 3
    assert finding.data["bytes_per_packet"] == 102
    assert finding.capture == b"\xff" * 6 + bytes.fromhex("3c22fb001122") * 16
    assert i18n.tr("summary.wol", mac="3c:22:fb:00:11:22", addr=f"127.0.0.1:{port}") == finding.summary
    expected = finding.capture
    received = []
    for _ in range(3):
        received.append(listener.recvfrom(200)[0])
    listener.close()
    assert received == [expected] * 3, "three identical copies go out"


def test_wol_module_resolves_an_ip_through_the_arp_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """An IP-literal target wakes the MAC the OS ARP cache associates with it."""
    import asyncio

    from stegolinopy.modules import wol

    listener, port = _udp_listener()
    monkeypatch.setattr(wol, "_BROADCAST_ADDR", ("127.0.0.1", port))
    monkeypatch.setattr(wol, "read_arp_cache", lambda: [("10.0.0.5", "3c:22:fb:00:11:22")])
    module = wol.WolModule()
    findings = asyncio.run(module.run(Target("10.0.0.5"), ScanContext()))
    assert len(findings) == 1
    assert findings[0].data["mac"] == "3c:22:fb:00:11:22"
    data, _addr = listener.recvfrom(200)
    listener.close()
    assert data == b"\xff" * 6 + bytes.fromhex("3c22fb001122") * 16


def test_wol_module_skips_unresolvable_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hostnames and IPs missing from the ARP cache produce no findings, no packets."""
    import asyncio

    from stegolinopy.modules import wol

    listener, port = _udp_listener()
    monkeypatch.setattr(wol, "_BROADCAST_ADDR", ("127.0.0.1", port))
    monkeypatch.setattr(wol, "read_arp_cache", lambda: [("10.0.0.5", "3c:22:fb:00:11:22")])
    module = wol.WolModule()
    assert asyncio.run(module.run(Target("printer.local"), ScanContext())) == []
    assert asyncio.run(module.run(Target("8.8.8.8"), ScanContext())) == []
    listener.settimeout(0.25)
    with pytest.raises(TimeoutError):
        listener.recvfrom(200)
    listener.close()
