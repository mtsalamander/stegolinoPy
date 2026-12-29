"""Tests for the OSI registry (core/models.py), the mapping table (analysis/osi_model.py) and Finding.osi_layer().
Last updated: 2026-12-29 18:55

What it is for:
    Verifies the OSI model data (OSI_LAYERS, LAYER_MAP, layer_of,
    osi_layer_for) and that every built-in scan module maps to the
    expected layer, including via Finding.osi_layer()/to_json().

Flow:
    Pure-data tests: check the 7 layers exist in order, LAYER_MAP covers
    every module->layer expectation, layer_of resolves protocols, and
    Finding objects carry the right layer number into JSON output.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

import json

from stegolinopy.analysis.osi_model import LAYER_MAP, layer_of
from stegolinopy.core.models import OSI_LAYERS, Finding, Target, osi_layer_for
from stegolinopy.modules import default_registry

# Every built-in module and the OSI layer its findings should live at.
_EXPECTED = {
    "portscan": 4,  # TCP connection attempts -> Transport
    "banner": 7,     # application banner -> Application
    "httpprobe": 7,  # HTTP -> Application
    "tlsprobe": 7,   # TLS handshake -> Application
    "icmp": 3,       # IP diagnostics -> Network
    "snmp": 7,       # SNMP -> Application
    "arpscan": 2,    # ARP/MAC -> Data Link
    "cve": 7,         # CVE lookup over service banners -> Application
    "rdns": 7,         # DNS PTR/A lookups -> Application
    "osfingerprint": 3,  # IP TTL heuristic -> Network
    "discovery": 7,    # SSDP/mDNS/NetBIOS discovery -> Application
    "sshprobe": 7,      # SSH banner + KEXINIT -> Application
    "ntpprobe": 7,      # NTP mode/stratum -> Application
    "quicprobe": 7,     # QUIC long header -> Application
    "wsprobe": 7,       # WebSocket upgrade handshake -> Application
    "dnsprobe": 7,      # DNS query/response -> Application
    "smtpprobe": 7,     # SMTP greeting + EHLO -> Application
    "ftpprobe": 7,      # FTP greeting + SYST -> Application
    "redisprobe": 7,     # Redis PING + INFO -> Application
    "mqttprobe": 7,      # MQTT CONNECT + CONNACK -> Application
    "modbusprobe": 7,   # Modbus TCP MBAP/PDU -> Application
    "vncprobe": 7,       # VNC RFB greeting -> Application
    "ldapprobe": 7,      # LDAP BindRequest/Response -> Application
    "wol": 2,         # WoL magic packet broadcast -> Data Link
}


def test_seven_layers_top_down() -> None:
    assert [layer.number for layer in OSI_LAYERS] == [7, 6, 5, 4, 3, 2, 1]
    assert all(isinstance(layer.name, str) and layer.name for layer in OSI_LAYERS)
    assert all(isinstance(layer.role, str) and layer.role for layer in OSI_LAYERS)


def test_every_registered_module_maps_to_layer() -> None:
    names = default_registry().names()
    for name in names:
        layer = osi_layer_for(name)
        assert layer is not None, f"module {name!r} has no OSI mapping"
        assert layer.number == _EXPECTED[name]


def test_osi_layer_for_unknown_module() -> None:
    assert osi_layer_for("custom-module") is None


def test_layer_map_entries_are_sane() -> None:
    for entry in LAYER_MAP:
        assert 1 <= entry.layer <= 7
        assert entry.name and entry.note


def test_layer_of_resolves_known_protocols() -> None:
    tcp = layer_of("TCP")
    assert tcp is not None and tcp.number == 4
    arp = layer_of("ARP")
    assert arp is not None and arp.number == 2
    http = layer_of("HTTP")
    assert http is not None and http.number == 7


def test_finding_osi_layer_and_json() -> None:
    f = Finding(module="portscan", target=Target("127.0.0.1", 22), severity="info", summary="open")
    layer = f.osi_layer()
    assert layer is not None and layer.number == 4
    d = f.to_json()
    assert d["osi_layer"] == 4
    assert json.loads(json.dumps(d))["osi_layer"] == 4


def test_finding_osi_layer_for_custom_module() -> None:
    f = Finding(module="custom", target=Target("127.0.0.1", 22), severity="info", summary="x")
    assert f.osi_layer() is None
    assert f.to_json()["osi_layer"] is None
