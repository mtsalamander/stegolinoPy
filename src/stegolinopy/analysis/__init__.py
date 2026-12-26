"""Byte-level protocol analysis: capture, parser, GUI views.
Last updated: 2026-12-26 21:18

What it is for:
    The analysis layer: captures genuine wire bytes from live connections
    (capture.py), parses them into an inspectable protocol tree (parser.py,
    packets.py, dns.py, certs.py), and displays them in the GUI (views.py).

Flow:
    A scan module (e.g. tlsprobe) routes its connection through
    capture.WireCapture; the recorded bytes ride along on the Finding;
    the GUI renders them via HexdumpView, LayerTreeView, and
    gui_analysis.DataExplorer. parse_bytes() sniffs application-layer
    content (TLS/HTTP/SSH), parse_packets() frames IPv4/IPv6 datagrams,
    and the transport-layer parsers (DNS on port 53, X.509 in TLS
    Certificate messages) decode the payload itself.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from .certs import CertFacts, cert_facts, parse_certificate_chain
from .dns import parse_dns
from .osi_model import (
    LAYER_MAP,
    OSI_LAYERS,
    OsiLayer,
    layer_of,
    osi_layer_for,
    osi_table_text,
)
from .packets import (
    parse_ipv4_header,
    parse_ipv6_header,
    parse_packets,
    parse_packets_v6,
    parse_tcp_segment,
    parse_udp_datagram,
)
from .parser import Field, Layer, hexdump, parse_bytes, parse_frames
from .pcapreader import Conversation, PcapFile, PcapPacket, read_pcap
from .protocols import (
    classify_entropy,
    detect_http2_preface,
    ja3_fingerprint,
    ja4_fingerprint,
    os_fingerprint,
    parse_ntp,
    parse_os_fingerprint,
    parse_quic_initial,
    parse_ssh_kexinit,
    parse_tls_fingerprint,
    parse_websocket_handshake,
    payload_entropy,
)


def __getattr__(name: str):  # PEP 562: lazy attribute access
    """Import tkinter-backed widgets only when actually used.

    The CLI (and any headless consumer) imports this package for the pure
    parsers; loading tkinter at import time would make `stegolinopy`
    unusable on hosts without Tcl/Tk. views.py stays lazy until the GUI
    asks for HexdumpView / LayerTreeView.
    """
    if name in ("HexdumpView", "LayerTreeView"):
        from . import views

        return getattr(views, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "Field",
    "Layer",
    "hexdump",
    "parse_bytes",
    "parse_frames",
    "parse_packets",
    "parse_packets_v6",
    "parse_ipv4_header",
    "parse_ipv6_header",
    "parse_tcp_segment",
    "parse_udp_datagram",
    "parse_dns",
    "CertFacts",
    "cert_facts",
    "parse_certificate_chain",
    "ja3_fingerprint",
    "ja4_fingerprint",
    "parse_tls_fingerprint",
    "os_fingerprint",
    "parse_os_fingerprint",
    "parse_ssh_kexinit",
    "detect_http2_preface",
    "parse_websocket_handshake",
    "parse_quic_initial",
    "parse_ntp",
    "payload_entropy",
    "classify_entropy",
    "OSI_LAYERS",
    "LAYER_MAP",
    "OsiLayer",
    "layer_of",
    "osi_layer_for",
    "osi_table_text",
    "Conversation",
    "PcapFile",
    "PcapPacket",
    "read_pcap",
    "HexdumpView",
    "LayerTreeView",
]
