"""Protocol dataflow knowledge: which packets a module puts on the wire.
Last updated: 2026-12-30 11:47

What it is for:
    The Tk-free source of truth for the flow visualization: the protocol
    step tree of every scan module (lane, direction, i18n keys + params for
    the label and detail lines) and the lane metadata (OSI layer numbers,
    display glyphs) the animators need. Steps carry keys, not translated
    strings, so the tkinter GUI and the web client translate identically.

Flow:
    build_flow_steps(module_name, host, port) walks the branch tree and
    returns the FlowStep records (keys + params, never translated strings);
    supported_modules() lists the modules with an explicit branch. gui_flow.py
    adapts the steps to the GUI's pre-translated Step records; the web client
    translates the keys itself.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
from typing import NamedTuple

# Raw direction strings used for animation logic -> display translation key.
DIRECTION_KEYS = {
    "client->server": "flow.dir.client_to_server",
    "server->client": "flow.dir.server_to_client",
    "client->broadcast": "flow.dir.client_to_broadcast",
    "host->client": "flow.dir.host_to_client",
}

# Lane OSI layer number per protocol family (L7 = application, etc.).
LANES: dict[str, int] = {
    # lane: OSI layer number
    "DNS": 7,
    "TCP": 4,
    "TLS": 6,
    "HTTP": 7,
    "ICMP": 3,
    "APP": 7,
    "UDP": 4,
    "ARP": 2,
}

#: Emoji glyph per protocol lane (drawn in the lane badge).
LANE_ICON = {
    "DNS": "\U0001f50e",   # 🔎
    "TCP": "\U0001f517",   # 🔗
    "TLS": "\U0001f512",   # 🔒
    "HTTP": "\U0001f310",  # 🌐
    "ICMP": "\U0001f4df",  # 📟
    "APP": "\U0001f4e6",   # 📦
    "UDP": "\U0001f4e1",   # 📡
    "ARP": "\U0001f9ed",   # 🧭
}


class FlowStep(NamedTuple):
    """One animated protocol step: lane, direction, and i18n keys (+params).

    `direction_key` is DIRECTION_KEYS[direction] pre-resolved so a client can
    translate it without the lookup table; the label/detail keys take the
    literal params ("<ip>", "<mac>", the host) the module's steps need.
    """

    lane: str
    direction: str
    direction_key: str
    label_key: str
    label_params: dict[str, str]
    detail_key: str
    detail_params: dict[str, str]


def direction_key(direction: str) -> str:
    """The display translation key for a raw direction string."""
    return DIRECTION_KEYS.get(direction, "")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _step(
    lane: str,
    direction: str,
    label_key: str,
    detail_key: str,
    label_params: dict[str, str] | None = None,
    detail_params: dict[str, str] | None = None,
) -> FlowStep:
    """One FlowStep with its direction_key pre-resolved."""
    return FlowStep(
        lane=lane,
        direction=direction,
        direction_key=direction_key(direction),
        label_key=label_key,
        label_params=label_params or {},
        detail_key=detail_key,
        detail_params=detail_params or {},
    )


def _tcp_handshake() -> list[FlowStep]:
    return [
        _step("TCP", "client->server", "flow.label.tcp_syn", "flow.tcp_syn"),
        _step("TCP", "server->client", "flow.label.tcp_synack", "flow.tcp_synack"),
        _step("TCP", "client->server", "flow.label.tcp_ack", "flow.tcp_ack"),
    ]


def build_flow_steps(module_name: str, host: str, port: int | None) -> list[FlowStep]:
    """Build the protocol steps for a module, derived from real protocol structure.

    `port` is accepted for API fidelity but unused: no step's label or detail
    distinguishes ports. A hostname host (not an IP literal) grows a leading
    DNS resolution exchange; unknown modules fall back to the TCP handshake.
    """
    if module_name == "icmp":
        return [
            _step("ICMP", "client->server", "flow.label.icmp_echo_request", "flow.icmp_req"),
            _step("ICMP", "server->client", "flow.label.icmp_echo_reply", "flow.icmp_reply"),
        ]
    if module_name == "snmp":
        return [
            _step("UDP", "client->server", "flow.label.snmp_get", "flow.snmp_get"),
            _step("UDP", "server->client", "flow.label.snmp_getresponse", "flow.snmp_resp"),
        ]
    if module_name == "arpscan":
        return [
            _step(
                "ARP", "client->broadcast", "flow.label.arp_who_has", "flow.arp_req",
                label_params={"ip": "<ip>"},
            ),
            _step(
                "ARP", "host->client", "flow.label.arp_is_at", "flow.arp_reply",
                label_params={"mac": "<mac>"},
            ),
        ]
    if module_name == "wol":
        return [
            _step("UDP", "client->broadcast", "flow.label.wol_magic", "flow.wol_magic"),
        ]
    if module_name == "rdns":
        if _is_ip(host):
            return [
                _step(
                    "DNS", "client->server", "flow.label.dns_ptr_query", "flow.dns_ptr_query",
                    detail_params={"host": host},
                ),
                _step("DNS", "server->client", "flow.label.dns_answer", "flow.dns_ptr_answer"),
            ]
        return [
            _step("DNS", "client->server", "flow.label.dns_query", "flow.dns_query",
                  detail_params={"host": host}),
            _step("DNS", "server->client", "flow.label.dns_answer", "flow.dns_answer",
                  detail_params={"host": host}),
        ]
    if module_name == "osfingerprint":
        return [
            _step("ICMP", "client->server", "flow.label.icmp_echo_request", "flow.icmp_req"),
            _step("ICMP", "server->client", "flow.label.icmp_echo_reply", "flow.icmp_reply"),
            _step("APP", "server->client", "flow.label.banner", "flow.banner_read"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "discovery":
        return [
            _step("UDP", "client->server", "flow.label.ssdp_search", "flow.discovery_ssdp"),
            _step("UDP", "server->client", "flow.label.ssdp_response", "flow.discovery_ssdp_resp"),
            _step("UDP", "client->server", "flow.label.mdns_query", "flow.discovery_mdns"),
            _step("UDP", "server->client", "flow.label.mdns_response", "flow.discovery_mdns_resp"),
            _step("UDP", "client->server", "flow.label.nbns_query", "flow.discovery_nbns"),
            _step("UDP", "server->client", "flow.label.nbns_response", "flow.discovery_nbns_resp"),
        ]
    if module_name == "sshprobe":
        return [
            _step("TCP", "client->server", "flow.label.ssh_identity", "flow.sshprobe_identity"),
            _step("APP", "server->client", "flow.label.banner", "flow.sshprobe_banner"),
            _step("APP", "server->client", "flow.label.ssh_kexinit", "flow.sshprobe_kexinit"),
        ]
    if module_name == "ntpprobe":
        return [
            _step("UDP", "client->server", "flow.label.ntp_request", "flow.ntp_request"),
            _step("UDP", "server->client", "flow.label.ntp_response", "flow.ntp_response"),
        ]
    if module_name == "quicprobe":
        return [
            _step("UDP", "client->server", "flow.label.quic_probe", "flow.quic_probe"),
            _step("UDP", "server->client", "flow.label.quic_response", "flow.quic_response"),
        ]
    if module_name == "wsprobe":
        return [
            _step("HTTP", "client->server", "flow.label.ws_upgrade_request", "flow.ws_upgrade"),
            _step("HTTP", "server->client", "flow.label.ws_upgrade_response", "flow.ws_response"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "dnsprobe":
        return [
            _step("DNS", "client->server", "flow.label.dns_query", "flow.dnsprobe_query"),
            _step("DNS", "server->client", "flow.label.dns_answer", "flow.dnsprobe_answer"),
        ]
    if module_name == "smtpprobe":
        return [
            _step("APP", "server->client", "flow.label.smtp_greeting", "flow.smtpprobe_greeting"),
            _step("APP", "client->server", "flow.label.ehlo_request", "flow.smtpprobe_ehlo"),
            _step("APP", "server->client", "flow.label.smtp_extensions", "flow.smtpprobe_extensions"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "ftpprobe":
        return [
            _step("APP", "server->client", "flow.label.ftp_greeting", "flow.ftpprobe_greeting"),
            _step("APP", "client->server", "flow.label.ftp_syst", "flow.ftpprobe_syst"),
            _step("APP", "server->client", "flow.label.ftp_quit", "flow.ftpprobe_quit"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "redisprobe":
        return [
            _step("APP", "client->server", "flow.label.redis_ping", "flow.redisprobe_ping"),
            _step("APP", "server->client", "flow.label.redis_pong", "flow.redisprobe_pong"),
            _step("APP", "client->server", "flow.label.redis_info", "flow.redisprobe_info"),
            _step("APP", "server->client", "flow.label.redis_info_response",
                  "flow.redisprobe_info_response"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "mqttprobe":
        return [
            _step("APP", "client->server", "flow.label.mqtt_connect", "flow.mqttprobe_connect"),
            _step("APP", "server->client", "flow.label.mqtt_connack", "flow.mqttprobe_connack"),
            _step("APP", "client->server", "flow.label.mqtt_disconnect", "flow.mqttprobe_disconnect"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "modbusprobe":
        return [
            _step("APP", "client->server", "flow.label.modbus_request", "flow.modbusprobe_request"),
            _step("APP", "server->client", "flow.label.modbus_response", "flow.modbusprobe_response"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "vncprobe":
        return [
            _step("APP", "server->client", "flow.label.vnc_greeting", "flow.vncprobe_greeting"),
            _step("APP", "client->server", "flow.label.vnc_client_version",
                  "flow.vncprobe_client_version"),
            _step("APP", "server->client", "flow.label.vnc_security_types",
                  "flow.vncprobe_security_types"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    if module_name == "ldapprobe":
        return [
            _step("APP", "client->server", "flow.label.ldap_bind_request",
                  "flow.ldapprobe_bind_request"),
            _step("APP", "server->client", "flow.label.ldap_bind_response",
                  "flow.ldapprobe_bind_response"),
            _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
        ]
    steps: list[FlowStep] = []
    if not _is_ip(host):
        steps.append(_step("DNS", "client->server", "flow.label.dns_query", "flow.dns_query",
                           detail_params={"host": host}))
        steps.append(_step("DNS", "server->client", "flow.label.dns_answer", "flow.dns_answer",
                           detail_params={"host": host}))
    steps.extend(_tcp_handshake())
    if module_name == "portscan":
        steps.append(_step("TCP", "client->server", "flow.label.tcp_fin_rst", "flow.tcp_fin"))
    elif module_name == "banner":
        steps.append(_step("APP", "server->client", "flow.label.banner", "flow.banner_read"))
        steps.append(_step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"))
    elif module_name == "httpprobe":
        steps.append(_step("HTTP", "client->server", "flow.label.http_head", "flow.http_head"))
        steps.append(_step("HTTP", "server->client", "flow.label.http_200", "flow.http_200"))
        steps.append(_step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"))
    elif module_name == "tlsprobe":
        steps.extend(
            [
                _step("TLS", "client->server", "flow.label.tls_clienthello", "flow.tls_clienthello"),
                _step("TLS", "server->client", "flow.label.tls_serverhello", "flow.tls_serverhello"),
                _step("TLS", "server->client", "flow.label.tls_certificate", "flow.tls_cert"),
                _step("TLS", "server->client", "flow.label.tls_serverkeyexchange",
                      "flow.tls_keyex_server"),
                _step("TLS", "client->server", "flow.label.tls_clientkeyexchange",
                      "flow.tls_keyex_client"),
                _step("TLS", "client->server", "flow.label.tls_finished", "flow.tls_finished_client"),
                _step("TLS", "server->client", "flow.label.tls_finished", "flow.tls_finished_server"),
                _step("APP", "client->server", "flow.label.app_data", "flow.app_data"),
                _step("TCP", "client->server", "flow.label.tcp_fin", "flow.tcp_fin_close"),
            ]
        )
    return steps


def supported_modules() -> list[str]:
    """Module names build_flow_steps has an explicit branch for."""
    return [
        "icmp", "snmp", "arpscan", "wol", "rdns",
        "osfingerprint", "discovery", "sshprobe", "ntpprobe", "quicprobe",
        "wsprobe", "dnsprobe", "smtpprobe", "ftpprobe", "redisprobe",
        "mqttprobe", "modbusprobe", "vncprobe", "ldapprobe",
        "portscan", "banner", "httpprobe", "tlsprobe",
    ]
