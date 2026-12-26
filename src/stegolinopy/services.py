"""Service catalog: well-known port -> service metadata.
Last updated: 2026-12-25 18:12

What it is for:
    A single source of truth for "what does this port usually carry", used by
    the port scanner (to label findings), the GUI (to explain a clicked port),
    and the reporters. Kept dependency-free and data-only.

Flow:
    SERVICE_CATALOG maps port -> IANA service name (language-neutral data).
    lookup(port) resolves the translated description via tr("svc.<name>")
    on every call and returns a ServiceInfo, or a generic unknown entry.
    describe_port(port) renders a one-line human explanation for the GUI.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass

from stegolinopy.i18n import tr


@dataclass(frozen=True, slots=True)
class ServiceInfo:
    """What a port usually carries, and why someone would scan it."""

    name: str
    description: str


# Curated subset of the IANA service-name registry (the common/critical ports).
# Ports not listed here are reported as "unregistered/unknown". Values are the
# IANA short names; the human description is resolved through tr("svc.<name>")
# in lookup(), so the catalog stays language-neutral (translating here at
# import time would freeze whatever language was active then).
SERVICE_CATALOG: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    67: "dhcp-server",
    68: "dhcp-client",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "submissions",
    502: "modbus",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-tls",
    3000: "grafana",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    7001: "weblogic",
    8080: "http-alt",
    8443: "https-alt",
    9092: "kafka",
    9200: "elasticsearch",
    9300: "elasticsearch-transport",
    11211: "memcached",
    11434: "ollama",
    27017: "mongodb",
    50000: "db2",
}

# A commonly-scanned subset used for the GUI "top ports" preset.
TOP_PORTS: list[int] = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 389, 443, 445, 465, 502, 514, 587, 636, 873, 990, 993, 995,
    1080, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 5432,
    5672, 5900, 6379, 7001, 8080, 8443, 9092, 9200, 9300, 11211, 27017, 50000,
]


def lookup(port: int) -> ServiceInfo:
    """Return the ServiceInfo for a port, or a generic unknown entry.

    The IANA short name is kept as-is (a proper noun); the description is
    translated into the active language on every call, so a language switch
    (e.g. in the GUI) takes effect immediately.
    """
    name = SERVICE_CATALOG.get(port)
    if name is not None:
        return ServiceInfo(name=name, description=tr(f"svc.{name}"))
    return ServiceInfo(name="unknown", description=tr("svc.unknown"))


def describe_port(port: int) -> str:
    """One-line human explanation of a port, for the GUI."""
    info = lookup(port)
    return f"{info.name}: {info.description}"


def known_ports() -> list[int]:
    """Sorted list of every port in the catalog."""
    return sorted(SERVICE_CATALOG)
