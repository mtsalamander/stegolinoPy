"""Service catalog: well-known port -> service metadata.
Last updated: 2026-12-20 09:45

What it is for:
    A single source of truth for "what does this port usually carry", used by
    the port scanner (to label findings), the GUI (to explain a clicked port),
    and the reporters. Kept dependency-free and data-only.

Flow:
    SERVICE_CATALOG maps port -> ServiceInfo(name, description), where the
    description is resolved lazily through tr("svc.<name>") in lookup().
    lookup(port) returns the entry or a generic "unknown/unregistered" info.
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
# Ports not listed here are reported as "unregistered/unknown".
# The description strings come from the translation tables via tr("svc.<name>").
SERVICE_CATALOG: dict[int, ServiceInfo] = {
    20: ServiceInfo("ftp-data", tr("svc.ftp-data")),
    21: ServiceInfo("ftp", tr("svc.ftp")),
    22: ServiceInfo("ssh", tr("svc.ssh")),
    23: ServiceInfo("telnet", tr("svc.telnet")),
    25: ServiceInfo("smtp", tr("svc.smtp")),
    53: ServiceInfo("domain", tr("svc.domain")),
    67: ServiceInfo("dhcp-server", tr("svc.dhcp-server")),
    68: ServiceInfo("dhcp-client", tr("svc.dhcp-client")),
    69: ServiceInfo("tftp", tr("svc.tftp")),
    80: ServiceInfo("http", tr("svc.http")),
    110: ServiceInfo("pop3", tr("svc.pop3")),
    111: ServiceInfo("rpcbind", tr("svc.rpcbind")),
    123: ServiceInfo("ntp", tr("svc.ntp")),
    135: ServiceInfo("msrpc", tr("svc.msrpc")),
    137: ServiceInfo("netbios-ns", tr("svc.netbios-ns")),
    138: ServiceInfo("netbios-dgm", tr("svc.netbios-dgm")),
    139: ServiceInfo("netbios-ssn", tr("svc.netbios-ssn")),
    143: ServiceInfo("imap", tr("svc.imap")),
    161: ServiceInfo("snmp", tr("svc.snmp")),
    162: ServiceInfo("snmptrap", tr("svc.snmptrap")),
    389: ServiceInfo("ldap", tr("svc.ldap")),
    443: ServiceInfo("https", tr("svc.https")),
    445: ServiceInfo("microsoft-ds", tr("svc.microsoft-ds")),
    465: ServiceInfo("submissions", tr("svc.submissions")),
    514: ServiceInfo("syslog", tr("svc.syslog")),
    587: ServiceInfo("submission", tr("svc.submission")),
    636: ServiceInfo("ldaps", tr("svc.ldaps")),
    873: ServiceInfo("rsync", tr("svc.rsync")),
    990: ServiceInfo("ftps", tr("svc.ftps")),
    993: ServiceInfo("imaps", tr("svc.imaps")),
    995: ServiceInfo("pop3s", tr("svc.pop3s")),
    1080: ServiceInfo("socks", tr("svc.socks")),
    1433: ServiceInfo("ms-sql-s", tr("svc.ms-sql-s")),
    1521: ServiceInfo("oracle", tr("svc.oracle")),
    1723: ServiceInfo("pptp", tr("svc.pptp")),
    2049: ServiceInfo("nfs", tr("svc.nfs")),
    2181: ServiceInfo("zookeeper", tr("svc.zookeeper")),
    2375: ServiceInfo("docker", tr("svc.docker")),
    2376: ServiceInfo("docker-tls", tr("svc.docker-tls")),
    3000: ServiceInfo("grafana", tr("svc.grafana")),
    3306: ServiceInfo("mysql", tr("svc.mysql")),
    3389: ServiceInfo("ms-wbt-server", tr("svc.ms-wbt-server")),
    5432: ServiceInfo("postgresql", tr("svc.postgresql")),
    5672: ServiceInfo("amqp", tr("svc.amqp")),
    5900: ServiceInfo("vnc", tr("svc.vnc")),
    6379: ServiceInfo("redis", tr("svc.redis")),
    7001: ServiceInfo("weblogic", tr("svc.weblogic")),
    8080: ServiceInfo("http-alt", tr("svc.http-alt")),
    8443: ServiceInfo("https-alt", tr("svc.https-alt")),
    9092: ServiceInfo("kafka", tr("svc.kafka")),
    9200: ServiceInfo("elasticsearch", tr("svc.elasticsearch")),
    9300: ServiceInfo("elasticsearch-transport", tr("svc.elasticsearch-transport")),
    11211: ServiceInfo("memcached", tr("svc.memcached")),
    11434: ServiceInfo("ollama", tr("svc.ollama")),
    27017: ServiceInfo("mongodb", tr("svc.mongodb")),
    50000: ServiceInfo("db2", tr("svc.db2")),
}

# A commonly-scanned subset used for the GUI "top ports" preset.
TOP_PORTS: list[int] = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 389, 443, 445, 465, 514, 587, 636, 873, 990, 993, 995,
    1080, 1433, 1521, 1723, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 5432,
    5672, 5900, 6379, 7001, 8080, 8443, 9092, 9200, 9300, 11211, 27017, 50000,
]


def lookup(port: int) -> ServiceInfo:
    """Return the ServiceInfo for a port, or a generic unknown entry.

    The IANA short name is kept as-is (a proper noun); the description is
    translated into the active language via tr("svc.<name>").
    """
    info = SERVICE_CATALOG.get(port)
    if info is not None:
        return ServiceInfo(name=info.name, description=tr(f"svc.{info.name}", port=port))
    return ServiceInfo(name="unknown", description=tr("svc.unknown", port=port))


def describe_port(port: int) -> str:
    """One-line human explanation of a port, for the GUI."""
    info = lookup(port)
    return f"{info.name}: {info.description}"


def known_ports() -> list[int]:
    """Sorted list of every port in the catalog."""
    return sorted(SERVICE_CATALOG)
