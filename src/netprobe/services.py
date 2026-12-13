"""Service catalog: well-known port -> service metadata.

What it is for:
    A single source of truth for "what does this port usually carry", used by
    the port scanner (to label findings), the GUI (to explain a clicked port),
    and the reporters. Kept dependency-free and data-only.

Flow:
    SERVICE_CATALOG maps port -> ServiceInfo(name, description, purpose).
    lookup(port) returns the entry or a generic "unknown/unregistered" info.
    describe_port(port) renders a one-line human explanation for the GUI.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ServiceInfo:
    """What a port usually carries, and why someone would scan it."""

    name: str
    description: str
    purpose: str


# Curated subset of the IANA service-name registry (the common/critical ports).
# Ports not listed here are reported as "unregistered/unknown".
SERVICE_CATALOG: dict[int, ServiceInfo] = {
    20: ServiceInfo("ftp-data", "FTP data channel", "file transfer data connections"),
    21: ServiceInfo("ftp", "FTP control", "file transfer command/control channel"),
    22: ServiceInfo("ssh", "Secure Shell", "remote terminal login and tunnelling"),
    23: ServiceInfo("telnet", "Telnet", "plaintext remote login (insecure)"),
    25: ServiceInfo("smtp", "SMTP", "email submission/routing between servers"),
    53: ServiceInfo("domain", "DNS", "domain name resolution (queries/responses)"),
    67: ServiceInfo("dhcp-server", "DHCP server", "dynamic host configuration (server)"),
    68: ServiceInfo("dhcp-client", "DHCP client", "dynamic host configuration (client)"),
    69: ServiceInfo("tftp", "TFTP", "trivial file transfer (no auth)"),
    110: ServiceInfo("pop3", "POP3", "email retrieval (plaintext)"),
    111: ServiceInfo("rpcbind", "SunRPC", "remote procedure call portmapper"),
    123: ServiceInfo("ntp", "NTP", "time synchronisation"),
    135: ServiceInfo("msrpc", "Microsoft RPC", "Windows RPC endpoint mapper"),
    137: ServiceInfo("netbios-ns", "NetBIOS name service", "Windows name resolution"),
    138: ServiceInfo("netbios-dgm", "NetBIOS datagram", "Windows netbios datagrams"),
    139: ServiceInfo("netbios-ssn", "NetBIOS session", "Windows netbios session service"),
    143: ServiceInfo("imap", "IMAP", "email access (retain on server)"),
    161: ServiceInfo("snmp", "SNMP", "network device monitoring/management"),
    162: ServiceInfo("snmptrap", "SNMP trap", "asynchronous SNMP notifications"),
    389: ServiceInfo("ldap", "LDAP", "directory services (Active Domain)"),
    443: ServiceInfo("https", "HTTPS / TLS", "encrypted web traffic"),
    445: ServiceInfo("microsoft-ds", "SMB", "Windows file/printer sharing"),
    465: ServiceInfo("submissions", "SMTPS", "email submission over TLS"),
    514: ServiceInfo("syslog", "syslog", "system log forwarding (udp)"),
    587: ServiceInfo("submission", "SMTP submission", "email submission (RFC 8314)"),
    636: ServiceInfo("ldaps", "LDAPS", "LDAP over TLS"),
    873: ServiceInfo("rsync", "rsync", "file synchronisation"),
    990: ServiceInfo("ftps", "FTPS", "FTP over TLS"),
    993: ServiceInfo("imaps", "IMAPS", "IMAP over TLS"),
    995: ServiceInfo("pop3s", "POP3S", "POP3 over TLS"),
    1080: ServiceInfo("socks", "SOCKS proxy", "generic proxy tunnelling"),
    1433: ServiceInfo("ms-sql-s", "Microsoft SQL Server", "database listener"),
    1521: ServiceInfo("oracle", "Oracle TNS", "database listener"),
    1723: ServiceInfo("pptp", "PPTP", "VPN tunnelling"),
    2049: ServiceInfo("nfs", "NFS", "network file system"),
    2181: ServiceInfo("zookeeper", "Apache ZooKeeper", "distributed coordination"),
    2375: ServiceInfo("docker", "Docker API", "unauthenticated Docker daemon API"),
    2376: ServiceInfo("docker-tls", "Docker TLS API", "TLS Docker daemon API"),
    3000: ServiceInfo("grafana", "Grafana", "metrics dashboards (dev default)"),
    3306: ServiceInfo("mysql", "MySQL", "database listener"),
    3389: ServiceInfo("ms-wbt-server", "RDP", "remote desktop protocol"),
    5432: ServiceInfo("postgresql", "PostgreSQL", "database listener"),
    5672: ServiceInfo("amqp", "RabbitMQ", "message broker (AMQP)"),
    5900: ServiceInfo("vnc", "VNC", " graphical remote desktop"),
    6379: ServiceInfo("redis", "Redis", "in-memory data store"),
    7001: ServiceInfo("weblogic", "Oracle WebLogic", "application server console"),
    8080: ServiceInfo("http-alt", "HTTP (alternate)", "common HTTP proxy/dev server"),
    8443: ServiceInfo("https-alt", "HTTPS (alternate)", "common TLS web port"),
    9092: ServiceInfo("kafka", "Apache Kafka", "event streaming broker"),
    9200: ServiceInfo("elasticsearch", "Elasticsearch", "search engine REST API"),
    9300: ServiceInfo("elasticsearch-transport", "Elasticsearch transport", "cluster inter-node transport"),
    11211: ServiceInfo("memcached", "Memcached", "in-memory cache"),
    27017: ServiceInfo("mongodb", "MongoDB", "document database"),
    50000: ServiceInfo("db2", "IBM DB2", "database listener"),
}

# A commonly-scanned subset used for the GUI "top ports" preset.
TOP_PORTS: list[int] = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 389, 443, 445, 465, 514, 587, 636, 873, 990, 993, 995,
    1080, 1433, 1521, 1723, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 5432,
    5672, 5900, 6379, 7001, 8080, 8443, 9092, 9200, 9300, 11211, 27017, 50000,
]


def lookup(port: int) -> ServiceInfo:
    """Return the ServiceInfo for a port, or a generic unknown entry."""
    info = SERVICE_CATALOG.get(port)
    if info is not None:
        return info
    return ServiceInfo(
        name="unknown",
        description=f"port {port} (unregistered)",
        purpose="no registered service; often custom or ephemeral",
    )


def describe_port(port: int) -> str:
    """One-line human explanation of a port, for the GUI."""
    info = lookup(port)
    return f"{info.name}: {info.description} - {info.purpose}"


def known_ports() -> list[int]:
    """Sorted list of every port in the catalog."""
    return sorted(SERVICE_CATALOG)
