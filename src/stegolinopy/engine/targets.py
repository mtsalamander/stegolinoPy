"""Target parsing: hosts, CIDRs, and port lists -> Targets.
Last updated: 2026-12-20 11:16

What it is for:
    Converts raw user input (hostnames, IPs, CIDR networks, port specs like
    "80,443,1-1024") into a deduplicated list of concrete Target objects.
    Enforces the RestrictionPolicy (which IP ranges may be scanned) on every
    IP literal and CIDR expansion.

Flow:
    1. Each port spec is expanded by _parse_port_spec into port numbers
       (ranges inclusive, validated 0-65535).
    2. Each host entry: CIDR -> expand to network hosts (x ports);
       hostname/IP -> single host (x ports).
    3. Every IP literal / CIDR network is checked against the policy
       (RestrictionPolicy.check); blocked targets raise ScanPolicyError.
    4. Deduplicate (host, port) pairs preserving order.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from stegolinopy.core.models import Target
from stegolinopy.engine.restriction import RestrictionPolicy, default_policy
from stegolinopy.i18n import tr


def _parse_port_spec(spec: str) -> list[int]:
    """Expand a port spec like '80', '80,443', '1-1024' into port numbers."""
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if not 0 <= lo <= hi <= 65535:
                raise ValueError(tr("invalid_port_range", spec=part))
            ports.extend(range(lo, hi + 1))
        else:
            port = int(part)
            if not 0 <= port <= 65535:
                raise ValueError(tr("invalid_port", port=port))
            ports.append(port)
    return ports


def parse_targets(
    hosts: Iterable[str],
    ports: Iterable[str] | None = None,
    policy: RestrictionPolicy | None = None,
) -> list[Target]:
    """Turn user input into concrete Targets.

    hosts may contain hostnames, IPv4/IPv6 literals, and CIDR networks.
    ports may contain port numbers and ranges; if None, port is left unset.
    policy restricts which IP ranges may be scanned (default: private only);
    blocked targets raise ScanPolicyError.
    """
    import logging

    logger = logging.getLogger(__name__)

    if policy is None:
        policy = default_policy()

    port_list: list[int] | None = None
    if ports:
        for spec in ports:
            port_list = (port_list or []) + _parse_port_spec(spec)

    targets: list[Target] = []
    seen: set[tuple[str, int | None]] = set()

    def add(host: str, port: int | None) -> None:
        key = (host, port)
        if key not in seen:
            seen.add(key)
            targets.append(Target(host=host, port=port))
            logger.debug("target: %s", Target(host=host, port=port))

    for entry in hosts:
        entry = entry.strip()
        if not entry:
            continue
        logger.debug("parse_targets: host entry %r (policy: %s)", entry, policy.describe())
        if "/" in entry:
            network = ipaddress.ip_network(entry, strict=False)
            policy.check(str(network.network_address))
            # /31 and /32 have no "hosts" by RFC 2460/strict definition; treat
            # them as a single address so users can scan one CIDR block.
            hosts_iter = network.hosts() if network.num_addresses > 2 else iter([network.network_address])
            for host in hosts_iter:
                host_str = str(host)
                if port_list is None:
                    add(host_str, None)
                else:
                    for port in port_list:
                        add(host_str, port)
        else:
            policy.check(entry)
            if port_list is None:
                add(entry, None)
            else:
                for port in port_list:
                    add(entry, port)

    return targets
