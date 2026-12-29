"""Target parsing: one range spec + port lists -> Targets.
Last updated: 2026-12-29 19:42

What it is for:
    Converts a single user range spec — a start-end range ("10.0.0.1-10.0.0.50"),
    a CIDR network ("10.0.0.0/24"), or a bare IP literal — plus port specs like
    "80,443,1-1024" into a deduplicated list of concrete Target objects.
    Enforces the RestrictionPolicy (which IP ranges may be scanned) on every
    expanded block. Hostnames are deliberately not accepted: targeting is
    IP-range-only, which keeps the input model simple and unambiguous.

Flow:
    1. Each port spec is expanded by _parse_port_spec into port numbers
       (ranges inclusive, validated 0-65535).
    2. The range spec is normalised by parse_range_spec into the smallest set
       of CIDR blocks that exactly covers it (IPv4/IPv6; endpoint order
       self-corrects; mixed families are rejected).
    3. Every block's network address is checked against the policy
       (RestrictionPolicy.check); blocked blocks raise ScanPolicyError.
    4. Each block expands to its full address space (x ports); (host, port)
       pairs are deduplicated preserving order. The address space of one
       spec is capped at 65,536 in total — an oversized spec raises a
       translated ScanInputError (a ValueError carrying i18n key/params)
       instead of allocating millions of Targets.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable

from stegolinopy.core.models import Target
from stegolinopy.engine.restriction import RestrictionPolicy, default_policy
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Hard cap on the addresses one range spec may expand to: a /8 or an IPv6
#: /32 would otherwise materialise millions of Target objects from a single
#: input line. 65,536 covers a full /16 sweep with port lists.
_MAX_RANGE_ADDRESSES = 65536


class ScanInputError(ValueError):
    """A user-input failure that carries its i18n key for client-side translation.

    str() stays the tr()-formatted message, so CLI/GUI behaviour is unchanged;
    the web layer uses key/params to translate the error in the browser's
    language. params values must be JSON-serializable.
    """

    def __init__(self, key: str, params: dict[str, object] | None = None) -> None:
        self.key = key
        self.params: dict[str, object] = params or {}
        super().__init__(tr(key, **self.params))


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
                raise ScanInputError("invalid_port_range", {"spec": part})
            ports.extend(range(lo, hi + 1))
        else:
            port = int(part)
            if not 0 <= port <= 65535:
                raise ScanInputError("invalid_port", {"port": port})
            ports.append(port)
    return ports


def covering_networks(first: str, last: str) -> list[str]:
    """Smallest set of CIDR blocks that exactly covers [first, last].

    Accepts IPv4 or IPv6 address literals; the endpoints may be given in
    either order (they are swapped when reversed). Raises ValueError for
    unparseable or mixed-family input. Pure function, no Tk involved
    (see tests/test_gui.py).
    """
    a = ipaddress.ip_address(first.strip())
    b = ipaddress.ip_address(last.strip())
    if a.version != b.version:
        raise ValueError("mixed address families")
    lo, hi = sorted((int(a), int(b)))
    bits = a.max_prefixlen
    nets: list[str] = []
    while lo <= hi:
        # Largest power-of-two block aligned at lo; shrink until it fits.
        size = (lo & -lo) if lo else (1 << bits)
        while size > 1 and lo + size - 1 > hi:
            size >>= 1
        prefix = bits - (size.bit_length() - 1)
        addr_cls = ipaddress.IPv4Address if a.version == 4 else ipaddress.IPv6Address
        nets.append(f"{addr_cls(lo)}/{prefix}")
        lo += size
    return nets


def parse_range_spec(spec: str) -> list[str]:
    """Normalise one user range spec into a minimal list of CIDR blocks.

    Accepted forms (IPv4 and IPv6 alike):
      - a single IP literal:    "192.168.1.7"        -> ["192.168.1.7/32"]
      - a start-end range:      "192.168.1.1-192.168.1.7" -> exact cover
      - a CIDR network:         "192.168.1.0/29"     -> ["192.168.1.0/29"]
    Range endpoints may appear in either order (reversed input self-corrects);
    mixed families raise ValueError. Hostnames are not accepted — every
    endpoint must be an IP literal. Anything else raises ValueError with a
    translated explanation.
    """
    spec = (spec or "").strip()
    try:
        if not spec:
            raise ValueError("empty range spec")
        if "/" in spec:
            # CIDR network: strict=False also accepts host bits and clears them.
            return [str(ipaddress.ip_network(spec, strict=False))]
        if "-" in spec:
            first_s, _, last_s = spec.partition("-")
            # covering_networks validates both literals and the family match.
            return covering_networks(first_s, last_s)
        # Bare IP literal: the /32 (or /128) degenerate range.
        addr = ipaddress.ip_address(spec)
        prefix = addr.max_prefixlen
        addr_cls = ipaddress.IPv4Address if addr.version == 4 else ipaddress.IPv6Address
        return [f"{addr_cls(int(addr))}/{prefix}"]
    except ValueError as exc:
        raise ScanInputError("invalid_range_spec", {"spec": spec}) from exc


def parse_targets(
    spec: str,
    ports: Iterable[str] | None = None,
    policy: RestrictionPolicy | None = None,
) -> list[Target]:
    """Turn one range spec into concrete Targets.

    spec is a single range specification: a start-end range
    ("10.0.0.1-10.0.0.50"), a CIDR network ("10.0.0.0/24"), or a bare IP
    literal (single host). Hostnames are not accepted.
    ports may contain port numbers and ranges; if None, port is left unset.
    policy restricts which IP ranges may be scanned (default: private only);
    blocked targets raise ScanPolicyError. One spec may cover at most 65,536
    addresses in total; an oversized spec raises ValueError.
    """
    if policy is None:
        policy = default_policy()

    port_list: list[int] | None = None
    if ports:
        for p in ports:
            port_list = (port_list or []) + _parse_port_spec(p)

    targets: list[Target] = []
    seen: set[tuple[str, int | None]] = set()

    def add(host: str, port: int | None) -> None:
        key = (host, port)
        if key not in seen:
            seen.add(key)
            targets.append(Target(host=host, port=port))
            logger.debug("target: %s", Target(host=host, port=port))

    logger.debug("parse_targets: range spec %r (policy: %s)", spec, policy.describe())
    expanded = 0
    for net_str in parse_range_spec(spec):
        network = ipaddress.ip_network(net_str, strict=False)
        policy.check(str(network.network_address))
        expanded += network.num_addresses
        if expanded > _MAX_RANGE_ADDRESSES:
            raise ScanInputError(
                "range_too_large", {"spec": spec, "cap": _MAX_RANGE_ADDRESSES}
            )
        # Expand each block to its FULL address space: a start-end range must
        # yield exactly the addresses the user typed (hosts() would drop the
        # network/broadcast of every /30-ish cover block), and a CIDR means
        # the whole block. /31 keeps both ends, /32 its single address.
        first = int(network.network_address)
        addr_cls = ipaddress.IPv4Address if network.version == 4 else ipaddress.IPv6Address
        for offset in range(network.num_addresses):
            host_str = str(addr_cls(first + offset))
            if port_list is None:
                add(host_str, None)
            else:
                for port in port_list:
                    add(host_str, port)

    return targets
