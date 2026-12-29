"""Scan-target restriction policy: which IP ranges are allowed to be scanned.
Last updated: 2026-12-29 19:42

What it is for:
    Safety guard for a network scanner. By default only private/reserved
    ranges (RFC 1918, loopback, link-local, CGNAT, etc.) may be scanned;
    public ranges are blocked unless the user explicitly allows them.
    The policy is configurable: allow/deny CIDR lists, or "any"/"private"/
    "public" modes. Used by the CLI (flags) and the GUI (checkbox + confirm
    dialog before each scan).

Flow:
    RestrictionPolicy(mode, allow, deny) classifies hosts:
      - "private" (default): only private/reserved ranges pass.
      - "public": only public (globally routable) ranges pass.
      - "any": everything passes (still records what was scanned).
    allow/deny are explicit CIDR overrides evaluated before the mode:
    deny wins over allow wins over mode. Hostnames that do not resolve to
    an IP here are treated as "unknown" and follow the mode's default for
    unresolved names (private mode: allowed, since DNS may map them anywhere;
    the GUI warns about this).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from stegolinopy.i18n import tr

# Ranges considered "private/reserved" for scanning purposes:
#   - RFC 1918 private (10/8, 172.16/12, 192.168/16)
#   - loopback (127/8, ::1)
#   - link-local (169.254/16, fe80::/10)
#   - carrier-grade NAT (100.64/10)
#   - documentation/test nets (192.0.2/24, 198.51.100/24, 203.0.113/24)
#   - multicast/reserved (224/4, 240/4, ff00::/8)
#   - IPv6 unique-local (fc00::/7)
PRIVATE_RANGES: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("ff00::/8"),
)


class ScanPolicyError(ValueError):
    """Raised when a target is not allowed by the restriction policy.

    Plain exception subclass (not a dataclass): a frozen slots dataclass
    would break ``except`` semantics under Python 3.10+ slot re-binding.
    ``key``/``params`` carry the i18n key + JSON-serializable parameters so
    the web layer can translate the denial client-side; ``str()`` stays the
    tr()-formatted message, so CLI/GUI behaviour is unchanged.
    """

    def __init__(
        self,
        target: str,
        reason: str,
        key: str = "",
        params: dict[str, object] | None = None,
    ) -> None:
        super().__init__(target, reason)
        self.target = target
        self.reason = reason
        self.key = key
        self.params: dict[str, object] = params or {}

    def __str__(self) -> str:
        return f"target {self.target!r} is not allowed: {self.reason}"


@dataclass(slots=True)
class RestrictionPolicy:
    """Configurable allow/deny policy for scan targets.

    mode:
        "private" (default) - only private/reserved ranges allowed.
        "public"            - only globally routable (public) ranges allowed.
        "any"               - all ranges allowed.
    allow / deny:
        explicit CIDR lists. deny wins over allow; allow wins over mode.
        Empty lists mean "no explicit override".
    """

    mode: str = "private"
    allow: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    deny: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.mode not in ("private", "public", "any"):
            raise ValueError(tr("unknown_restriction_mode", mode=self.mode))
        # Tolerate plain strings/CIDRs passed as allow/deny: coerce to networks.
        self.allow = [n if isinstance(n, ipaddress.IPv4Network | ipaddress.IPv6Network)
                      else ipaddress.ip_network(str(n), strict=False) for n in self.allow]
        self.deny = [n if isinstance(n, ipaddress.IPv4Network | ipaddress.IPv6Network)
                     else ipaddress.ip_network(str(n), strict=False) for n in self.deny]

    # ------------------------------------------------------------------ check --
    def check(self, host: str) -> None:
        """Raise ScanPolicyError if `host` is not allowed by this policy."""
        if not host:
            return
        # Hostnames (non-IP) are not classified here; they follow the mode's
        # treatment of unresolved names: allowed in private/any modes, and in
        # public mode they are allowed too (a hostname may resolve to a public
        # IP; the GUI/CLI warns about hostname scanning separately).
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return  # hostname: not an IP literal, let DNS decide later

        # deny wins
        for net in self.deny:
            if _contains(net, addr):
                raise ScanPolicyError(
                    host, tr("denied_by_deny_list", net=net),
                    key="denied_by_deny_list", params={"net": str(net)},
                )
        # explicit allow
        for net in self.allow:
            if _contains(net, addr):
                return
        # mode decides
        if self.mode == "any":
            return
        if self.mode == "private":
            if any(_contains(net, addr) for net in PRIVATE_RANGES):
                return
            raise ScanPolicyError(host, tr("not_private_range"), key="not_private_range")
        # mode == "public"
        if not any(_contains(net, addr) for net in PRIVATE_RANGES):
            return
        raise ScanPolicyError(host, tr("is_private_range"), key="is_private_range")

    def describe(self) -> str:
        """Human-readable summary of the policy, for the GUI/log."""
        parts = [f"mode={self.mode}"]
        if self.allow:
            parts.append(f"allow={[str(n) for n in self.allow]}")
        if self.deny:
            parts.append(f"deny={[str(n) for n in self.deny]}")
        return ", ".join(parts)


def _contains(net: ipaddress.IPv4Network | ipaddress.IPv6Network, addr) -> bool:
    """Membership test that tolerates IPv4-in-IPv6 and version mismatch."""
    try:
        return addr in net
    except TypeError:
        return False


def is_private(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if `addr` falls in one of the PRIVATE_RANGES (RFC 1918, loopback, etc.)."""
    return any(_contains(net, addr) for net in PRIVATE_RANGES)


def parse_cidr_list(text: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse a comma/space-separated list of CIDRs (or single IPs)."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in text.replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def default_policy() -> RestrictionPolicy:
    """The default: private/reserved ranges only."""
    return RestrictionPolicy(mode="private")
