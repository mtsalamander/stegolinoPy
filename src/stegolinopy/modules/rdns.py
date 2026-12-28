"""Reverse DNS (PTR) and forward resolution for scan targets.
Last updated: 2026-12-28 22:10

What it is for:
    Maps every target IP to the DNS name that belongs to it, in both
    directions: the pointer (PTR) record behind an IP, and the address
    record behind the resulting hostname. Gives the scan a name dimension
    that port/banner findings alone cannot provide (router hostnames,
    DHCP-assigned names, container/service names).

Flow:
    1. Target has a port -> DNS names belong to hosts, not ports, return [].
    2. Hostname target: forward-resolve it to its addresses.
    3. IP target: reverse-resolve (PTR) to a hostname, then forward-resolve
       that hostname back to addresses (both directions cross-checked).
    4. The blocking resolver runs in a daemon thread behind a hard join
       deadline: system resolvers can hang far beyond any scan timeout
       (observed: a 35 s gethostbyaddr on macOS with a healthy network),
       and a daemon thread never delays interpreter shutdown. When the
       deadline passes the result is simply discarded (silence).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import threading
import time
from collections.abc import Callable

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Fraction of the scan timeout the resolver may consume (the module must
#: finish strictly before the runner's budget, or its finding is lost —
#: see the sibling modules' identical constant).
_PROBE_TIMEOUT_FACTOR = 0.8

#: Process-wide cap on concurrently pending resolver calls. A black-holing
#: system resolver would otherwise leak one daemon thread per target
#: forever (a /16 sweep against a dead resolver = thousands of blocked
#: threads); with the cap, at most this many calls can hang and the rest
#: are skipped (silence) instead of accumulating threads without bound.
_MAX_PENDING_RESOLVERS = 64
_resolver_slots = threading.BoundedSemaphore(_MAX_PENDING_RESOLVERS)


def _resolve_in_daemon(
    resolve: Callable[[], tuple[str, list[str]]], deadline: float
) -> tuple[str, list[str]]:
    """Run a blocking resolver call in a daemon thread with a hard deadline.

    Returns the resolver's result when it finishes in time, otherwise the
    empty result. The worker thread is a daemon, so a resolver that hangs
    forever cannot delay interpreter shutdown; its late result is dropped.

    A slot from _resolver_slots is held for the duration of the call, so
    the number of calls that may hang at once stays bounded even against a
    resolver that never answers; when no slot is free by the deadline the
    lookup is skipped.
    """
    if not _resolver_slots.acquire(timeout=max(0.0, deadline - time.monotonic())):
        logger.debug("rdns: resolver slot backlog; skipping lookup")
        return ("", [])
    box: dict[str, tuple[str, list[str]]] = {}

    def worker() -> None:
        try:
            with contextlib.suppress(Exception):  # resolver errors are swallowed
                box["result"] = resolve()
        finally:
            _resolver_slots.release()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout=max(0.0, deadline - time.monotonic()))
    return box.get("result", ("", []))


def _is_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def resolve_ptr(host: str, timeout: float) -> str:
    """Best-effort bounded PTR lookup for one IP literal (GUI helper).

    Same machinery as RdnsModule: the blocking system resolver runs on a
    daemon thread behind a hard join deadline and the process-wide slot cap,
    so a dead resolver can neither hang the caller forever nor leak threads.
    Returns "" for non-IP input, when there is no PTR record, or when the
    deadline passes. Used by the Devices tab to name discovered hosts.
    """
    if not _is_ip(host):
        return ""
    deadline = time.monotonic() + max(timeout, 0.05)

    def _do() -> tuple[str, list[str]]:
        try:
            return (socket.gethostbyaddr(host)[0], [])
        except Exception:
            logger.debug("resolve_ptr: no PTR for %s", host, exc_info=True)
            return ("", [])

    hostname, _addresses = _resolve_in_daemon(_do, deadline)
    return hostname


class RdnsModule(ScanModule):
    """Resolve target IPs to their DNS names (PTR) and hostnames to addresses."""

    name = "rdns"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is not None:
            return []  # DNS names belong to hosts, not ports

        findings: list[Finding] = []

        def _resolve() -> tuple[str, list[str]]:
            """Return (hostname, addresses) using the system resolver."""
            hostname = ""
            addresses: list[str] = []
            try:
                if _is_ip(target.host):
                    try:
                        hostname = socket.gethostbyaddr(target.host)[0]
                    except (socket.herror, socket.gaierror, OSError) as exc:
                        logger.debug("rdns: no PTR for %s: %s", target.host, exc)
                    if hostname:
                        try:
                            addresses = sorted({socket.gethostbyname(hostname)})
                        except (socket.herror, socket.gaierror, OSError) as exc:
                            logger.debug("rdns: forward lookup of %s failed: %s", hostname, exc)
                else:
                    try:
                        addresses = sorted({socket.gethostbyname(target.host)})
                    except (socket.herror, socket.gaierror, OSError) as exc:
                        logger.debug("rdns: forward lookup of %s failed: %s", target.host, exc)
            except Exception:
                logger.debug("rdns: resolver error on %s", target.host, exc_info=True)
            return hostname, addresses

        try:
            deadline = time.monotonic() + max(ctx.timeout * _PROBE_TIMEOUT_FACTOR, 0.05)
            hostname, addresses = await asyncio.to_thread(_resolve_in_daemon, _resolve, deadline)
        except Exception:
            logger.debug("rdns module failed on %s", target, exc_info=True)
            return findings

        if not hostname and not addresses:
            return findings

        data: dict[str, object] = {"addresses": addresses}
        summary_parts: list[str] = []
        if hostname:
            data["hostname"] = hostname
            summary_parts.append(tr("summary.rdns_hostname", hostname=hostname))
        if addresses:
            summary_parts.append(tr("summary.rdns_addresses", addresses=", ".join(addresses)))

        logger.info("rdns: %s -> hostname=%s addresses=%s", target.host, hostname or "?", addresses)
        findings.append(
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary="; ".join(summary_parts),
                data=data,
            )
        )
        return findings
