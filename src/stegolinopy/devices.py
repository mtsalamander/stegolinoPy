"""Network device discovery: passive ARP fill + bounded live TCP sweep.
Last updated: 2026-12-30 11:47

What it is for:
    The Tk-free engine behind the Devices tab: answers "who is on this
    network?" the moment an IP range is applied. Discovery is hybrid on
    purpose — a passive fill from the OS ARP cache (instant, no packets
    sent), an active TCP-connect liveness sweep over a small set of common
    ports (streaming, every answering host upgraded to "live"), and a
    cosmetic reverse-DNS pass that names the discovered hosts. The sweep
    honours the app's RestrictionPolicy (blocked hosts are skipped and
    counted, never dialled) and every step is capped so an enormous range
    cannot exhaust the machine.

Flow:
    expand_networks() bounds the address space of the CIDR blocks;
    arp_devices() reads the OS ARP cache (blocking — call it from a worker
    thread); sweep_network() probes every host (policy-gated,
    semaphore-bounded, cooperative cancellation via ScanContext) and reports
    each confirmed host through the on_device callback;
    resolve_device_hostnames() fills in best-effort PTR names for the
    discovered hosts. gui_devices.py wraps these with the GUI's
    monkeypatchable globals; the web backend drives the same functions with
    server-side defaults.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import ipaddress
import itertools
import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from stegolinopy.core.models import ScanContext
from stegolinopy.engine import RestrictionPolicy, ScanPolicyError
from stegolinopy.modules.arpscan import lookup_vendor, read_arp_cache_with_interface
from stegolinopy.modules.rdns import resolve_ptr

logger = logging.getLogger(__name__)

#: Ports the live sweep probes per host (the classic "what is this box" set).
#: A module-level tuple on purpose: the GUI wrapper resolves its own copy at
#: call time so tests can monkeypatch it to a single port.
_SWEEP_PORTS: tuple[int, ...] = (22, 80, 443, 445, 3389)

#: Upper bound on how many addresses one range may put on the wire. A /8
#: cover would otherwise mean millions of probes; the first `cap` addresses
#: (in network order) are swept and the rest silently dropped.
_SWEEP_MAX_HOSTS = 4096

#: Bounds on the cosmetic reverse-DNS pass that names discovered hosts: at
#: most this many hosts (IP-sorted order) get a PTR lookup, and no more than
#: this many lookups are in flight at once. rdns.resolve_ptr() adds its own
#: daemon-thread + hard-deadline + slot-cap machinery underneath.
_PTR_MAX_HOSTS = 1024
_PTR_CONCURRENCY = 16


@dataclass
class Device:
    """One discovered network device — the Devices tab's unit of account.

    `live` means the TCP sweep confirmed at least one open port; an ARP-only
    device is layer-2 visible but was never (or not yet) reachable by connect.
    The remaining fields are best-effort extras: `hostname` from the bounded
    PTR pass, `latency_ms` the fastest connect the sweep measured, `interface`
    the OS ARP cache's NIC token where it spells one out.
    """

    ip: str
    mac: str = ""
    vendor: str = ""
    ports: set[int] = field(default_factory=set)
    live: bool = False
    hostname: str = ""
    latency_ms: float | None = None
    interface: str = ""


def ip_in_networks(ip: str, nets: Iterable[str]) -> bool:
    """True when the IP literal falls inside any of the CIDR blocks."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net_str in nets:
        net = ipaddress.ip_network(net_str, strict=False)
        if addr.version == net.version and addr in net:
            return True
    return False


def expand_networks(nets: Iterable[str], cap: int = _SWEEP_MAX_HOSTS) -> list[str]:
    """The addresses covered by the CIDR blocks, in network order.

    Each block expands to its full address space (/31 keeps both ends, /32
    its single address — point-to-point links are real neighbours too),
    truncated at `cap` addresses in total, so even a /8 cover yields a
    bounded probe list.
    """
    hosts: list[str] = []
    for net_str in nets:
        remaining = cap - len(hosts)
        if remaining <= 0:
            break
        net = ipaddress.ip_network(net_str, strict=False)
        first = int(net.network_address)
        addr_cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
        hosts.extend(
            str(addr_cls(first + i))
            for i in itertools.islice(range(net.num_addresses), remaining)
        )
    return hosts


def arp_devices(
    nets: Iterable[str], *, reader: Callable[[], list[tuple[str, str, str]]] | None = None
) -> list[Device]:
    """Passive discovery: the OS ARP cache, filtered to the given networks.

    The reader defaults to arpscan.read_arp_cache_with_interface() (shells
    out to `arp -a`/`ip neigh`, blocking, up to 5 s), so call this from a
    worker thread, never on an event loop. The interface token is best
    effort ("" where the OS output does not spell it out); `reader` is
    injectable for tests.
    """
    if reader is None:
        reader = read_arp_cache_with_interface
    nets = list(nets)
    devices: list[Device] = []
    for ip, mac, interface in reader():
        if ip_in_networks(ip, nets):
            devices.append(Device(ip=ip, mac=mac, vendor=lookup_vendor(mac),
                                  interface=interface))
    return devices


async def sweep_network(
    hosts: Iterable[str],
    *,
    timeout: float,
    concurrency: int,
    policy: RestrictionPolicy,
    on_device: Callable[[Device], None],
    ctx: ScanContext,
    ports: Iterable[int] | None = None,
) -> tuple[int, int]:
    """TCP-connect liveness sweep; returns (live_hosts, blocked_hosts).

    One task per host, gated by a semaphore of `concurrency`; within a host
    the probe ports are connected in parallel (mirroring the portscan
    module). Hosts the policy blocks are counted and skipped without ever
    being dialled; cancellation is cooperative via the ScanContext flag.
    """
    port_list = tuple(ports) if ports is not None else _SWEEP_PORTS
    semaphore = asyncio.Semaphore(max(1, concurrency))
    blocked = 0
    live = 0

    async def probe_port(host: str, port: int) -> tuple[int, float] | None:
        """Connect to one port; return (port, connect ms) or None."""
        started = time.monotonic()
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (asyncio.TimeoutError, OSError):
            logger.debug("device sweep: %s:%d not open", host, port)
            return None
        latency_ms = (time.monotonic() - started) * 1000.0
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 - best-effort close, as in portscan
            logger.debug("device sweep: writer close failed", exc_info=True)
        return port, latency_ms

    async def probe_host(host: str) -> None:
        nonlocal blocked, live
        if ctx.cancelled:
            return
        try:
            policy.check(host)
        except ScanPolicyError:
            blocked += 1
            logger.debug("device sweep: %s blocked by policy", host)
            return
        async with semaphore:
            if ctx.cancelled:
                return
            found = await asyncio.gather(*(probe_port(host, p) for p in port_list))
        # probe_port() yields None for closed/filtered ports: drop those
        # results before unpacking. Unpacking a None result raises TypeError,
        # which would fail the whole gather and orphan every remaining task.
        # (Use a new name — mypy mis-infers a self-referential reassignment
        # of `found` as None; keep the filtered list in `results`.)
        results = [result for result in found if result is not None]
        open_ports = [port for port, _ms in results]
        if open_ports:
            live += 1
            # Fastest successful connect = the host's round-trip ballpark.
            latency_ms = min((ms for _port, ms in results), default=None)
            logger.info("device sweep: %s live (ports: %s)", host, open_ports)
            on_device(Device(ip=host, ports=set(open_ports), live=True,
                             latency_ms=latency_ms))

    tasks = [asyncio.ensure_future(probe_host(host)) for host in hosts]
    try:
        await asyncio.gather(*tasks)
    finally:
        # A child raising would complete the gather early and orphan the
        # remaining tasks; orphaned coroutines finalized against the worker's
        # soon-closed loop raise "Event loop is closed". Retire them here so
        # the loop close is always clean, whatever a probe raised.
        pending = [task for task in tasks if not task.done()]
        if pending:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
    return live, blocked


def _ip_sort_key(ip: str) -> int:
    """Numeric sort key for an IP literal (unparseable sorts first)."""
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def _ip_version(ip: str) -> str:
    """Compact version tag for a row cell ("v4"/"v6"); "" when unparseable."""
    try:
        return f"v{ipaddress.ip_address(ip).version}"
    except ValueError:
        return ""


async def resolve_device_hostnames(
    ips: Iterable[str],
    *,
    timeout: float,
    ctx: ScanContext,
    max_hosts: int | None = None,
    concurrency: int | None = None,
    resolver: Callable[[str, float], str] | None = None,
) -> dict[str, str]:
    """Bounded reverse-DNS pass: best-effort PTR names for discovered hosts.

    One asyncio.to_thread per IP, throttled by a concurrency semaphore and
    capped at max_hosts hosts (IP-sorted order). rdns.resolve_ptr() runs the
    blocking system resolver on a daemon thread behind a hard join deadline,
    so a dead resolver can neither stall this loop nor leak threads; names
    that cannot be resolved simply stay absent. Returns the {ip: hostname}
    map of the successful lookups only. Defaults: _PTR_MAX_HOSTS,
    _PTR_CONCURRENCY, rdns.resolve_ptr.
    """
    if max_hosts is None:
        max_hosts = _PTR_MAX_HOSTS
    if concurrency is None:
        concurrency = _PTR_CONCURRENCY
    if resolver is None:
        resolver = resolve_ptr
    semaphore = asyncio.Semaphore(max(1, concurrency))
    targets = sorted(ips, key=_ip_sort_key)[:max_hosts]

    async def one(ip: str) -> tuple[str, str]:
        if ctx.cancelled:
            return (ip, "")
        async with semaphore:
            hostname = await asyncio.to_thread(resolver, ip, timeout)
        return (ip, hostname)

    results = await asyncio.gather(*(one(ip) for ip in targets))
    return {ip: name for ip, name in results if name}
