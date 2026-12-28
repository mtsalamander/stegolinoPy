"""The Devices tab: hybrid network graph (passive ARP fill + live TCP sweep).
Last updated: 2026-12-28 22:10

What it is for:
    Answers "who is on this network?" the moment the user applies an IP range.
    Discovery is hybrid on purpose:

      1. Passive (instant): the OS ARP cache is read and every entry that
         falls inside the applied CIDR cover is plotted right away — no
         packets sent, whatever the system already learned is shown (plus
         the cache's interface token where the OS spells it out).
      2. Active (streaming): a bounded TCP-connect sweep probes a small set
         of common ports (22/80/443/445/3389) across the range; every host
         that answers is upgraded to "live", its open ports and the
         fastest connect latency recorded, streamed into the graph as it
         happens.
      3. Naming (after the sweep): one bounded reverse-DNS pass (rdns
         .resolve_ptr — daemon thread + hard deadline + slot cap) fills in
         the hostname of every discovered host; failures stay silent.

    The sweep honours the app's RestrictionPolicy (blocked hosts are skipped
    and counted, never dialled) and is capped at _SWEEP_MAX_HOSTS addresses
    so an enormous range cannot exhaust the machine.

Flow:
    1. The main window calls DeviceGraphPane.set_network() + .clear() when a
       range is applied, then runs a worker thread: arp_devices() (blocking,
       off the Tk loop) followed by a fresh asyncio loop running
       sweep_network() and then resolve_device_hostnames().
    2. sweep_network() probes every host (policy-gated, semaphore-bounded,
       cooperative cancellation via ScanContext) and reports each confirmed
       host through the on_device callback.
    3. Devices flow back through the window's queue; DeviceGraphPane.upsert()
       merges them into the device book (ARP facts survive a live
       confirmation) and both views refresh: DeviceGraph repaints (the
       applied CIDR cover as a central hub node, one pill per device on an
       ellipse around it, edges radiating from the hub; hovering a pill
       shows every known fact as a tooltip) and the detail table below it
       re-rows (status, IP, hostname, MAC, vendor, ports + service names,
       latency, interface). Click a pill or a table row to select the
       device in both views; the info row pins the selection's record.
       When the sweep ends, note_sweep_done() records the policy-skip count
       and flips the info row to the "nothing found" line if the book is
       empty.

    Every colour is read from gui_theme at draw time and every string from
    tr(), so the owner's theme observer (apply_palette) and language observer
    (retranslate) only need to trigger a re-render.
"""
from __future__ import annotations

import asyncio
import ipaddress
import itertools
import logging
import math
import re
import time
import tkinter as tk
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from tkinter import ttk

from stegolinopy import gui_theme, services
from stegolinopy.core.models import ScanContext
from stegolinopy.engine import RestrictionPolicy, ScanPolicyError
from stegolinopy.i18n import tr
from stegolinopy.modules.arpscan import lookup_vendor, read_arp_cache_with_interface
from stegolinopy.modules.rdns import resolve_ptr

logger = logging.getLogger(__name__)

#: Ports the live sweep probes per host (the classic "what is this box" set).
#: A module-level tuple on purpose: tests monkeypatch it to a single port.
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

#: Hover delay (ms) before a graph pill's detail tooltip appears — the same
#: default the widget ToolTip helper uses.
_TOOLTIP_DELAY_MS = 550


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


def arp_devices(nets: Iterable[str]) -> list[Device]:
    """Passive discovery: the OS ARP cache, filtered to the given networks.

    read_arp_cache_with_interface() shells out to `arp -a`/`ip neigh`
    (blocking, up to 5 s), so call this from a worker thread, never on the
    Tk event loop. The interface token is best effort ("" where the OS
    output does not spell it out — see arpscan._IFACE_RE).
    """
    nets = list(nets)
    devices: list[Device] = []
    for ip, mac, interface in read_arp_cache_with_interface():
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
    the probe ports are connected in parallel (mirroring the portscan module).
    Hosts the policy blocks are counted and skipped without ever being dialled;
    cancellation is cooperative via the ScanContext flag.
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
    """Numeric sort key for an IP literal (unparseable input sorts first)."""
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def _ip_version(ip: str) -> str:
    """Short "v4"/"v6" tag for an IP literal ("" when unparseable)."""
    try:
        return f"v{ipaddress.ip_address(ip).version}"
    except ValueError:
        return ""


def _row_iid(ip: str) -> str:
    """A Treeview row id for an IP literal (anything non-alphanumeric → "_")."""
    return "d" + re.sub(r"[^0-9A-Za-z]", "_", ip)


async def resolve_device_hostnames(
    ips: Iterable[str], *, timeout: float, ctx: ScanContext
) -> dict[str, str]:
    """Bounded reverse-DNS pass: best-effort PTR names for discovered hosts.

    One asyncio.to_thread per IP, throttled by a _PTR_CONCURRENCY semaphore
    and capped at _PTR_MAX_HOSTS hosts (IP-sorted order). rdns.resolve_ptr()
    runs the blocking system resolver on a daemon thread behind a hard join
    deadline, so a dead resolver can neither stall this loop nor leak
    threads; names that cannot be resolved simply stay absent. Returns the
    {ip: hostname} map of the successful lookups only.
    """
    semaphore = asyncio.Semaphore(max(1, _PTR_CONCURRENCY))
    targets = sorted(ips, key=_ip_sort_key)[:_PTR_MAX_HOSTS]

    async def one(ip: str) -> tuple[str, str]:
        if ctx.cancelled:
            return (ip, "")
        async with semaphore:
            hostname = await asyncio.to_thread(resolve_ptr, ip, timeout)
        return (ip, hostname)

    results = await asyncio.gather(*(one(ip) for ip in targets))
    return {ip: name for ip, name in results if name}


class DeviceGraph(tk.Canvas):
    """The radial network drawing: hub node, device pills, radiating edges.

    Drawing is stateless from the widget's point of view — redraw() is handed
    the device list, the hub label and the selected IP on every refresh — and
    re-reads gui_theme at draw time, so a palette flip is just another redraw.
    Clicking a pill (or empty canvas) reports the IP through on_pick;
    hovering a pill shows its full record as a tooltip (formatter installed
    via set_tooltip(), supplied by the pane so the text stays translatable).
    """

    def __init__(self, master, on_pick: Callable[[str], None], **kwargs):
        super().__init__(master, highlightthickness=0, **kwargs)
        self._on_pick = on_pick
        self._state: tuple[list[Device], str, str] = ([], "", "")
        self._node_items: dict[int, str] = {}
        self._devices_by_ip: dict[str, Device] = {}
        self._tip_text: Callable[[Device], str] | None = None
        self._tip: tk.Label | None = None
        self._tip_after: str | None = None
        self._last_w = -1
        self._last_h = -1
        self.bind("<Configure>", self._on_configure)
        self.bind("<Button-1>", self._on_press)
        # Hand cursor + delayed detail tooltip while over a device pill
        # (tag bindings apply to items).
        self.tag_bind("node", "<Enter>", self._on_node_enter)
        self.tag_bind("node", "<Leave>", self._on_node_leave)

    def set_tooltip(self, formatter: Callable[[Device], str] | None) -> None:
        """Install (or clear, with None) the hover-tooltip text formatter."""
        self._tip_text = formatter

    def redraw(self, devices: list[Device], hub: str, selected: str) -> None:
        """Store the new state and repaint (the pane calls this on every change)."""
        self._state = (devices, hub, selected)
        self._devices_by_ip = {device.ip: device for device in devices}
        self._draw()

    def _on_configure(self, event: tk.Event) -> None:
        if event.width != self._last_w or event.height != self._last_h:
            self._last_w, self._last_h = event.width, event.height
            self._draw()

    def _on_press(self, event: tk.Event) -> None:
        """Click: report the clicked device's IP, or '' for the empty canvas."""
        self._cancel_tip()
        ip = self._ip_at(event.x, event.y)
        self._on_pick(ip)

    def _ip_at(self, x: int, y: int) -> str:
        """The IP of the device pill under a canvas point ("" on empty space)."""
        for item in self.find_overlapping(x, y, x, y):
            ip = self._node_items.get(item)
            if ip is not None:
                return ip
        return ""

    def _on_node_enter(self, event: tk.Event) -> None:
        self.configure(cursor="hand2")
        self._cancel_tip()
        if self._ip_at(event.x, event.y):
            self._tip_after = self.after(_TOOLTIP_DELAY_MS, self._show_tip,
                                         event.x, event.y)

    def _on_node_leave(self, _event: tk.Event) -> None:
        self.configure(cursor="arrow")
        self._cancel_tip()

    def _show_tip(self, x: int, y: int) -> None:
        """Render the hovered pill's full record as an overlay label."""
        self._tip_after = None
        if self._tip is not None or self._tip_text is None:
            return
        ip = self._ip_at(x, y)
        device = self._devices_by_ip.get(ip) if ip else None
        if device is None:
            return
        text = self._tip_text(device)
        if not text:
            return
        self._tip = tk.Label(
            self, text=text, justify="left", background=gui_theme.CARD,
            foreground=gui_theme.TEXT, font=gui_theme.FONT_SMALL, wraplength=300,
            relief="flat", borderwidth=1,
        )
        self._tip.place(x=x + 14, y=y + 16)
        self._tip.lift()

    def _cancel_tip(self) -> None:
        if self._tip_after is not None:
            self.after_cancel(self._tip_after)
            self._tip_after = None
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None

    def _draw(self) -> None:
        self._cancel_tip()
        self.delete("all")
        self._node_items.clear()
        self.configure(bg=gui_theme.BG)
        w = self.winfo_width()
        h = self.winfo_height()
        if w <= 1 or h <= 1:
            return  # not mapped yet; <Configure> will fire then
        devices, hub, selected = self._state
        cx, cy = w / 2, h / 2
        n = len(devices)
        # Ellipse geometry: big enough to look airy, small enough to keep the
        # pills inside the window at any device count.
        rx = max(80.0, w / 2 - 110)
        ry = max(60.0, h / 2 - 70)
        positions: list[tuple[Device, float, float]] = []
        for i, device in enumerate(devices):
            angle = -math.pi / 2 + 2 * math.pi * i / n if n else 0.0
            positions.append((device, cx + rx * math.cos(angle), cy + ry * math.sin(angle)))
        # Edges first, so the pills and the hub cover their centre ends.
        for _device, x, y in positions:
            self.create_line(cx, cy, x, y, fill=gui_theme.BORDER)
        self._draw_nodes(positions, selected)
        self._draw_hub(hub, cx, cy)

    def _draw_nodes(self, positions: list[tuple[Device, float, float]], selected: str) -> None:
        # One uniform pill width for the whole graph: measure the longest IP
        # label once (a temporary off-screen text item) instead of guessing.
        pill_w = 96
        if positions:
            longest = max(device.ip for device, _x, _y in positions)
            pill_w = self._measure_text(longest, gui_theme.FONT_SMALL) + 20
        pill_h = 20
        for device, x, y in positions:
            if device.ip == selected:
                # Selection ring: palette-following outline just outside the pill.
                self.create_rectangle(
                    x - pill_w / 2 - 4, y - pill_h / 2 - 4,
                    x + pill_w / 2 + 4, y + pill_h / 2 + 4,
                    outline=gui_theme.TEXT, width=2, fill="",
                )
            fill = gui_theme.ACCENT if device.live else gui_theme.BG
            fg = "#ffffff" if device.live else gui_theme.TEXT_MUTED
            outline = "" if device.live else gui_theme.BORDER
            rect_id = self.create_rectangle(
                x - pill_w / 2, y - pill_h / 2, x + pill_w / 2, y + pill_h / 2,
                fill=fill, outline=outline, width=1, tags=("node",),
            )
            text_id = self.create_text(
                x, y, text=device.ip, fill=fg, font=gui_theme.FONT_SMALL,
                anchor="center", tags=("node",),
            )
            # Both the pill and its label map back to the IP, so a hover or
            # click anywhere on the pill resolves to the device.
            self._node_items[rect_id] = device.ip
            self._node_items[text_id] = device.ip

    def _draw_hub(self, hub: str, cx: float, cy: float) -> None:
        if not hub:
            return
        # Clamp absurdly long covers (a From/To spanning half the IPv4 space
        # yields hundreds of CIDR blocks) to a readable stub.
        if len(hub) > 80:
            hub = hub[:77] + "…"
        font = ("TkDefaultFont", 10, "bold")
        hub_w = self._measure_text(hub, font) + 28
        hub_h = 26
        self.create_rectangle(
            cx - hub_w / 2, cy - hub_h / 2, cx + hub_w / 2, cy + hub_h / 2,
            fill=gui_theme.ACCENT, outline="", tags=("hub",),
        )
        self.create_text(cx, cy, text=hub, fill="#ffffff", font=font,
                         anchor="center", tags=("hub",))

    def _measure_text(self, text: str, font: tuple) -> int:
        """Pixel width of `text` in `font`; a character-count estimate as fallback."""
        probe = self.create_text(-10_000, -10_000, text=text, anchor="center", font=font)
        bbox = self.bbox(probe)
        self.delete(probe)
        if bbox is None:  # unrealised font / withdrawn canvas
            return len(text) * 7
        return int(bbox[2] - bbox[0])


#: The detail table's columns below the graph: (column id, width). Heading
#: text comes from tr("devices.col.<id>") at build/retranslate time; the id
#: doubles as the translation-suffix so headings and tooltip labels can never
#: drift apart.
_TABLE_COLUMNS: tuple[tuple[str, int], ...] = (
    ("status", 90), ("ip", 130), ("hostname", 170), ("mac", 160),
    ("vendor", 110), ("ports", 240), ("latency", 90), ("iface", 120),
)


class DeviceGraphPane(tk.Frame):
    """The Devices tab body: the radial graph, a detail table and the info row.

    Owns the device book (IP-keyed, merge-on-upsert so an ARP fact survives a
    later live confirmation), the policy-skip counter and the selection. The
    detail table lists every device with all its known facts (status, IP,
    hostname, MAC, vendor, ports + service names, latency, interface);
    selecting a row highlights the pill on the graph and vice versa. The info
    row shows one thing at a time: the empty hint, the live summary (+ a
    policy-skip note), or the selected device's full record.
    """

    def __init__(self, master, **kwargs):
        super().__init__(master, bg=gui_theme.BG, **kwargs)
        self._devices: dict[str, Device] = {}
        self._blocked = 0
        self._sweep_done = False
        self._selected = ""
        self._hub = ""
        self._iid_to_ip: dict[str, str] = {}
        self._graph = DeviceGraph(self, on_pick=self._on_pick)
        self._graph.pack(fill="both", expand=True)
        self._graph.set_tooltip(self._device_tooltip)
        # Detail table: one row per device, every known fact a column; a
        # vertical scrollbar keeps big books browsable. Row iids are sanitized
        # IPs mapped back through _iid_to_ip.
        self._table = ttk.Treeview(
            self, columns=tuple(col for col, _w in _TABLE_COLUMNS),
            show="headings", height=8,
        )
        self._table_scroll = ttk.Scrollbar(self, orient="vertical",
                                           command=self._table.yview)
        self._table.configure(yscrollcommand=self._table_scroll.set)
        for col, width in _TABLE_COLUMNS:
            self._table.heading(col, text=tr(f"devices.col.{col}"))
            self._table.column(col, width=width, stretch=(col in ("hostname", "ports")))
        gui_theme.configure_zebra_tag(self._table)
        self._table.bind("<<TreeviewSelect>>", self._on_table_select)
        self._table.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=(0, 2))
        self._table_scroll.pack(side="right", fill="y", padx=(0, 8), pady=(0, 2))
        self._info = tk.Label(self, bg=gui_theme.BG, fg=gui_theme.TEXT_MUTED,
                              font=gui_theme.FONT_SMALL, anchor="w", justify="left")
        self._info.pack(fill="x", padx=8, pady=(2, 4))
        self._refresh()

    # ------------------------------------------------------------- public API --
    def upsert(self, device: Device) -> None:
        """Merge one discovered device into the book and repaint."""
        entry = self._devices.get(device.ip)
        if entry is None:
            self._devices[device.ip] = Device(
                ip=device.ip, mac=device.mac, vendor=device.vendor,
                ports=set(device.ports), live=device.live,
                hostname=device.hostname, latency_ms=device.latency_ms,
                interface=device.interface,
            )
        else:
            entry.mac = entry.mac or device.mac
            entry.vendor = entry.vendor or device.vendor
            entry.ports |= device.ports
            entry.live = entry.live or device.live
            entry.hostname = entry.hostname or device.hostname
            if entry.latency_ms is None:
                entry.latency_ms = device.latency_ms
            entry.interface = entry.interface or device.interface
        self._refresh()

    def note_sweep_done(self, blocked: int) -> None:
        """Record the end of one live sweep: policy skips + the done flag.

        The info row grows a policy-skip note, and an empty device book turns
        into the "nothing found" line (the pre-sweep empty hint would be a
        lie once the sweep has actually run).
        """
        self._blocked = blocked
        self._sweep_done = True
        self._refresh()

    def set_network(self, label: str) -> None:
        """Set the hub label (the applied CIDR cover) and repaint."""
        self._hub = label
        self._refresh()

    def clear(self) -> None:
        """Reset to the empty state (a new range supersedes the old graph)."""
        self._devices.clear()
        self._iid_to_ip.clear()
        self._blocked = 0
        self._sweep_done = False
        self._selected = ""
        self._hub = ""
        self._refresh()

    def retranslate(self) -> None:
        """Re-render after a language switch (headings + info row from tr())."""
        for col, _width in _TABLE_COLUMNS:
            self._table.heading(col, text=tr(f"devices.col.{col}"))
        self._refresh()

    def apply_palette(self) -> None:
        """Re-render after a palette flip (colors come from gui_theme)."""
        self._refresh()

    # --------------------------------------------------------------- internals --
    def _on_pick(self, ip: str) -> None:
        """Canvas click callback: toggle the selection ('' = empty canvas)."""
        self._selected = "" if (not ip or ip == self._selected) else ip
        self._refresh()

    def _on_table_select(self, _event=None) -> None:
        """A table row was selected: mirror it onto the graph (and the info row)."""
        selection = self._table.selection()
        ip = self._iid_to_ip.get(selection[0]) if selection else ""
        if ip and ip != self._selected:
            self._selected = ip
            self._refresh()

    def _refresh(self) -> None:
        devices = sorted(self._devices.values(), key=lambda d: _ip_sort_key(d.ip))
        self._graph.redraw(devices, self._hub, self._selected)
        self._refresh_table(devices)
        self._info.configure(text=self._info_text())

    def _refresh_table(self, devices: list[Device]) -> None:
        """Rebuild the detail table's rows (display-only, IP-sorted like the graph)."""
        self._table.delete(*self._table.get_children())
        self._iid_to_ip.clear()
        for pos, device in enumerate(devices):
            iid = _row_iid(device.ip)
            self._iid_to_ip[iid] = device.ip
            tags = ("odd",) if pos % 2 else ()
            self._table.insert("", "end", iid=iid,
                               values=self._row_values(device), tags=tags)
        if self._selected:
            # Keep the table's selection in sync with the graph's ring; a
            # programmatic selection_set re-fires <<TreeviewSelect>>, which
            # _on_table_select ignores because _selected already matches.
            for iid, ip in self._iid_to_ip.items():
                if ip == self._selected:
                    self._table.selection_set(iid)
                    break
        else:
            self._table.selection_remove(*self._table.get_children())

    def _info_text(self) -> str:
        if self._selected:
            device = self._devices.get(self._selected)
            if device is not None:
                return self._detail_text(device)
        if not self._devices:
            base = tr("devices.nothing_found") if self._sweep_done else tr("devices.empty_hint")
        else:
            total = len(self._devices)
            live = sum(1 for d in self._devices.values() if d.live)
            base = tr("devices.summary", total=total, live=live, arp=total - live)
        if self._blocked:
            base += " — " + tr("devices.blocked", count=self._blocked)
        return base

    def _ports_cell(self, device: Device) -> str:
        """Compact "port/service-name" list ("" when nothing was found)."""
        if not device.ports:
            return ""
        return ", ".join(f"{p}/{services.lookup(p).name}" for p in sorted(device.ports))

    def _latency_cell(self, device: Device) -> str:
        """The sweep's fastest connect time ("" when never measured)."""
        if device.latency_ms is None:
            return ""
        return f"{device.latency_ms:.1f} ms"

    def _iface_cell(self, device: Device) -> str:
        """Best-effort interface token + the address-family tag, e.g. "en0 · v4"."""
        parts = [device.interface or "—"]
        version = _ip_version(device.ip)
        if version:
            parts.append(version)
        return " · ".join(parts)

    def _row_values(self, device: Device) -> tuple[str, ...]:
        """One table row: every known fact, in _TABLE_COLUMNS order."""
        status = tr("devices.status.live") if device.live else tr("devices.status.arp")
        return (
            status,
            device.ip,
            device.hostname or "—",
            device.mac or "—",
            device.vendor or "—",
            self._ports_cell(device) or "—",
            self._latency_cell(device) or "—",
            self._iface_cell(device),
        )

    def _device_tooltip(self, device: Device) -> str:
        """The hover tooltip: one line per known fact about a device."""
        status = tr("devices.status.live") if device.live else tr("devices.status.arp")
        lines = [f"{device.ip} — {status}"]
        if device.hostname:
            lines.append(f"{tr('devices.col.hostname')}: {device.hostname}")
        if device.mac:
            lines.append(tr("summary.mac_vendor", mac=device.mac, vendor=device.vendor)
                         if device.vendor else tr("summary.mac", mac=device.mac))
        ports = self._ports_cell(device)
        if ports:
            lines.append(f"{tr('devices.col.ports')}: {ports}")
        latency = self._latency_cell(device)
        if latency:
            lines.append(f"{tr('devices.col.latency')}: {latency}")
        lines.append(f"{tr('devices.col.iface')}: {self._iface_cell(device)}")
        return "\n".join(lines)

    def _detail_text(self, device: Device) -> str:
        status = tr("devices.status.live") if device.live else tr("devices.status.arp")
        parts = [status, device.ip]
        if device.hostname:
            parts.append(tr("summary.rdns_hostname", hostname=device.hostname))
        if device.mac and device.vendor:
            parts.append(tr("summary.mac_vendor", mac=device.mac, vendor=device.vendor))
        elif device.mac:
            parts.append(tr("summary.mac", mac=device.mac))
        elif device.vendor:
            parts.append(device.vendor)
        if device.ports:
            ports = ", ".join(str(p) for p in sorted(device.ports))
            parts.append(tr("devices.open_ports", ports=ports))
        return " — ".join(parts)
