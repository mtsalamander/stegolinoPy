"""The Devices tab: hybrid network graph (passive ARP fill + live TCP sweep).
Last updated: 2026-12-27 23:06

What it is for:
    Answers "who is on this network?" the moment the user applies an IP range.
    Discovery is hybrid on purpose:

      1. Passive (instant): the OS ARP cache is read and every entry that
         falls inside the applied CIDR cover is plotted right away — no
         packets sent, whatever the system already learned is shown.
      2. Active (streaming): a bounded TCP-connect sweep probes a small set
         of common ports (22/80/443/445/3389) across the range; every host
         that answers is upgraded to "live" and its open ports recorded,
         streamed into the graph as it happens.

    The sweep honours the app's RestrictionPolicy (blocked hosts are skipped
    and counted, never dialled) and is capped at _SWEEP_MAX_HOSTS addresses
    so an enormous range cannot exhaust the machine.

Flow:
    1. The main window calls DeviceGraphPane.set_network() + .clear() when a
       range is applied, then runs a worker thread: arp_devices() (blocking,
       off the Tk loop) followed by a fresh asyncio loop running
       sweep_network().
    2. sweep_network() probes every host (policy-gated, semaphore-bounded,
       cooperative cancellation via ScanContext) and reports each confirmed
       host through the on_device callback.
    3. Devices flow back through the window's queue; DeviceGraphPane.upsert()
       merges them into the device book (ARP facts survive a live confirmation)
       and DeviceGraph repaints: the applied CIDR cover as a central hub node,
       one pill per device on an ellipse around it, edges radiating from the
       hub. Click a pill to pin its MAC/vendor/open ports in the info row.
       When the sweep ends, note_sweep_done() records the policy-skip count
       and flips the info row to the "nothing found" line if the book is empty.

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
import tkinter as tk
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from stegolinopy import gui_theme
from stegolinopy.core.models import ScanContext
from stegolinopy.engine import RestrictionPolicy, ScanPolicyError
from stegolinopy.i18n import tr
from stegolinopy.modules.arpscan import lookup_vendor, read_arp_cache

logger = logging.getLogger(__name__)

#: Ports the live sweep probes per host (the classic "what is this box" set).
#: A module-level tuple on purpose: tests monkeypatch it to a single port.
_SWEEP_PORTS: tuple[int, ...] = (22, 80, 443, 445, 3389)

#: Upper bound on how many addresses one range may put on the wire. A /8
#: cover would otherwise mean millions of probes; the first `cap` addresses
#: (in network order) are swept and the rest silently dropped.
_SWEEP_MAX_HOSTS = 4096


@dataclass
class Device:
    """One discovered network device — the Devices tab's unit of account.

    `live` means the TCP sweep confirmed at least one open port; an ARP-only
    device is layer-2 visible but was never (or not yet) reachable by connect.
    """

    ip: str
    mac: str = ""
    vendor: str = ""
    ports: set[int] = field(default_factory=set)
    live: bool = False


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
    """The host addresses covered by the CIDR blocks, in network order.

    Truncated at `cap` addresses in total, so even a /8 cover yields a bounded
    probe list. /31 and /32 covers keep both/their single address (point-to-point
    links are real neighbours too).
    """
    hosts: list[str] = []
    for net_str in nets:
        remaining = cap - len(hosts)
        if remaining <= 0:
            break
        net = ipaddress.ip_network(net_str, strict=False)
        hosts.extend(str(addr) for addr in itertools.islice(net.hosts(), remaining))
    return hosts


def arp_devices(nets: Iterable[str]) -> list[Device]:
    """Passive discovery: the OS ARP cache, filtered to the given networks.

    read_arp_cache() shells out to `arp -a`/`ip neigh` (blocking, up to 5 s),
    so call this from a worker thread, never on the Tk event loop.
    """
    nets = list(nets)
    devices: list[Device] = []
    for ip, mac in read_arp_cache():
        if ip_in_networks(ip, nets):
            devices.append(Device(ip=ip, mac=mac, vendor=lookup_vendor(mac)))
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

    async def probe_port(host: str, port: int) -> int | None:
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (asyncio.TimeoutError, OSError):
            logger.debug("device sweep: %s:%d not open", host, port)
            return None
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 - best-effort close, as in portscan
            logger.debug("device sweep: writer close failed", exc_info=True)
        return port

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
        open_ports = [p for p in found if p is not None]
        if open_ports:
            live += 1
            logger.info("device sweep: %s live (ports: %s)", host, open_ports)
            on_device(Device(ip=host, ports=set(open_ports), live=True))

    await asyncio.gather(*(probe_host(host) for host in hosts))
    return live, blocked


def _ip_sort_key(ip: str) -> int:
    """Numeric sort key for an IP literal (unparseable input sorts first)."""
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


class DeviceGraph(tk.Canvas):
    """The radial network drawing: hub node, device pills, radiating edges.

    Drawing is stateless from the widget's point of view — redraw() is handed
    the device list, the hub label and the selected IP on every refresh — and
    re-reads gui_theme at draw time, so a palette flip is just another redraw.
    Clicking a pill (or empty canvas) reports the IP through on_pick.
    """

    def __init__(self, master, on_pick: Callable[[str], None], **kwargs):
        super().__init__(master, highlightthickness=0, **kwargs)
        self._on_pick = on_pick
        self._state: tuple[list[Device], str, str] = ([], "", "")
        self._node_items: dict[int, str] = {}
        self._last_w = -1
        self._last_h = -1
        self.bind("<Configure>", self._on_configure)
        self.bind("<Button-1>", self._on_press)
        # Hand cursor while over a device pill (tag bindings apply to items).
        self.tag_bind("node", "<Enter>", lambda _e: self.configure(cursor="hand2"))
        self.tag_bind("node", "<Leave>", lambda _e: self.configure(cursor="arrow"))

    def redraw(self, devices: list[Device], hub: str, selected: str) -> None:
        """Store the new state and repaint (the pane calls this on every change)."""
        self._state = (devices, hub, selected)
        self._draw()

    def _on_configure(self, event: tk.Event) -> None:
        if event.width != self._last_w or event.height != self._last_h:
            self._last_w, self._last_h = event.width, event.height
            self._draw()

    def _on_press(self, event: tk.Event) -> None:
        """Click: report the clicked device's IP, or '' for the empty canvas."""
        for item in self.find_overlapping(event.x, event.y, event.x, event.y):
            ip = self._node_items.get(item)
            if ip is not None:
                self._on_pick(ip)
                return
        self._on_pick("")

    def _draw(self) -> None:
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
            self.create_rectangle(
                x - pill_w / 2, y - pill_h / 2, x + pill_w / 2, y + pill_h / 2,
                fill=fill, outline=outline, width=1, tags=("node",),
            )
            text_id = self.create_text(
                x, y, text=device.ip, fill=fg, font=gui_theme.FONT_SMALL,
                anchor="center", tags=("node",),
            )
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


class DeviceGraphPane(tk.Frame):
    """The Devices tab body: the radial graph plus its info row.

    Owns the device book (IP-keyed, merge-on-upsert so an ARP fact survives a
    later live confirmation), the policy-skip counter and the selection. The
    info row shows one thing at a time: the empty hint, the live summary
    (+ a policy-skip note), or the selected device's full record.
    """

    def __init__(self, master, **kwargs):
        super().__init__(master, bg=gui_theme.BG, **kwargs)
        self._devices: dict[str, Device] = {}
        self._blocked = 0
        self._sweep_done = False
        self._selected = ""
        self._hub = ""
        self._graph = DeviceGraph(self, on_pick=self._on_pick)
        self._graph.pack(fill="both", expand=True)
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
            )
        else:
            entry.mac = entry.mac or device.mac
            entry.vendor = entry.vendor or device.vendor
            entry.ports |= device.ports
            entry.live = entry.live or device.live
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
        self._blocked = 0
        self._sweep_done = False
        self._selected = ""
        self._hub = ""
        self._refresh()

    def retranslate(self) -> None:
        """Re-render after a language switch (info row comes from tr())."""
        self._refresh()

    def apply_palette(self) -> None:
        """Re-render after a palette flip (colors come from gui_theme)."""
        self._refresh()

    # --------------------------------------------------------------- internals --
    def _on_pick(self, ip: str) -> None:
        """Canvas click callback: toggle the selection ('' = empty canvas)."""
        self._selected = "" if (not ip or ip == self._selected) else ip
        self._refresh()

    def _refresh(self) -> None:
        devices = sorted(self._devices.values(), key=lambda d: _ip_sort_key(d.ip))
        self._graph.redraw(devices, self._hub, self._selected)
        self._info.configure(text=self._info_text())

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

    def _detail_text(self, device: Device) -> str:
        parts = [device.ip]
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
