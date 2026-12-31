"""Tkinter GUI: scan orchestration, results table, byte-level analysis pane.
Last updated: 2026-12-31 21:40

What it is for:
    The desktop front end: pick the scan range/ports/modules, run scans or the
    self-test, inspect findings, and analyze captured bytes (hexdump +
    layer tree). Launch with: python -m stegolinopy.gui

Flow:
    1. Inputs: range (start-end IPs, a CIDR, or a single IP), ports, timeout,
       concurrency, module checkboxes (generated from default_registry()).
    2. Start Scan: parse_targets() -> ScanRunner in a worker thread;
       findings stream back via a queue polled by the Tk event loop; the
       Devices tab sweeps the scanned range alongside the scan.
    3. Double-click a row: JSON details, hexdump, and layer tree of its
       capture; the Flow tab animates the protocol dataflow
       (gui_flow.FlowPanel); the Scan tab's pipeline stage strip shows the
       live per-stage tokens (gui_analysis.PipelineStageStrip).
    4. Self-Test (scan form actions row) scans a local loopback server;
       Run Tests opens a dedicated window streaming pytest output
       (gui_testrunner); Export JSON writes the report to disk; Export
       PCAP writes the captured wire bytes as a libpcap file
       (Wireshark-readable); Import JSON appends a saved report back
       into the tables (importer.py); the History tab lists every
       completed scan from a sqlite3 store (history.py): the panel
       lists the runs, diffs two of them (new vs. resolved findings)
       and deletes old ones.
    - Row identity: findings keep their own list position, and each tree row
      carries a "_findings:N" iid so selection maps back to the right finding
      even while the table is sorted.
    - Sorting is display-only: the model list order never changes; _render_rows()
      re-inserts rows in sort order with alternating-row tags.
    - Filtering is display-only too: the filter bar (free text over every
      cell + a severity dropdown) hides non-matching rows in both tables;
      the model, sorting and exports are unaffected. Right-click (or
      ctrl-click) a row for quick actions: analyze, copy, filter by that
      finding's severity/module/host.
    - The main window is a web-style shell: a compact brand bar (title,
      version chip, tagline, clickable mascot, language picker, dark-mode
      toggle) above a centered, scrollable content column with a flat tab
      strip (Scan / Analysis / Devices / CVE / Flow / History / Tools),
      mirroring the web app's views. The Scan tab holds the connection
      card, the module checkboxes + start/stop + self-test, the progress
      card (lifecycle line + thin determinate bar), the pipeline stage
      strip (gui_analysis.PipelineStageStrip: one live token card per
      engine stage), the severity/export toolbar, the protocol-findings
      table, the details/help strip and the activity canvas; the Analysis
      tab holds the hexdump + OSI layer tree and is selected automatically
      whenever a finding is analyzed; the Devices tab is the hybrid network
      graph (gui_devices: an ARP-cache fill plus a live TCP sweep and a
      bounded reverse-DNS naming pass, plotted around the scanned range as
      soon as a scan starts — hover a pill for its full record, or use the
      detail table below the graph); the CVE tab is the CVE dashboard
      (gui_cve: hero banner with severity badges, the CVE table, an inline
      record pane); the Flow tab embeds the protocol-dataflow animation
      (gui_flow.FlowPanel); the History tab embeds the scan-history browser
      (gui_history.HistoryPanel); the Tools tab holds the two remaining
      developer tools (Run Tests, the OSI model explorer).
    - All user-facing strings go through tr(); the language dropdown swaps the
      language and _on_language_changed() re-renders every static label.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import queue
import sys
import threading
import time
import tkinter as tk
import types
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any

from stegolinopy import __version__, gui_mascot, gui_theme
from stegolinopy.analysis.osi_model import layer_name
from stegolinopy.analysis.pcapreader import read_pcap
from stegolinopy.analysis.views import HexdumpView, LayerTreeView
from stegolinopy.core.models import (
    CONCURRENCY_MAX,
    CONCURRENCY_MIN,
    DEFAULT_CONCURRENCY,
    TIMEOUT_MAX,
    TIMEOUT_MIN,
    Finding,
    ScanContext,
    ScanReport,
    Target,
)
from stegolinopy.core.module import ScanModule
from stegolinopy.core.netio import MAX_USER_FILE_BYTES
from stegolinopy.engine import (
    RestrictionPolicy,
    ScanPolicyError,
    is_private,
    parse_range_spec,
    parse_targets,
)
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.engine.selftest import run_selftest
from stegolinopy.gui_analysis import PipelineStageStrip
from stegolinopy.gui_common import ScanActivityCanvas, SeverityChips, TabStrip, set_text
from stegolinopy.gui_cve import CveDetailPane, CveHeroBanner, cve_detail_fields
from stegolinopy.gui_devices import (
    Device,
    DeviceGraphPane,
    arp_devices,
    expand_networks,
    resolve_device_hostnames,
    sweep_network,
)
from stegolinopy.gui_flow import FlowPanel
from stegolinopy.gui_history import HistoryPanel
from stegolinopy.gui_osi import OsIModelWindow
from stegolinopy.gui_scroll import ScrollablePage
from stegolinopy.gui_testrunner import TestRunnerWindow
from stegolinopy.gui_theme import apply_theme
from stegolinopy.history import HistoryStore
from stegolinopy.i18n import (
    add_language_observer,
    available_languages,
    detect_language,
    get_language,
    language_name,
    remove_language_observer,
    set_language,
    tr,
)
from stegolinopy.importer import findings_from_json
from stegolinopy.modules import default_registry
from stegolinopy.output import count_pcap_packets, findings_to_csv, findings_to_html, findings_to_pcap
from stegolinopy.profiles import ProfileStore, TimingProfile
from stegolinopy.services import TOP_PORTS as _TOP_PORTS
from stegolinopy.services import describe_port

ctk = gui_theme.ctk

logger = logging.getLogger(__name__)

COLUMNS = ("severity", "module", "osi", "target", "capture", "frames", "timing", "summary")
CVE_COLUMNS = ("severity", "id", "score", "status", "summary")

_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
# Dropdown order for the severity filter (matches _SEVERITY_RANK).
_SEVERITY_ORDER = ("high", "medium", "low", "info")

#: Stable tab keys of the content area (i18n keys; the TabStrip labels them).
_TAB_KEYS = ("tab_scan", "tab_analysis", "tab_devices", "tab_cve", "flow", "history", "tab_tools")

#: Content column width cap, mirroring the web app's `max-w-5xl` main element.
_CONTENT_MAX_WIDTH = 1024

#: Bounds for the timing spinboxes. The widgets accept arbitrary typed text,
#: so every read goes through App._timing_inputs(), which validates type +
#: range and shows a translated error instead of crashing the callback.
#: The values themselves live in core.models (shared with the CLI).
_TIMEOUT_MIN, _TIMEOUT_MAX = TIMEOUT_MIN, TIMEOUT_MAX
_CONCURRENCY_MIN, _CONCURRENCY_MAX = CONCURRENCY_MIN, CONCURRENCY_MAX

#: Display glyphs shown in the severity column (macOS Tk renders emoji).
_SEVERITY_GLYPH = {"high": "\U0001f534", "medium": "\U0001f7e0", "low": "\U0001f7e1", "info": "\U0001f7e2"}

#: Emoji prefix per scan module, shown next to the module checkbox label.
_MODULE_ICON = {
    "portscan": "\U0001f50c",  # 🔌
    "banner": "\U0001f4ac",   # 💬
    "httpprobe": "\U0001f310",  # 🌐
    "tlsprobe": "\U0001f512",  # 🔒
    "icmp": "\U0001f4df",     # 📟
    "snmp": "\U0001f5a5",     # 🖥
    "arpscan": "\U0001f9ed",  # 🧭
    "cve": "\U0001f6e1",      # 🛡
    "rdns": "\U0001f4c7",     # 📇
    "osfingerprint": "\U0001f9ec",  # 🧬
    "discovery": "\U0001f4e1",       # 📡
    "sshprobe": "\U0001f511",        # 🔑
    "ntpprobe": "\U0001f551",        # 🕑
    "quicprobe": "\U0001f680",       # 🚀
    "wsprobe": "\U0001f504",          # 🔄
    "dnsprobe": "\U0001f30d",        # 🌍
    "smtpprobe": "\U0001f4e7",        # ✉️
    "ftpprobe": "\U0001f4c1",         # 📁
    "redisprobe": "\U0001f9e0",       # 🧠
    "mqttprobe": "\U0001f4ee",        # 📮
    "modbusprobe": "\U0001f3ed",      # 🏭
    "vncprobe": "\U0001f5b5",         # 🖥️
    "ldapprobe": "\U0001f4d6",        # 📖
    "wol": "\U000026a1",         # ⚡
}

#: Maximum module checkboxes per row in the control bar. Bounding the row
#: width (instead of splitting the boxes into ever-wider halves) is what
#: keeps the action/tool buttons on screen as the registry grows: extra
#: modules add grid rows (the abundant axis), not strip width.
_MODULE_ROW_CAP = 6

#: Emoji prefix per tool button, keyed by the tr() label key.
_TOOL_ICON = {
    "self_test": "\U0001f9ea",  # 🧪
    "run_tests": "\U0001f9ea",  # 🧪
    "osi_model": "\U0001f9e9",  # 🧩
    "export_json": "\U0001f4be",  # 💾
    "export_pcap": "\U0001f4e6",  # 📦
    "export_csv": "\U0001f4c8",   # 📈 chart increasing (spreadsheet rows)
    "export_html": "\U0001f310",  # 🌐 globe with meridians (web page)
    "import_json": "\U0001f4e5",  # 📥 inbox tray (JSON import)
    "import_pcap": "\U0001f4e1",  # 📡 satellite antenna (wire capture import)
    "start_scan": "\u25b6",    # ▶
    "stop": "\u23f9",          # ⏹
    "theme": "\U0001f317",     # 🌗 waxing gibbous moon (light/dark toggle)
}

#: Emoji prefix per tab-strip tab, keyed by the tr() label key.
_TAB_ICON = {
    "tab_scan": "\U0001f4e1",      # 📡 satellite antenna (scanning the airwaves)
    "tab_analysis": "\U0001f52c",  # 🔬 microscope (analysing the findings)
    "tab_devices": "\U0001f310",   # 🌐 globe with meridians (the network graph)
    "tab_cve": "\U0001f6e1",       # 🛡 shield (the CVE dashboard)
    "flow": "\U0001f30a",          # 🌊 water wave (the protocol dataflow)
    "history": "\U0001f558",       # 🕘 eight o'clock (the scan history)
    "tab_tools": "\U0001f9f0",     # 🧰 toolbox (the utility tools)
}

#: Emoji prefix per port-preset button, keyed by the preset name.
_PRESET_ICON = {
    "top": "\U0001f51d",      # 🔝
    "wellknown": "\U0001f4cc",  # 📌
    "all": "\U0001f310",      # 🌐
    "custom": "\U0001f6e0",   # 🛠
}

# One-line "what is this good for" explanations, keyed by module name.
_MODULE_HELP_KEYS = {
    "portscan": "help.portscan",
    "banner": "help.banner",
    "httpprobe": "help.httpprobe",
    "tlsprobe": "help.tlsprobe",
    "icmp": "help.icmp",
    "snmp": "help.snmp",
    "arpscan": "help.arpscan",
    "cve": "help.cve",
    "rdns": "help.rdns",
    "osfingerprint": "help.osfingerprint",
    "discovery": "help.discovery",
    "sshprobe": "help.sshprobe",
    "ntpprobe": "help.ntpprobe",
    "quicprobe": "help.quicprobe",
    "wsprobe": "help.wsprobe",
    "dnsprobe": "help.dnsprobe",
    "smtpprobe": "help.smtpprobe",
    "ftpprobe": "help.ftpprobe",
    "redisprobe": "help.redisprobe",
    "mqttprobe": "help.mqttprobe",
    "modbusprobe": "help.modbusprobe",
    "vncprobe": "help.vncprobe",
    "ldapprobe": "help.ldapprobe",
    "wol": "help.wol",
}

_PRESET_HELP_KEYS = {
    "top": "preset_top",
    "wellknown": "preset_wellknown",
    "all": "preset_all",
    "custom": "preset_custom",
}

# Short labels for the port-preset buttons; the full explanations live in
# the tooltips and the help pane.
_PRESET_BUTTON_TEXT = {
    "top": f"top {len(_TOP_PORTS)}",
    "wellknown": "well-known",
    "all": "all ports",
    "custom": "custom",
}

_COLUMN_TITLE_KEYS = {
    "severity": "severity",
    "module": "module",
    "osi": "osi_layer_col",
    "target": "target",
    "capture": "capture",
    "frames": "frames",
    "timing": "timing_col",
    "summary": "summary",
    "id": "cve_id_col",
    "score": "cve_score_col",
    "status": "cve_status_col",
}


def _module_help(name: str) -> str:
    key = _MODULE_HELP_KEYS.get(name)
    return tr(key) if key else tr("help.custom")


def _tool_label(key: str) -> str:
    """Translated label for a tool button, prefixed with its emoji glyph."""
    return f"{_TOOL_ICON.get(key, '')} {tr(key)}".strip()


def _tab_label(key: str) -> str:
    """Translated label for a tab-strip tab, prefixed with its emoji glyph.

    The translation tables stay emoji-free; the glyph lives here so a language
    switch re-prefixes whatever the new language's label is.
    """
    return f"{_TAB_ICON.get(key, '')} {tr(key)}".strip()


def _column_key(name: str) -> str:
    return _COLUMN_TITLE_KEYS.get(name, name)


def _preset_help(name: str) -> str:
    return tr(_PRESET_HELP_KEYS[name])


def _note_bg() -> str:
    """Theme-aware amber note background (amber-50 light / amber-950 dark).

    The help pane keeps its sticky-note identity across palettes; the muted
    text on it clears WCAG AA in both (4.6:1 light, 5.7:1 dark).
    """
    return "#fffbeb" if not gui_theme.is_dark() else "#422006"


def _finding_key(finding: Finding, column: str, timing: dict[tuple[str, str], float] | None = None) -> Any:
    """Sort key for one finding in the given column (severity-aware, case-insensitive).

    The optional ``timing`` map holds per-probe durations keyed by
    (module, str(target)); it backs the numeric sort of the timing column.
    """
    if column == "severity":
        return (_SEVERITY_RANK.get(finding.severity, -1),)
    if column == "capture":
        return (len(finding.capture or b""),)
    if column == "frames":
        return (len(finding.frames or []),)
    if column == "timing":
        seconds = (timing or {}).get((finding.module, str(finding.target)))
        return (-1.0 if seconds is None else seconds,)
    if column == "target":
        host, _, port = str(finding.target).rpartition(":")
        try:
            return (host, int(port))
        except ValueError:
            return (host, -1)
    if column == "id":
        hit = finding.data.get("cve")
        return (str(hit.get("id", "")) if isinstance(hit, dict) else "",)
    if column == "score":
        hit = finding.data.get("cve")
        score = hit.get("base_score") if isinstance(hit, dict) else None
        return ((score if isinstance(score, (int, float)) else -1.0),)
    if column == "status":
        hit = finding.data.get("cve")
        return (str(hit.get("status", "")) if isinstance(hit, dict) else "",)
    value = getattr(finding, column, None)
    if value is None:
        return ("",)
    if isinstance(value, tuple):
        return (str(value[0]).lower(),)
    return (str(value).lower(),)


class _TimedModule(ScanModule):
    """GUI-only wrapper that times every (module, target) probe.

    The scan worker delivers all findings to the GUI in one batch after the
    run completes, so a literal "time of arrival" column would carry the same
    constant on every row. This wrapper instead records how long each probe
    actually took (monotonic delta per (module, str(target))); the Timing
    column then shows the per-probe duration, which is what tells you where
    a scan spends its time. The inner module is never modified, and the
    wrapper adds no dependency to the scan model or the exports.
    """

    def __init__(self, inner: ScanModule, timing: dict[tuple[str, str], float]) -> None:
        self._inner = inner
        self._timing = timing
        self.name = inner.name
        self.timeout_floor = inner.timeout_floor

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        started = time.monotonic()
        try:
            return await self._inner.run(target, ctx)
        finally:
            # Record even on timeout/cancellation: the elapsed budget is then
            # visible too (the finding list simply stays empty for that probe).
            self._timing[(self.name, str(target))] = time.monotonic() - started


class App(tk.Tk):
    """Main application window."""

    def __init__(self) -> None:
        super().__init__()
        self.title(tr("window_title"))
        gui_mascot.set_window_icon(self)  # no-op on macOS; real icon on X11/Windows
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

        self._registry = default_registry()
        self._module_vars: dict[str, tk.BooleanVar] = {}
        self._module_boxes: dict[str, Any] = {}
        self._flagged_modules: set[str] = set()
        self._findings: list[Finding] = []
        # Per-probe durations of the current/last GUI scan, keyed by
        # (module, str(target)); filled by the _TimedModule wrapper.
        self._probe_timing: dict[tuple[str, str], float] = {}
        # Open CVE detail windows keyed by id(finding); value keeps the finding
        # itself so a reused id (after GC) can never match the wrong window.
        self._cve_detail_windows: dict[int, tuple[tk.Toplevel, Finding]] = {}
        self._test_runner_window: TestRunnerWindow | None = None
        # Targets of the current/last scan: the pipeline stage strip re-renders
        # its token cards from these (they are only known once a scan starts).
        self._scan_targets: list[Target] = []
        self._ctx: ScanContext | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        # Devices-tab discovery state: one context per applied range (a new
        # range cancels the previous sweep) and a generation counter that lets
        # the queue drop findings from a superseded sweep.
        self._device_ctx: ScanContext | None = None
        self._device_gen = 0
        self._scanning = False
        self._scan_total = 0
        self._scan_done = 0
        self._scan_start = 0.0
        self._queue: queue.Queue = queue.Queue()
        self._static_text_map: list[tuple[Any, str]] = []
        # Embedded web-style panels, created in _build_ui(): the Flow tab's
        # protocol-dataflow animation and the History tab's scan browser own
        # their state; the stage strip feeds off the scan lifecycle.
        self._flow_panel: FlowPanel
        self._history_panel: HistoryPanel
        self._stage_strip: PipelineStageStrip
        # TabStrip (Scan / Analysis / Devices / CVE / Flow / History / Tools);
        # the Analysis tab is re-selected automatically whenever a finding is
        # analyzed. Created in _build_ui().
        self._tabs: TabStrip
        self._sort_column: str | None = None
        self._sort_reverse = False
        # (table, placeholder-label) pairs; one placeholder per findings table.
        self._placeholders: list[tuple[ttk.Treeview, tk.Label]] = []
        # Findings filter (display-only): free text over every cell plus an
        # optional severity narrowing; the model list is never modified.
        self._filter_text = ""
        self._severity_filter = ""
        # The row currently lit by the pointer in either findings table
        # (iid + owning tree; both None/"" when the pointer is elsewhere);
        # _render_rows clears them because the rebuild kills the row.
        self._hover_iid = ""
        self._hover_tree: ttk.Treeview | None = None
        # Timing templates (named timeout+concurrency presets); user templates
        # persist in the JSON file resolved by ProfileStore.
        self._profile_store = ProfileStore()

        self._build_ui()
        self._bind_shortcuts()
        self._show_help(tr("click_anything_help"))
        self.after(100, self._poll_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        add_language_observer(self._on_language_changed)
        gui_theme.add_theme_observer(self._on_theme_changed)
        # macOS sometimes maps the window smaller than requested on first
        # display; re-assert the fullscreen geometry shortly after.
        self.after(150, self._enforce_geometry)

    def _enforce_geometry(self) -> None:
        """Re-apply the fullscreen geometry after first map (macOS quirk)."""
        if not self.winfo_exists():
            return
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

    # --------------------------------------------------------------------- UI --
    def _build_ui(self) -> None:
        apply_theme()
        self.configure(bg=gui_theme.BG)

        # ---- brand bar: web-style compact header, pinned on top ----------------
        # One slim bar: brand title, version chip and tagline on the left with
        # the clickable mascot; language picker and dark-mode toggle on the
        # right. Repainted by _redraw_brand() on theme/language/mascot changes.
        brand = ttk.Frame(self, padding=(16, 8, 16, 6))
        brand.pack(fill="x", side="top")
        brand_left = ttk.Frame(brand)
        brand_left.pack(side="left")
        self._brand_title = ttk.Label(brand_left, text=tr("app_title"), font=gui_theme.FONT_TITLE)
        self._brand_title.pack(side="left")
        self._brand_version = tk.Label(
            brand_left, text=f"v{__version__}", bg=gui_theme.ACCENT_SOFT, fg=gui_theme.ACCENT,
            font=gui_theme.FONT_SMALL, padx=8, pady=2,
        )
        self._brand_version.pack(side="left", padx=(8, 0))
        self._brand_tagline = ttk.Label(brand_left, text=tr("tagline"), style="Muted.TLabel")
        self._brand_tagline.pack(side="left", padx=(10, 0))
        brand_right = ttk.Frame(brand)
        brand_right.pack(side="right")
        # Clickable mascot: cycles the personality (replaces the Tools-tab button).
        self._mascot_scale = 2
        _sw, _sh = gui_mascot.sprite_size()
        self._brand_mascot = tk.Canvas(
            brand_right, width=_sw * self._mascot_scale, height=_sh * self._mascot_scale,
            highlightthickness=0, bd=0, bg=gui_theme.BG, cursor="hand2",
        )
        self._brand_mascot.pack(side="left", padx=(0, 10))
        self._brand_mascot.bind("<Button-1>", lambda _e: self._cycle_mascot())
        gui_theme.add_tooltip(self._brand_mascot, tr("help.mascot_cycle"))
        lang_frame = brand_right
        ttk.Label(lang_frame, text=tr("language_label"), style="Muted.TLabel").pack(side="left")
        self._lang_var = tk.StringVar(value=detect_language())
        # Tracks the displayed language name for both widget paths: the ttk
        # combobox binds it via textvariable, the CTk option menu has no
        # variable binding, so its command callback consults this instead.
        self._lang_sel = tk.StringVar(value=language_name(detect_language()))
        if ctk is not None:
            lang_box: Any = ctk.CTkOptionMenu(
                lang_frame,
                variable=self._lang_sel,
                values=[language_name(code) for code in available_languages()],
                command=self._on_language_selected,
                width=120,
                corner_radius=8,
                fg_color=gui_theme.ROW_HOVER,
                button_color=gui_theme.BORDER,
                button_hover_color=gui_theme.TEXT_MUTED,
                text_color=gui_theme.TEXT,
                dropdown_hover_color=gui_theme.ROW_HOVER,
                dropdown_text_color=gui_theme.TEXT,
            )
            lang_box.set(language_name(self._lang_var.get()))
            lang_box.pack(side="left", padx=(6, 0))
            self._lang_box = lang_box
        else:
            lang_box = ttk.Combobox(
                lang_frame,
                textvariable=self._lang_sel,
                values=[language_name(code) for code in available_languages()],
                state="readonly",
                width=8,
            )
            lang_box.pack(side="left", padx=(6, 0))
            lang_box.bind("<<ComboboxSelected>>", self._on_language_selected)
            self._lang_box = lang_box
        gui_theme.add_tooltip(lang_box, tr("help.language"))
        # Dark-mode toggle sits right of the language picker.
        theme_btn = self._make_action_button(
            lang_frame, _tool_label("theme"), "", self._toggle_theme, "help.theme"
        )
        self._static_text_map.append((theme_btn, "theme"))
        self._redraw_brand()

        # ---- bottom: status bar (transient action feedback) -------------------
        # One-shot messages (presets, exports, imports) live here; the scan
        # lifecycle (progress, done, errors) has its own line in the progress
        # card under the scan form.
        status_bar = ttk.Frame(self, padding=(8, 1, 8, 2))
        status_bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value=tr("ready"))
        ttk.Label(status_bar, textvariable=self.status_var, style="Muted.TLabel").pack(side="left")

        # ---- scrollable page body --------------------------------------------
        # The page body holds the centered content column; the whole window
        # scrolls when it is taller than the window (mouse wheel or bar).
        page = ScrollablePage(self)
        page.pack()
        self._page = page
        body = page.body

        # ---- centered content column (the web app's max-w-5xl main) -----------
        # The column never grows past _CONTENT_MAX_WIDTH; the leftover width
        # becomes symmetric padding, so the layout reads like the web app's
        # centered main element on wide windows.
        column = ttk.Frame(body)
        column.pack(fill="x")

        def _center_column(_event: tk.Event | None = None) -> None:
            """Re-center the column whenever the page body changes width."""
            try:
                avail = body.winfo_width()
            except tk.TclError:
                return
            if avail < 2:
                return
            pad = max(8, (avail - _CONTENT_MAX_WIDTH) // 2)
            column.pack_configure(padx=(pad, pad))

        # add="+" keeps ScrollablePage's own scrollregion binding on body.
        body.bind("<Configure>", _center_column, add="+")

        # ---- flat tab strip: Scan / Analysis / Devices / CVE / Flow / History / Tools --
        # The main content is split across seven tabs so no single page overflows
        # a small screen, mirroring the web app's views: Scan holds everything a
        # scan produces, Analysis holds the byte-level views (auto-selected when
        # a finding is analyzed), Devices is the hybrid network graph
        # (gui_devices), CVE is the CVE dashboard (gui_cve), Flow embeds the
        # protocol-dataflow animation (gui_flow.FlowPanel), History embeds the
        # scan-history browser (gui_history.HistoryPanel), and Tools holds the
        # two remaining developer tools.
        self._tabs = TabStrip(column, _TAB_KEYS, {k: _tab_label(k) for k in _TAB_KEYS})
        tab_scan = self._tabs.frame("tab_scan")
        tab_analysis = self._tabs.frame("tab_analysis")
        tab_devices = self._tabs.frame("tab_devices")
        tab_cve = self._tabs.frame("tab_cve")
        tab_flow = self._tabs.frame("flow")
        tab_history = self._tabs.frame("history")
        tab_tools = self._tabs.frame("tab_tools")

        # ---- connection card --------------------------------------------------
        conn = ttk.LabelFrame(tab_scan, text=tr("connection_frame"), style="Card.TLabelframe")
        conn.pack(fill="x", padx=8, pady=(4, 0))
        conn.columnconfigure(1, weight=1)
        conn.columnconfigure(3, weight=1)

        ttk.Label(conn, text=tr("range_label"), style="CardMuted.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 4))
        self.range_var = tk.StringVar(value="127.0.0.1")
        if ctk is not None:
            range_entry: Any = ctk.CTkEntry(
                conn, textvariable=self.range_var, corner_radius=8, fg_color=gui_theme.CARD,
                border_color=gui_theme.BORDER, text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
                placeholder_text="192.168.1.1-192.168.1.254 / 192.168.1.0/24",
            )
        else:
            range_entry = ttk.Entry(conn, textvariable=self.range_var)
        range_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        range_entry.bind("<Return>", lambda _e: self._start_scan())
        gui_theme.add_tooltip(range_entry, tr("help.range_input"))

        ttk.Label(conn, text=tr("ports_label"), style="CardMuted.TLabel").grid(row=0, column=2, sticky="w")
        self.port_var = tk.StringVar(value="22,80,443,11434")
        if ctk is not None:
            port_entry: Any = ctk.CTkEntry(
                conn, textvariable=self.port_var, corner_radius=8, fg_color=gui_theme.CARD,
                border_color=gui_theme.BORDER, text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
            )
        else:
            port_entry = ttk.Entry(conn, textvariable=self.port_var)
        port_entry.grid(row=0, column=3, sticky="ew", padx=(4, 10))
        port_entry.bind("<Return>", lambda _e: self._start_scan())
        gui_theme.add_tooltip(port_entry, tr("help.ports_input"))

        ttk.Label(conn, text=tr("timeout_label"), style="CardMuted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(8, 0)
        )
        self.timeout_var = tk.DoubleVar(value=2.0)
        timeout_box = ttk.Spinbox(conn, from_=_TIMEOUT_MIN, to=_TIMEOUT_MAX, increment=0.5,
                                  textvariable=self.timeout_var, width=5)
        timeout_box.grid(row=1, column=1, sticky="w", pady=(8, 0), padx=(4, 0))
        gui_theme.add_tooltip(timeout_box, tr("help.timeout_input"))

        ttk.Label(conn, text=tr("concurrency_label"), style="CardMuted.TLabel").grid(
            row=1, column=2, sticky="w", pady=(8, 0)
        )
        self.concurrency_var = tk.IntVar(value=DEFAULT_CONCURRENCY)
        concurrency_box = ttk.Spinbox(conn, from_=_CONCURRENCY_MIN, to=_CONCURRENCY_MAX,
                                      textvariable=self.concurrency_var, width=5)
        concurrency_box.grid(row=1, column=3, sticky="w", pady=(8, 0), padx=(4, 0))
        gui_theme.add_tooltip(concurrency_box, tr("help.concurrency_input"))

        # Presets + scan-restriction policy share one compact row.
        control_row = ttk.Frame(conn, style="Card.TFrame")
        control_row.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(10, 2))
        control_row.columnconfigure(1, weight=1)

        presets = ttk.Frame(control_row, style="Card.TFrame")
        presets.grid(row=0, column=0, sticky="w")
        ttk.Label(presets, text=tr("port_presets"), style="CardMuted.TLabel").pack(side="left")
        self._preset_buttons: dict[str, ttk.Button] = {}
        for key, command in (
            ("top", self._set_top_ports),
            ("wellknown", self._set_well_known_ports),
            ("all", self._set_all_ports),
            ("custom", self._set_custom_ports),
        ):
            btn = ttk.Button(presets, text=f"{_PRESET_ICON.get(key, '')} {_PRESET_BUTTON_TEXT[key]}".strip(), command=command)
            btn.pack(side="left", padx=(4, 0))
            self._preset_buttons[key] = btn
            gui_theme.add_tooltip(btn, lambda k=key: _preset_help(k))  # type: ignore[misc]
        help_btn = ttk.Button(presets, text="\u2753", width=3, command=self._show_preset_help)
        help_btn.pack(side="left", padx=(6, 0))
        gui_theme.add_tooltip(help_btn, tr("preset_help_all"))

        # Timing templates: named timeout+concurrency presets. The combo lists
        # built-in + user templates; selecting one applies it to the two
        # spinboxes, 💾 saves the current pair as a new template, 🗑 deletes a
        # user template (built-ins are read-only).
        ttk.Separator(presets, orient="vertical").pack(side="left", fill="y", padx=(12, 6))
        templates_label = ttk.Label(presets, text=tr("timing_templates"), style="CardMuted.TLabel")
        templates_label.pack(side="left")
        self._static_text_map.append((templates_label, "timing_templates"))
        self.profile_var = tk.StringVar()
        self._profile_combo = ttk.Combobox(presets, textvariable=self.profile_var, state="readonly", width=11)
        self._profile_combo["values"] = [p.name for p in self._profile_store.list_profiles()]
        self._profile_combo.bind("<<ComboboxSelected>>", self._on_profile_selected)
        self._profile_combo.pack(side="left", padx=(4, 0))
        gui_theme.add_tooltip(self._profile_combo, tr("timing_templates_help"))
        save_tpl_btn = ttk.Button(presets, text="\U0001F4BE", width=3, command=self._save_profile)
        save_tpl_btn.pack(side="left", padx=(4, 0))
        gui_theme.add_tooltip(save_tpl_btn, tr("profile_save_help"))
        del_tpl_btn = ttk.Button(presets, text="\U0001F5D1", width=3, command=self._delete_profile)
        del_tpl_btn.pack(side="left", padx=(2, 0))
        gui_theme.add_tooltip(del_tpl_btn, tr("profile_delete_help"))

        policy_row = ttk.Frame(control_row, style="Card.TFrame")
        policy_row.grid(row=0, column=1, sticky="e")
        ttk.Label(policy_row, text=tr("policy_label"), style="CardMuted.TLabel").pack(side="left")
        self.policy_var = tk.StringVar(value="private")
        self._policy_radios: list[ttk.Radiobutton] = []
        if ctk is not None:
            # Modern segmented control (rounded pill) when customtkinter is available.
            seg = ctk.CTkSegmentedButton(
                policy_row,
                values=[tr("policy_private"), tr("policy_public"), tr("policy_any")],
                command=self._on_policy_segmented,
                corner_radius=8,
            )
            seg.pack(side="left", padx=(4, 0))
            seg.set(tr("policy_private"))
            self._policy_segmented = seg
        else:
            for label, value in ((tr("policy_private"), "private"), (tr("policy_public"), "public"), (tr("policy_any"), "any")):
                radio = ttk.Radiobutton(
                    policy_row, text=label, value=value, variable=self.policy_var,
                    command=self._on_policy_changed,
                )
                radio.pack(side="left", padx=(4, 0))
                self._policy_radios.append(radio)
        self.policy_info_var = tk.StringVar(value=tr("policy_status", mode="private"))
        ttk.Label(policy_row, textvariable=self.policy_info_var, foreground=gui_theme.SEVERITY_COLORS["low"]).pack(
            side="left", padx=(8, 0)
        )

        # ---- scan control bar: module checkboxes + primary scan actions ----------
        # The module checkboxes wrap into balanced rows of at most
        # _MODULE_ROW_CAP, so extra modules add grid rows (the abundant axis),
        # never strip width. The self-test is a loopback scan, so it joins the
        # primary actions here (like the web app's ScanForm).
        control = ttk.Frame(tab_scan, padding=(8, 4, 8, 0))
        control.pack(fill="x")
        control_row = ttk.Frame(control)
        control_row.pack(fill="x")
        modules = ttk.LabelFrame(control_row, text=tr("modules_frame"), style="Card.TLabelframe")
        modules.pack(side="left", fill="x", expand=True)
        modules.columnconfigure(0, weight=1)
        module_row = ttk.Frame(modules, style="Card.TFrame")
        module_row.grid(row=0, column=0, sticky="ew")
        names = self._registry.names()
        # Balanced rows of at most _MODULE_ROW_CAP boxes: extra modules add grid
        # rows (the abundant axis), never width, so row 1 keeps its footprint.
        rows = max(1, -(-len(names) // _MODULE_ROW_CAP))
        per_row = max(1, -(-len(names) // rows))
        for i, name in enumerate(names):
            var = tk.BooleanVar(value=True)
            self._module_vars[name] = var
            label = f"{_MODULE_ICON.get(name, '')} {name}".strip()
            if name == "cve":
                # CVEs are always displayed: any attempt to uncheck the box is
                # reverted, so the lookup can never be disabled from the GUI.
                var.trace_add("write", lambda *_, v=var: v.set(True) if not v.get() else None)
            if ctk is not None:
                box: Any = ctk.CTkCheckBox(
                    module_row, text=label, variable=var,
                    command=lambda n=name: self._show_help(_module_help(n)),
                    fg_color=gui_theme.ACCENT, hover_color=gui_theme.ACCENT_DARK,
                    checkmark_color=gui_theme.ACCENT_TEXT, text_color=gui_theme.TEXT,
                    corner_radius=6, border_width=2,
                )
            else:
                box = ttk.Checkbutton(
                    module_row, text=label, variable=var,
                    command=lambda n=name: self._show_help(_module_help(n)),  # type: ignore[misc]
                )
            box.grid(row=i // per_row, column=i % per_row, sticky="w", padx=(0, 6))
            self._module_boxes[name] = box

        actions = ttk.Frame(control_row)
        actions.pack(side="left", padx=(8, 0))
        self.start_btn = self._make_action_button(
            actions, _tool_label("start_scan"), "Accent.TButton", self._start_scan, "help.start_scan"
        )
        self.stop_btn = self._make_action_button(
            actions, _tool_label("stop"), "Danger.TButton", self._stop, "help.stop", padx=(6, 0)
        )
        self_test_btn = self._make_action_button(
            actions, _tool_label("self_test"), "", self._start_self_test, "help.self_test", padx=(6, 0)
        )
        self._static_text_map.append((self.start_btn, "start_scan"))
        self._static_text_map.append((self.stop_btn, "stop"))
        self._static_text_map.append((self_test_btn, "self_test"))

        # ---- progress card: scan lifecycle under the form ----------------------
        # The web app shows a dedicated progress card while a scan runs; the
        # status line carries the lifecycle text and the thin bar is packed only
        # while the scan is active, so an idle window stays calm.
        progress_card = ttk.LabelFrame(tab_scan, text=tr("progress_card"), style="Card.TLabelframe")
        progress_card.pack(fill="x", padx=8, pady=(6, 0))
        self._static_text_map.append((progress_card, "progress_card"))
        self._progress_line_var = tk.StringVar(value=tr("ready"))
        ttk.Label(progress_card, textvariable=self._progress_line_var, anchor="w",
                  style="CardMuted.TLabel").pack(fill="x")
        # Created unmanaged: _start_progress() packs the bar while a scan runs,
        # _stop_progress() hides it again.
        self.progress = self._make_progressbar(progress_card)

        # ---- pipeline stage strip: live per-stage tokens (web PipelineStages) --
        # One chip card per engine stage; fed as targets/findings arrive
        # (set_data) and redrawn on language/theme changes.
        self._stage_strip = PipelineStageStrip(tab_scan)
        self._stage_strip.pack(fill="x", padx=8, pady=(6, 0))

        # ---- toolbar: severity chips (left) + export/import (right) ------------
        # The web app's ExportBar equivalent: one row above the tables so the
        # severity dashboard and the file actions stay one glance apart.
        toolbar = ttk.Frame(tab_scan)
        toolbar.pack(fill="x", padx=8, pady=(6, 0))
        self._sev_chips = SeverityChips(toolbar, self._toggle_severity_chip)
        self._sev_chips.pack(side="left")
        io_row = ttk.Frame(toolbar)
        io_row.pack(side="right")
        for key, command in (
            ("export_json", self._export),
            ("export_csv", self._export_csv),
            ("export_html", self._export_html),
            ("export_pcap", self._export_pcap),
            ("import_json", self._import_json),
            ("import_pcap", self._import_pcap),
        ):
            btn = self._make_action_button(io_row, _tool_label(key), "", command, f"help.{key}", padx=(6, 0))
            self._static_text_map.append((btn, key))

        # ---- Tools tab: the two remaining developer tools ------------------------
        # Everything else moved to the surface that serves it: the self-test to
        # the scan form's actions row, the exports/imports to the toolbar, flow
        # and history to their own tabs, the pipeline view to the stage strip
        # and the mascot to the brand bar. Run Tests and the OSI model explorer
        # have no other home and stay here.
        tools_row = ttk.Frame(tab_tools)
        tools_row.pack(fill="x", padx=8, pady=(4, 0))
        run_tests_btn = self._make_action_button(
            tools_row, _tool_label("run_tests"), "", self._start_test_runner, "help.run_tests"
        )
        osi_btn = self._make_action_button(
            tools_row, _tool_label("osi_model"), "", self._open_osi, "help.osi_model", padx=(6, 0)
        )
        self._static_text_map.append((run_tests_btn, "run_tests"))
        self._static_text_map.append((osi_btn, "osi_model"))

        # ---- findings tables -------------------------------------------------------
        # The protocol-findings table lives on the Scan tab, the CVE table on
        # its own CVE tab. Both share the _findings model and the severity tag
        # palette, and both are narrowed by the same filter bar (which stays on
        # the Scan tab: it filters the model, both tables follow).
        tables = ttk.Frame(tab_scan)
        tables.pack(fill="both", expand=True, padx=8, pady=(4, 0))
        tables.columnconfigure(0, weight=1)
        tables.rowconfigure(1, weight=1)

        # Filter bar: free-text filter over every cell of both tables plus a
        # severity dropdown. Display-only — the model, sorting and exports
        # always see the full findings list.
        filter_row = ttk.Frame(tables)
        filter_row.grid(row=0, column=0, sticky="ew", pady=(0, 2))
        ttk.Label(filter_row, text=tr("filter_label"), style="CardMuted.TLabel").pack(side="left", padx=(0, 4))
        self._filter_var = tk.StringVar()
        filter_entry: Any
        if ctk is not None:
            filter_entry = ctk.CTkEntry(
                filter_row, textvariable=self._filter_var, corner_radius=8, fg_color=gui_theme.CARD,
                border_color=gui_theme.BORDER, text_color=gui_theme.TEXT,
                placeholder_text_color=gui_theme.TEXT_MUTED, placeholder_text=tr("filter_placeholder"), width=220,
            )
        else:
            filter_entry = ttk.Entry(filter_row, textvariable=self._filter_var, width=24)
        filter_entry.pack(side="left")
        gui_theme.add_tooltip(filter_entry, tr("help.filter_findings"))
        clear_filter_btn = ttk.Button(filter_row, text="\u2715", command=self._clear_filter)
        clear_filter_btn.pack(side="left", padx=(4, 0))
        self._sev_filter_var = tk.StringVar(value=tr("filter_severity_all"))
        self._sev_combo = ttk.Combobox(
            filter_row, textvariable=self._sev_filter_var, state="readonly", width=16,
            values=[tr("filter_severity_all"), *_SEVERITY_ORDER],
        )
        self._sev_combo.pack(side="left", padx=(8, 0))
        gui_theme.add_tooltip(self._sev_combo, tr("help.filter_findings"))
        self._filter_var.trace_add("write", self._on_filter_var_changed)
        self._sev_filter_var.trace_add("write", self._on_severity_var_changed)

        self.tree = self._make_findings_table(tables, COLUMNS, tr("findings_frame"))

        # ---- CVE tab: hero banner, CVE table, inline record pane ----------------------
        # The CVE dashboard: gradient hero with clickable severity badges on
        # top, the CVE findings table in the middle, and the inline record
        # pane (gui_cve.CveDetailPane) pinned to the bottom.
        self._cve_hero = CveHeroBanner(tab_cve, on_severity=self._toggle_severity_chip)
        self._cve_hero.pack(fill="x", padx=8, pady=(6, 0))
        cve_tables = ttk.Frame(tab_cve)
        cve_tables.pack(fill="both", expand=True, padx=8, pady=(4, 0))
        cve_tables.columnconfigure(0, weight=1)
        cve_tables.rowconfigure(1, weight=1)
        self.cve_tree = self._make_findings_table(cve_tables, CVE_COLUMNS, tr("cve_frame"))
        self.cve_pane = CveDetailPane(tab_cve)
        self.cve_pane.pack(fill="x", padx=8, pady=(0, 6))

        # ---- Devices tab: hybrid network graph (gui_devices) ------------------------
        # The pane owns the device book and the radial graph; it fills itself
        # whenever a scan starts (passive ARP cache + live TCP sweep).
        self._devices_pane = DeviceGraphPane(tab_devices)
        self._devices_pane.pack(fill="both", expand=True, padx=8, pady=(6, 4))

        # ---- Flow tab: embedded protocol-dataflow animation (gui_flow) -------------
        # Host/port are typed in the panel itself (nothing is scanned — the
        # animation only walks the protocol steps); defaults match the web
        # app's FlowView.
        self._flow_panel = FlowPanel(tab_flow, self._registry.names())
        self._flow_panel.pack(fill="both", expand=True, padx=8, pady=(6, 4))

        # ---- History tab: embedded scan-history browser (gui_history) --------------
        # The panel owns its own HistoryStore (opened on construction, closed
        # with the window) and lists every recorded scan.
        self._history_panel = HistoryPanel(tab_history)
        self._history_panel.pack(fill="both", expand=True, padx=8, pady=(6, 4))

        # ---- bottom: compact inspector strip ---------------------------------------
        # Details + help share one row on the Scan tab; the protocol-analysis pane
        # (hexdump + layer tree) lives on the Analysis tab instead.
        bottom = ttk.Frame(tab_scan)
        bottom.pack(fill="x", padx=8, pady=(4, 0))
        bottom.columnconfigure(0, weight=3)
        bottom.columnconfigure(1, weight=2)

        detail_frame = ttk.LabelFrame(bottom, text=tr("details_frame"), style="Card.TLabelframe")
        detail_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        self.detail = tk.Text(detail_frame, height=2, wrap="word", state="disabled",
                              bg=gui_theme.CARD, fg=gui_theme.TEXT, relief="flat", highlightthickness=0,
                              font=gui_theme.FONT_MONO)
        self.detail.pack(fill="x", padx=4, pady=1)

        help_frame = ttk.LabelFrame(bottom, text=tr("what_is_this_good_for"), style="Card.TLabelframe")
        help_frame.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        self.help_text = tk.Text(help_frame, height=2, wrap="word", state="disabled",
                                 bg=_note_bg(), fg=gui_theme.TEXT_MUTED, relief="flat", highlightthickness=0)
        self.help_text.pack(fill="x", padx=4, pady=1)

        # ---- Analysis tab: hexdump + OSI layer tree --------------------------------
        analysis_row = ttk.Frame(tab_analysis)
        analysis_row.pack(fill="x", padx=8, pady=(4, 0))
        analysis_row.columnconfigure(0, weight=3)
        analysis_row.columnconfigure(1, weight=2)

        analysis_frame = ttk.LabelFrame(analysis_row, text=tr("protocol_analysis"), style="Card.TLabelframe")
        analysis_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        analysis_frame.rowconfigure(0, weight=1)
        analysis_frame.columnconfigure(0, weight=1)

        paned = ttk.Panedwindow(analysis_frame, orient="horizontal")
        paned.grid(row=0, column=0, sticky="nsew")

        self.hexdump_view = HexdumpView(paned)
        self.layer_tree = LayerTreeView(paned)
        paned.add(self.hexdump_view, weight=1)
        paned.add(self.layer_tree, weight=1)

        self.activity = ScanActivityCanvas(tab_scan, height=130)
        self.activity.pack(fill="x", padx=8, pady=(4, 0))
        page.bind_scrollregion()
        # Show the empty-table placeholders immediately (the model starts empty).
        self._update_empty_placeholders()

    def _table_column(self, master: ttk.Frame) -> int:
        """Column index for the next findings table inside the shared tables frame."""
        if not hasattr(self, "_table_col_counter"):
            self._table_col_counter = 0
        col = self._table_col_counter
        self._table_col_counter += 1
        return col

    def _make_findings_table(self, master: ttk.Frame, columns: tuple[str, ...],
                              title_key: str) -> ttk.Treeview:
        """One findings table: headings, severity tags, scrollbar, row bindings."""
        frame = ttk.LabelFrame(master, text=tr(title_key), style="Card.TLabelframe")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        frame.grid(row=1, column=self._table_column(master), sticky="nsew")

        tree: ttk.Treeview = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
        for col in columns:
            tree.heading(col, text=tr(_column_key(col)), command=lambda c=col: self._sort_by(c))  # type: ignore[misc]
        if columns == COLUMNS:
            tree.column("severity", width=110, stretch=False, anchor="center")
            tree.column("module", width=110, stretch=False)
            tree.column("osi", width=130, stretch=False, anchor="center")
            tree.column("target", width=220)
            tree.column("capture", width=80, stretch=False, anchor="center")
            tree.column("frames", width=80, stretch=False, anchor="center")
            tree.column("timing", width=90, stretch=False, anchor="center")
            tree.column("summary", width=380)
        else:  # CVE_COLUMNS
            tree.column("severity", width=110, stretch=False, anchor="center")
            tree.column("id", width=140, stretch=False)
            tree.column("score", width=70, stretch=False, anchor="center")
            tree.column("status", width=110, stretch=False)
            tree.column("summary", width=420)
        gui_theme.configure_severity_tags(tree)
        gui_theme.configure_zebra_tag(tree)
        gui_theme.configure_hover_tag(tree)

        scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=2)
        scroll.grid(row=0, column=1, sticky="ns", pady=2)
        tree.bind("<Double-1>", self._on_row_double_click)
        tree.bind("<<TreeviewSelect>>", self._on_row_select)
        # Pointer hover: the row under the mouse gets a light tint; leaving
        # the table clears it (the iid lives in self._hover_iid).
        tree.bind("<Motion>", self._on_row_motion)
        tree.bind("<Leave>", self._on_table_leave)
        # Right-click (Button-3 on X11/Windows, Button-2 or ctrl-click on
        # macOS trackpads) opens the finding quick-actions menu.
        for sequence in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
            tree.bind(sequence, lambda event, t=tree: self._on_row_right_click(event, t))

        # Empty-state placeholder: a muted label centered over the table
        # while there are no findings (shown/hidden with the model).
        placeholder = tk.Label(
            frame, text=tr("empty_table_placeholder"), bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED,
            font=gui_theme.FONT_BASE,
        )
        placeholder.place(relx=0.5, rely=0.5, anchor="center")
        placeholder.place_forget()
        self._placeholders.append((tree, placeholder))
        return tree

    def _update_empty_placeholders(self) -> None:
        """Show/hide the per-table empty-state placeholders.

        With an empty model both tables say "no findings yet"; while a filter
        is active, a table whose every row is hidden says "no findings match"
        instead of showing a blank grid.
        """
        model_empty = not self._findings
        filter_active = bool(self._filter_text.strip()) or bool(self._severity_filter)
        main_visible = any(f.module != "cve" and self._matches_filter(f) for f in self._findings)
        cve_visible = any(f.module == "cve" and self._matches_filter(f) for f in self._findings)
        for tree, placeholder in self._placeholders:
            any_visible = cve_visible if tree is self.cve_tree else main_visible
            if model_empty:
                text: str = tr("empty_table_placeholder")
                show = True
            elif filter_active and not any_visible:
                text = tr("filter_no_matches")
                show = True
            else:
                show = False
            if show:
                placeholder.configure(text=text)
                placeholder.place(relx=0.5, rely=0.5, anchor="center")
            else:
                placeholder.place_forget()
    def _make_progressbar(self, master: tk.Misc) -> Any:
        """Thin bar for the progress card: CTk when available, else ttk."""
        if ctk is not None:
            bar: Any = ctk.CTkProgressBar(
                master, height=10, corner_radius=5, progress_color=gui_theme.ACCENT,
                fg_color=gui_theme.ROW_HOVER, border_width=0,
            )
        else:
            bar = ttk.Progressbar(master, mode="determinate", length=220)
        return bar

    def _make_action_button(self, master: ttk.Frame, text: str, style: str,
                             command, tip_key: str, padx: int | tuple = (0, 6)) -> Any:
        """Create an action button: rounded CTkButton when available, else ttk.Button."""
        if ctk is not None:
            # Accent -> indigo fill, danger -> rose fill, neutral -> light slate.
            if style == "Accent.TButton":
                fg, hover, fg_text = gui_theme.ACCENT, gui_theme.ACCENT_DARK, gui_theme.ACCENT_TEXT
            elif style == "Danger.TButton":
                fg, hover, fg_text = gui_theme.DANGER, gui_theme.mix(gui_theme.DANGER, "#000000", 0.25), gui_theme.ACCENT_TEXT
            else:
                fg, hover, fg_text = gui_theme.ROW_HOVER, gui_theme.BORDER, gui_theme.TEXT
            btn: Any = ctk.CTkButton(
                master, text=text, command=command, corner_radius=10,
                fg_color=fg, hover_color=hover, text_color=fg_text, border_width=0,
            )
            btn.pack(side="left", padx=padx)
            gui_theme.add_tooltip(btn, tr(tip_key))
        else:
            btn = ttk.Button(master, text=text, style=style, command=command)
            btn.pack(side="left", padx=padx)
            gui_theme.add_tooltip(btn, tr(tip_key))
        return btn

    def _set_start_enabled(self, enabled: bool) -> None:
        """Enable/disable the primary scan button (ttk .state vs CTk .configure)."""
        if ctk is not None:
            self.start_btn.configure(state="normal" if enabled else "disabled")
        else:
            self.start_btn.state(["!disabled" if enabled else "disabled"])

    def _bind_shortcuts(self) -> None:
        """Keyboard shortcuts: Cmd/Ctrl+Enter start, Cmd/Ctrl+L clear, Esc stop."""
        mod = "<Command-Return>" if sys.platform == "darwin" else "<Control-Return>"
        self.bind(mod, lambda _e: self._start_scan())
        self.bind("<Command-l>" if sys.platform == "darwin" else "<Control-l>", lambda _e: self._request_clear())
        self.bind("<Escape>", lambda _e: self._stop())

    # ------------------------------------------------------------------ helpers --
    def _show_help(self, text: str) -> None:
        """Swap the 'What is this good for?' pane content."""
        set_text(self.help_text, text)

    def _show_preset_help(self) -> None:
        """'?' button: explain all four port presets at once."""
        lines = [
            tr("preset_help_line", name=name, text=_preset_help(name))
            for name in ("top", "wellknown", "all", "custom")
        ]
        self._show_help("\n".join(lines))

    def _finding_from_tree(self, tree: ttk.Treeview) -> Finding | None:
        """Resolve one table's current selection back to its finding.

        The two tables keep independent selections, so this per-widget lookup
        is the unit of truth for click-driven resolution; ``_find_selected``
        only picks between the tables for callers that have no click event.
        """
        selection = tree.selection()
        if not selection:
            return None
        iid = selection[0]
        if not iid.startswith("_finding:"):
            return None
        try:
            index = int(iid.split(":", 1)[1])
        except ValueError:
            return None
        if 0 <= index < len(self._findings):
            return self._findings[index]
        return None

    def _find_selected(self) -> Finding | None:
        """First-table-wins scan of both selections (event-less callers only)."""
        for tree in self._trees():
            if tree.selection():
                return self._finding_from_tree(tree)
        return None

    def _resolve_clicked(self, event) -> Finding | None:
        """Resolve the finding a row click refers to.

        Click events carry the clicked widget, so a click always resolves
        through that table's own selection. The tables hold independent
        selections, and a first-table-wins lookup would resolve a CVE-row
        click to a stale main-table selection and open nothing -- the
        "details are not shown for the found IPs" regression. Programmatic
        callers pass ``event=None`` (tests) and fall back to the
        first-table-wins scan.
        """
        tree = getattr(event, "widget", None)
        if isinstance(tree, ttk.Treeview):
            return self._finding_from_tree(tree)
        return self._find_selected()

    def _trees(self) -> tuple[ttk.Treeview, ...]:
        """The findings table plus the CVE table."""
        return (self.tree, self.cve_tree)

    def _on_row_select(self, event) -> None:
        """Single-click a row: explain the finding (module + port meaning)."""
        finding = self._resolve_clicked(event)
        if finding is None:
            return
        module_help = _module_help(finding.module)
        port_help = describe_port(finding.target.port) if finding.target.port is not None else tr("no_port_target")
        layer = finding.osi_layer()
        osi_help = (
            tr("osi_help_layer", number=layer.number, name=layer_name(layer.number), role=layer.role)
            if layer
            else tr("unmapped_module")
        )
        self._show_help(
            tr("finding_row_header", severity=finding.severity, module=finding.module, target=finding.target)
            + "\n"
            + f"{tr('module')} {module_help}\n"
            + f"{tr('port')} {finding.target.port}: {port_help}\n"
            + f"{tr('osi_model_prefix')} {osi_help}\n"
            + f"{tr('summary')} {finding.summary}"
        )
        if finding.module == "cve":
            # The CVE tab's inline pane mirrors the selection; the double-click
            # popup still opens (both views render via cve_detail_fields()).
            self.cve_pane.show(finding)
            self._show_cve_details(finding)

    def _on_row_motion(self, event: tk.Event) -> None:
        """Pointer moves over a findings table: light the row under it.

        The hovered row's iid + owning tree are remembered so the tint moves
        with the pointer instead of stacking up; the hover tag is listed
        first so its background wins over the severity/zebra tints.
        """
        tree: ttk.Treeview = event.widget  # type: ignore[assignment]
        iid = tree.identify_row(event.y)
        if iid == self._hover_iid and tree is self._hover_tree:
            return
        self._clear_row_hover()
        if iid:
            self._hover_iid = iid
            self._hover_tree = tree
            tree.item(iid, tags=("hover", *tree.item(iid, "tags")))

    def _on_table_leave(self, event: tk.Event) -> None:
        """Pointer left a findings table: drop the hover tint.

        Only clears when the lit row belongs to the leaving table: crossing
        from one table to the other can deliver the incoming Motion before
        the outgoing Leave, and that order must not erase the new tint.
        """
        if self._hover_tree is event.widget:
            self._clear_row_hover()

    def _clear_row_hover(self) -> None:
        """Remove the hover tag from whichever row is currently lit."""
        iid, tree = self._hover_iid, self._hover_tree
        self._hover_iid = ""
        self._hover_tree = None
        if not iid or tree is None:
            return
        try:
            tags = tree.item(iid, "tags")
        except tk.TclError:
            return  # row already gone (filter/sort cleared it)
        if "hover" in tags:
            tree.item(iid, tags=tuple(t for t in tags if t != "hover"))

    def _show_cve_details(self, finding: Finding) -> None:
        """Non-modal window with every recorded CVE field + applicability justification.

        Clicking the same finding again re-focuses its window instead of
        stacking a duplicate. The window deliberately avoids the ``-topmost``
        attribute: on macOS/Aqua two transient+topmost Toplevels competing for
        window-server attention while a findings-table row is selected livelock
        the Tk event loop (busy CPU, frozen GUI). ``transient`` plus
        ``lift``/``focus_force`` are enough to bring the window forward.
        """
        if finding.module != "cve":
            # Defensive: callers route by module already; keep the contract
            # explicit so foreign findings can never open a CVE window.
            return
        open_entry = self._cve_detail_windows.get(id(finding))
        if open_entry is not None and open_entry[1] is finding and open_entry[0].winfo_exists():
            open_entry[0].lift()
            open_entry[0].focus_force()
            return

        # The field set, labels and applicability notice are shared with the
        # CVE tab's inline pane (gui_cve.cve_detail_fields) so the two views
        # can never drift apart.
        fields, notice_title, notice = cve_detail_fields(finding)

        win = tk.Toplevel(self)
        win.title(tr("cve.dialog.title"))
        win.configure(bg=gui_theme.BG)
        win.geometry("520x460")
        win.minsize(400, 340)
        win.transient(self)
        win.lift()
        win.focus_force()
        win.protocol("WM_DELETE_WINDOW", lambda: self._forget_cve_window(id(finding), finding, win))
        self._cve_detail_windows[id(finding)] = (win, finding)

        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)

        for row, (label, value) in enumerate(fields):
            ttk.Label(body, text=label + ":", style="Muted.TLabel").grid(
                row=row, column=0, sticky="nw", padx=(0, 8), pady=1
            )
            val = tk.Label(body, text=value, bg=gui_theme.BG, fg=gui_theme.TEXT,
                           font=gui_theme.FONT_BASE, anchor="w", justify="left",
                           wraplength=380)
            val.grid(row=row, column=1, sticky="w", pady=1)

        notice_frame = ttk.LabelFrame(body, text=notice_title, style="Card.TLabelframe")
        notice_frame.grid(row=len(fields) + 1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        notice_frame.columnconfigure(0, weight=1)
        notice_text = tk.Text(notice_frame, height=3, wrap="word", state="disabled",
                              bg=gui_theme.CARD, fg=gui_theme.TEXT, relief="flat",
                              highlightthickness=0, font=gui_theme.FONT_BASE)
        notice_text.grid(row=0, column=0, sticky="ew", padx=4, pady=4)
        set_text(notice_text, notice)

    def _forget_cve_window(self, key: int, finding: Finding, win: tk.Toplevel) -> None:
        """WM_DELETE_WINDOW handler: drop the registry entry, then close the window."""
        entry = self._cve_detail_windows.get(key)
        if entry is not None and entry[1] is finding:
            del self._cve_detail_windows[key]
        win.destroy()

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "finding":
                    self._on_finding(payload)
                elif kind == "progress":
                    self._on_progress(*payload)
                elif kind == "done":
                    self._on_done(payload)
                elif kind == "status":
                    self._set_status(payload)
                elif kind == "error":
                    self._on_error(payload)
                elif kind == "device":
                    gen, device = payload
                    if gen == self._device_gen:  # drop superseded sweeps
                        self._devices_pane.upsert(device)
                elif kind == "device_done":
                    self._on_device_done(payload)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _osi_cell(self, finding: Finding) -> str:
        layer = finding.osi_layer()
        return f"L{layer.number} {layer_name(layer.number)}" if layer else "-"

    def _timing_cell(self, finding: Finding) -> str:
        """Timing cell: how long this finding's probe ran, or "-" if unknown.

        Probe durations are measured by the _TimedModule wrapper during a GUI
        scan; findings from a JSON import or the self-test have no timing
        entry and show "-" instead.
        """
        seconds = self._probe_timing.get((finding.module, str(finding.target)))
        if seconds is None:
            return "-"
        return f"{seconds:.2f} s" if seconds < 60 else f"{seconds / 60:.1f} min"

    def _tree_values(self, finding: Finding) -> tuple[str, ...]:
        capture_info = tr("capture_bytes", size=len(finding.capture)) if finding.capture else "-"
        frames_info = str(len(finding.frames)) if finding.frames else "-"
        return (self._severity_display(finding.severity), finding.module, self._osi_cell(finding),
                str(finding.target), capture_info, frames_info, self._timing_cell(finding), finding.summary)

    def _cve_tree_values(self, finding: Finding) -> tuple[str, ...]:
        hit = finding.data.get("cve")
        if isinstance(hit, dict):
            cve_id = str(hit.get("id", "") or "-")
            score = hit.get("base_score")
            score_text = f"{score:.1f}" if isinstance(score, (int, float)) else tr("cve.severity_unknown")
            status = str(hit.get("status", "") or "-")
        else:
            cve_id, score_text, status = "-", tr("cve.severity_unknown"), "-"
        return (self._severity_display(finding.severity), cve_id, score_text, status, finding.summary)

    def _severity_display(self, severity: str) -> str:
        """Severity cell text: an emoji dot + the severity word (macOS Tk renders emoji)."""
        glyph = _SEVERITY_GLYPH.get(severity, "")
        return f"{glyph} {severity}" if glyph else severity

    def _row_iid(self, index: int) -> str:
        return f"_finding:{index}"

    def _render_rows(self) -> None:
        """Rebuild both visible tables from the model, honoring the active sort.

        Rows get the severity tag (colored text + tinted row) plus an "odd"
        tag on every other row for a zebra-striped look. An empty table
        shows a centered placeholder message instead of a blank grid.
        """
        for tree in self._trees():
            tree.delete(*tree.get_children())
        self._hover_iid = ""  # the lit row is gone with the rebuild
        self._hover_tree = None
        # Keep the severity dashboard in sync with the model (before the
        # empty-model early return, so the pills zero out with the tables).
        self._sev_chips.update_counts(
            {s: sum(1 for f in self._findings if f.severity == s)
             for s in SeverityChips.SEVERITIES}
        )
        # The CVE-tab hero badges ring the active severity filter the same way.
        self._cve_hero.set_active(self._severity_filter)
        self._update_empty_placeholders()
        if not self._findings:
            return
        indexes = [i for i in range(len(self._findings)) if self._matches_filter(self._findings[i])]
        if self._sort_column is not None:
            column = self._sort_column
            indexes.sort(key=lambda i: _finding_key(self._findings[i], column, self._probe_timing),
                        reverse=self._sort_reverse)
        for pos, index in enumerate(indexes):
            finding = self._findings[index]
            tags: list[str] = [finding.severity]
            if pos % 2:
                tags.append("odd")
            if finding.module == "cve":
                self.cve_tree.insert(
                    "", "end", iid=self._row_iid(index),
                    values=self._cve_tree_values(finding), tags=tags,
                )
            else:
                self.tree.insert(
                    "", "end", iid=self._row_iid(index),
                    values=self._tree_values(finding), tags=tags,
                )

    def _sort_by(self, column: str) -> None:
        """Sort the findings tables by a column; click again to reverse."""
        if self._sort_column == column:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_column = column
            self._sort_reverse = False

        selected = self._find_selected()
        self._render_rows()
        self._reselect_finding(selected)
        self._set_status(tr("sorted_by", column=tr(_column_key(column)),
                            direction=tr("sort_reverse" if self._sort_reverse else "sort_forward")))

    # ---------------------------------------------------------- findings filter --
    def _matches_filter(self, finding: Finding) -> bool:
        """Does a finding survive the active filter?

        The severity dropdown narrows to one level; the free-text filter is a
        case-insensitive substring match over every cell the finding's table
        displays. Both combine with AND.
        """
        if self._severity_filter and finding.severity != self._severity_filter:
            return False
        needle = self._filter_text.strip().lower()
        if not needle:
            return True
        values = self._cve_tree_values(finding) if finding.module == "cve" else self._tree_values(finding)
        return any(needle in str(value).lower() for value in values)

    def _on_filter_var_changed(self, *_args: object) -> None:
        self._filter_text = self._filter_var.get()
        self._apply_filter()

    def _on_severity_var_changed(self, *_args: object) -> None:
        label = self._sev_filter_var.get()
        self._severity_filter = "" if label == tr("filter_severity_all") else label
        self._apply_filter()

    def _apply_filter(self) -> None:
        """Re-render both tables under the active filter and report the count."""
        selected = self._find_selected()
        self._render_rows()
        self._reselect_finding(selected)
        if self._findings:
            shown = sum(1 for finding in self._findings if self._matches_filter(finding))
            if shown != len(self._findings):
                self._set_status(tr("findings_shown_of_total", shown=shown, total=len(self._findings)))
            else:
                self._set_status(tr("findings_count", count=len(self._findings)))

    def _clear_filter(self) -> None:
        """The ✕ button: drop the text and severity filters at once."""
        self._filter_var.set("")
        self._sev_filter_var.set(tr("filter_severity_all"))

    def _refresh_severity_combo(self) -> None:
        """Rebuild the severity dropdown after a language switch.

        Severity words themselves stay untranslated (the tables show the raw
        Severity literal); only the "all severities" entry is localized, so a
        language switch just has to refresh that one label.
        """
        self._sev_combo.configure(values=[tr("filter_severity_all"), *_SEVERITY_ORDER])
        current = tr("filter_severity_all") if not self._severity_filter else self._severity_filter
        if self._sev_filter_var.get() != current:
            self._sev_filter_var.set(current)

    def _reselect_finding(self, finding: Finding | None) -> None:
        """Restore a finding's row selection after a re-render, if still visible."""
        if finding is None:
            return
        iid = self._row_iid(self._findings.index(finding))
        for tree in self._trees():
            if tree.exists(iid):
                tree.selection_set(iid)

    # --------------------------------------------------------- context menu --
    def _on_row_right_click(self, event, tree: ttk.Treeview) -> None:
        """Right-click (or ctrl-click) a row: select it, then pop the menu."""
        iid = tree.identify_row(event.y)
        if not iid:
            return
        tree.selection_set(iid)
        finding = self._finding_from_tree(tree)
        if finding is None:
            return
        menu = self._build_findings_menu(finding, tree)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _build_findings_menu(self, finding: Finding, tree: ttk.Treeview) -> tk.Menu:
        """The right-click menu for one finding row of either table."""
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label=tr("ctx_analyze"), command=lambda: self._analyze_from(tree))
        menu.add_command(label=tr("ctx_copy_summary"), command=lambda: self._copy_to_clipboard(finding.summary))
        menu.add_command(label=tr("ctx_copy_target"), command=lambda: self._copy_to_clipboard(str(finding.target)))
        menu.add_separator()
        menu.add_command(
            label=tr("ctx_filter_severity"), command=lambda: self._set_severity_filter(finding.severity)
        )
        menu.add_command(label=tr("ctx_filter_module"), command=lambda: self._set_filter_text(finding.module))
        menu.add_command(label=tr("ctx_filter_host"), command=lambda: self._set_filter_text(finding.target.host))
        return menu

    def _analyze_from(self, tree: ttk.Treeview) -> None:
        """Analyze via a specific table's selection (context-menu path).

        ``_find_selected`` is first-table-wins, so a right-click on the CVE
        table must not resolve through a stale main-table selection; passing
        the clicked widget keeps the resolution per-table.
        """
        self._on_row_double_click(types.SimpleNamespace(widget=tree))

    def _copy_to_clipboard(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status(tr("copied_to_clipboard"))

    def _set_filter_text(self, text: str) -> None:
        """Context menu: filter by a value (the trace applies it)."""
        self._filter_var.set(text)

    def _set_severity_filter(self, severity: str) -> None:
        """Context menu: narrow to one severity (the trace applies it)."""
        self._sev_filter_var.set(severity)

    def _toggle_severity_chip(self, severity: str) -> None:
        """Dashboard pill click: narrow to that severity, or back to all."""
        if self._severity_filter == severity:
            self._sev_filter_var.set(tr("filter_severity_all"))
        else:
            self._sev_filter_var.set(severity)

    def _on_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        self._mark_module(finding.module)
        self._render_rows()
        if finding.module == "cve":
            self.cve_tree.yview_moveto(1.0)
        else:
            self.tree.yview_moveto(1.0)
        self._set_status(tr("findings_count", count=len(self._findings)))
        self.activity.update_counts(len(self._findings), severity=finding.severity)
        self._stage_strip.set_data(self._findings, self._scan_targets)
        key = _MODULE_HELP_KEYS.get(finding.module)
        if key is not None:
            self._show_help(tr(key))

    def _mark_module(self, name: str) -> None:
        """Flag a module checkbox as having produced findings (amber dot).

        ttk checkboxes on macOS often ignore per-widget foreground changes, so
        the flag is shown as an appended ● marker on the button text; CTk
        checkboxes additionally get an amber text tint.
        """
        widget = self._module_boxes.get(name)
        if widget is None:
            return
        try:
            alive = widget.winfo_exists()
        except tk.TclError:  # widget already gone
            alive = False
        if not alive:
            return
        if ctk is not None and isinstance(widget, ctk.CTkCheckBox):
            # CTk draws from the private _text_color; only configure() reaches it.
            widget.configure(text_color="#f59e0b")
        else:
            # ttk: append the marker to the button text itself (the bound
            # variable holds the check state, not the label).
            current = str(widget.cget("text"))
            if "●" not in current:
                widget.configure(text=f"{current} ●")
        if name not in self._flagged_modules:
            self._flagged_modules.add(name)

    def _set_progress_value(self, value: float, total: float | None = None) -> None:
        """Set progressbar value (CTkProgressBar.set vs ttk item access)."""
        if ctk is not None:
            self.progress.set(value / total if total else 0.0)
        else:
            self.progress["value"] = (value / total * 100) if total else 0.0

    def _start_progress(self, determinate: bool = False) -> None:
        """Begin showing progress (indeterminate pulse or determinate ramp)."""
        if ctk is not None:
            self.progress.set(0.0)
            if not determinate:
                # Determinate scans are set()-driven; start() would auto-advance.
                self.progress.start()
        else:
            self.progress.stop()
            if determinate:
                self.progress.configure(mode="determinate")
            else:
                self.progress.configure(mode="indeterminate")
                self.progress.start(15)
        self.progress.pack(fill="x", padx=(2, 2), pady=(6, 0))

    def _stop_progress(self, determinate: bool = True) -> None:
        """Stop the progress animation and restore the idle look."""
        if ctk is not None:
            self.progress.stop()
            if determinate:
                self.progress.set(0.0)
        else:
            self.progress.stop()
            if determinate:
                self.progress.configure(mode="indeterminate")
        self.progress.pack_forget()

    def _on_progress(self, done: int, total: int, elapsed: float) -> None:
        """Progress callback from the scan worker: scanned count + ETA."""
        self._scan_done = done
        self._scan_total = total
        self._set_progress_value(done, total)
        pct = (done / total * 100) if total else 0.0
        eta = (elapsed / done * (total - done)) if done else 0.0
        eta_text = f"{eta:.1f}" if eta < 10 else f"{eta:.0f}"
        self._set_progress_line(tr("scan_progress", done=done, total=total, pct=f"{pct:.0f}", eta=eta_text))
        self.activity.update_counts(len(self._findings), progress=(done / total) if total else None)

    def _on_done(self, count: int) -> None:
        self._scanning = False
        self._set_start_enabled(True)
        self._stop_progress()
        self.activity.stop()
        elapsed = time.monotonic() - getattr(self, "_scan_start", time.monotonic())
        self._set_progress_line(tr("scan_done", done=self._scan_done, total=self._scan_total, elapsed=elapsed))
        self._show_help(tr("scan_finished_help", count=count))
        # The embedded History tab lists this run right away.
        self._history_panel.refresh()

    def _on_error(self, message: str) -> None:
        self._scanning = False
        self._set_start_enabled(True)
        self._stop_progress()
        self.activity.stop()
        self._set_progress_line(tr("error_prefix", message=message))
        messagebox.showerror(tr("app_title"), message)

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _set_progress_line(self, text: str) -> None:
        """Set the progress card's status line (scan lifecycle text)."""
        self._progress_line_var.set(text)

    def _selected_modules(self):
        return [self._registry.get(name) for name, var in self._module_vars.items() if var.get()]

    # -------------------------------------------------------------- port presets --
    def _set_top_ports(self) -> None:
        self.port_var.set(",".join(str(p) for p in _TOP_PORTS))
        self._set_status(tr("top_ports_preset", count=len(_TOP_PORTS)))
        self._show_help(_preset_help("top"))

    def _set_well_known_ports(self) -> None:
        self.port_var.set("1-1024")
        self._set_status(tr("wellknown_preset"))
        self._show_help(_preset_help("wellknown"))

    def _set_all_ports(self) -> None:
        self.port_var.set("1-65535")
        self._set_status(tr("all_ports_preset"))
        self._show_help(_preset_help("all"))

    def _set_custom_ports(self) -> None:
        self.port_var.set("")
        self._set_status(tr("custom_ports"))
        self._show_help(_preset_help("custom"))

    # --------------------------------------------------- timing templates --
    def _on_profile_selected(self, _event: object = None) -> None:
        """Apply the selected timing template to the timeout/concurrency spinboxes."""
        name = self.profile_var.get()
        profile = self._profile_store.get(name) if name else None
        if profile is None:
            return
        self.timeout_var.set(profile.timeout)
        self.concurrency_var.set(profile.concurrency)
        self._set_status(tr("profile_applied", name=name, timeout=profile.timeout, concurrency=profile.concurrency))
        self._show_help(tr("timing_templates_help"))

    def _refresh_profile_names(self) -> None:
        """Re-read the template names (after save/delete) and reset a stale selection."""
        names = [p.name for p in self._profile_store.list_profiles()]
        self._profile_combo["values"] = names
        if self.profile_var.get() not in names:
            self.profile_var.set("")

    def _save_profile(self) -> None:
        """Save the current timeout+concurrency as a named user timing template."""
        name = simpledialog.askstring(title=tr("profile_save_title"), prompt=tr("profile_save_prompt"))
        if name is None:
            return
        if not name.strip():
            messagebox.showwarning(tr("app_title"), tr("profile_name_empty"))
            return
        timing = self._timing_inputs()
        if timing is None:
            return
        timeout, concurrency = timing
        try:
            self._profile_store.save(TimingProfile(name.strip(), timeout, concurrency))
        except ValueError as exc:  # store-level validation (name/timing bounds)
            messagebox.showwarning(tr("app_title"), str(exc))
            return
        except OSError as exc:  # unwritable config directory/disk
            logger.exception("timing template save failed: %s", exc)
            messagebox.showerror(tr("app_title"), tr("error_prefix", message=exc))
            return
        self._refresh_profile_names()
        self.profile_var.set(name.strip())
        self._set_status(tr("profile_saved", name=name.strip()))

    def _delete_profile(self) -> None:
        """Delete the selected user timing template; built-ins are read-only."""
        name = self.profile_var.get()
        if not name:
            return
        if self._profile_store.delete(name):
            self._refresh_profile_names()
            self._set_status(tr("profile_deleted", name=name))
        elif self._profile_store.is_builtin(name):
            messagebox.showinfo(tr("app_title"), tr("profile_builtin_protected"))

    def _on_policy_changed(self) -> None:
        """Radio button changed: refresh the policy info label + help pane."""
        mode = self.policy_var.get()
        if mode == "private":
            text = tr("policy_private_info")
        elif mode == "public":
            text = tr("policy_public_info")
        else:
            text = tr("policy_any_info")
        self.policy_info_var.set(tr("policy_status", mode=mode))
        self._show_help(text)

    def _on_policy_segmented(self, value: str) -> None:
        """Segmented-control callback: map the visible label back to the mode."""
        labels = {tr("policy_private"): "private", tr("policy_public"): "public", tr("policy_any"): "any"}
        self.policy_var.set(labels.get(value, "private"))
        self._on_policy_changed()

    def _current_policy(self) -> RestrictionPolicy:
        """Build the RestrictionPolicy from the current radio selection."""
        mode = self.policy_var.get()
        return RestrictionPolicy(mode=mode)

    def _confirm_public_scan(self, targets: list[Target]) -> bool:
        """Ask the user to confirm a scan that includes public (non-private) IPs.

        Returns True if the scan should proceed. Hostnames are treated as
        potentially-public (they may resolve anywhere) and also trigger the
        confirmation in private mode.
        """
        public_hosts: list[str] = []
        for target in targets:
            host = target.host
            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                public_hosts.append(host)  # hostname: could resolve to anything
                continue
            if not is_private(addr):
                public_hosts.append(host)
        if not public_hosts:
            return True

        shown = ", ".join(public_hosts[:6])
        if len(public_hosts) > 6:
            shown += tr("more_targets", count=len(public_hosts))
        return messagebox.askyesno(
            tr("confirm_scan"),
            tr("confirm_public_scan", shown=shown),
            icon="warning",
            default=messagebox.NO,
        )

    def _start_device_discovery(self, nets: list[str]) -> None:
        """Kick off hybrid device discovery for an applied range (Devices tab).

        Passive first: the OS ARP cache is read on a worker thread and every
        in-range entry is plotted immediately — no packets sent. Then a bounded
        TCP-connect sweep streams live hosts in as they are confirmed. A new
        call always supersedes a running sweep: the old context is cancelled
        (cooperatively, between hosts) and the generation counter is bumped, so
        anything the old worker still queues is dropped by _poll_queue.

        Timeout/concurrency come from the spinboxes and go through
        _timing_inputs(): bad user input shows a translated error instead of
        reaching the worker thread.
        """
        timing = self._timing_inputs()
        if timing is None:
            return
        timeout, concurrency = timing
        if self._device_ctx is not None:
            self._device_ctx.cancel()
        self._device_gen += 1
        gen = self._device_gen
        self._devices_pane.clear()
        self._devices_pane.set_network(" + ".join(nets))
        ctx = ScanContext(timeout=timeout)
        self._device_ctx = ctx
        threading.Thread(
            target=self._device_worker,
            args=(nets, ctx, gen, self._current_policy(), concurrency),
            daemon=True,
        ).start()

    def _device_worker(self, nets: list[str], ctx: ScanContext, gen: int,
                       policy: RestrictionPolicy, concurrency: int) -> None:
        """Discovery worker: passive ARP fill, async live sweep, PTR naming.

        Runs off the Tk event loop: read_arp_cache() shells out (blocking, up
        to 5 s) and the sweep + the reverse-DNS naming pass get their own
        asyncio loop (the same new_event_loop/run_until_complete pattern as
        _scan_worker). Everything found is queued as ("device", (gen,
        device)); the Tk side drops stale generations, so a superseded sweep
        can never contaminate a newer graph.
        """
        try:
            seen: set[str] = set()

            def _report(device: Device) -> None:
                seen.add(device.ip)
                self._queue.put(("device", (gen, device)))

            for device in arp_devices(nets):
                if ctx.cancelled:
                    return
                _report(device)
            hosts = expand_networks(nets)
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                live, blocked = loop.run_until_complete(
                    sweep_network(
                        hosts,
                        timeout=ctx.timeout,
                        concurrency=concurrency,
                        policy=policy,
                        on_device=_report,
                        ctx=ctx,
                    )
                )
                # Cosmetic naming pass: one bounded PTR lookup per discovered
                # host (ARP ∩ range + live-confirmed); best effort, silent on
                # failure, cancelled together with the sweep.
                if not ctx.cancelled and seen:
                    names = loop.run_until_complete(
                        resolve_device_hostnames(seen, timeout=ctx.timeout, ctx=ctx)
                    )
                    for ip, hostname in names.items():
                        if ctx.cancelled:
                            break
                        self._queue.put(("device", (gen, Device(ip=ip, hostname=hostname))))
            finally:
                loop.close()
            logger.info(
                "device discovery finished: %d live, %d blocked, %d address(es) swept",
                live, blocked, len(hosts),
            )
            self._queue.put(("device_done", (gen, blocked)))
        except Exception as exc:  # discovery must never crash the window
            logger.exception("device discovery worker failed: %s", exc)

    def _on_device_done(self, payload: tuple) -> None:
        """The live sweep finished: record policy skips + the sweep-done state."""
        gen, blocked = payload
        if gen != self._device_gen:
            return  # superseded by a newer range
        self._devices_pane.note_sweep_done(blocked)

    # ---------------------------------------------------------------- scan flows --
    def _timing_inputs(self) -> tuple[float, int] | None:
        """Read timeout+concurrency from the spinboxes, validating them.

        Spinbox text variables accept arbitrary typed text, so .get() raises
        (ValueError/TclError) on garbage input; the range check catches
        out-of-bounds numbers. On any problem a translated error is shown and
        None is returned — callers must abort, never use unvalidated values.
        """
        try:
            timeout = float(self.timeout_var.get())
        except (ValueError, tk.TclError):
            timeout = float("nan")  # fails the range check below
        if not (_TIMEOUT_MIN <= timeout <= _TIMEOUT_MAX):
            messagebox.showerror(
                tr("app_title"), tr("invalid_timeout", lo=_TIMEOUT_MIN, hi=_TIMEOUT_MAX)
            )
            return None
        try:
            concurrency = int(self.concurrency_var.get())
        except (ValueError, tk.TclError):
            concurrency = -1  # fails the range check below
        if not (_CONCURRENCY_MIN <= concurrency <= _CONCURRENCY_MAX):
            messagebox.showerror(
                tr("app_title"), tr("invalid_concurrency", lo=_CONCURRENCY_MIN, hi=_CONCURRENCY_MAX)
            )
            return None
        return timeout, concurrency

    def _start_scan(self) -> None:
        if self._scanning:
            messagebox.showinfo(tr("app_title"), tr("a_scan_is_running"))
            return

        spec = self.range_var.get().strip()
        ports = [p.strip() for p in self.port_var.get().replace(";", ",").split(",") if p.strip()]
        if not spec:
            messagebox.showwarning(tr("app_title"), tr("enter_target"))
            return

        timing = self._timing_inputs()
        if timing is None:
            return
        timeout, concurrency = timing

        policy = self._current_policy()
        try:
            targets = parse_targets(spec, ports or None, policy=policy)
        except ScanPolicyError as exc:
            messagebox.showerror(tr("app_title"), tr("restricted_target"))
            self._show_help(tr("blocked_by_policy", policy=policy.describe(), reason=exc) + "\n" + tr("blocked_hint"))
            return
        except ValueError as exc:
            messagebox.showerror(tr("app_title"), str(exc))
            return
        if not targets:
            messagebox.showwarning(tr("app_title"), tr("no_targets_parsed"))
            return

        modules = self._selected_modules()
        if not modules:
            messagebox.showwarning(tr("app_title"), tr("select_module"))
            return

        if not self._confirm_public_scan(targets):
            self._set_status(tr("scan_cancelled_declined"))
            self._show_help(tr("scan_cancelled_declined"))
            return

        self._ctx = ScanContext(timeout=timeout)
        self._scanning = True
        self._scan_total = len(targets) * len(modules)
        self._scan_done = 0
        self._scan_start = time.monotonic()
        self._scan_targets = targets
        self._set_start_enabled(False)
        self._start_progress(determinate=True)
        self.activity.start()
        self._stage_strip.set_data(self._findings, targets)
        self._set_progress_line(tr("scan_progress", done=0, total=self._scan_total, pct=0, eta="?"))
        logger.info(
            "GUI scan starting: range=%s, %d target(s), modules=%s, timeout=%.1fs, concurrency=%d",
            spec, len(targets), [m.name for m in modules], timeout, concurrency,
        )

        # The Devices tab follows the scan: sweep the scanned range alongside.
        self._start_device_discovery(parse_range_spec(spec))

        threading.Thread(
            target=self._scan_worker,
            args=(targets, modules, self._ctx, concurrency),
            daemon=True,
        ).start()

    def _open_osi(self) -> None:
        """Open the ISO/OSI model teaching window."""
        OsIModelWindow(self, findings=self._findings)

    def _scan_worker(self, targets, modules, ctx: ScanContext, concurrency: int) -> None:
        started = time.time()
        # Fresh timing map per scan; every probe runs through a wrapper that
        # records its duration for the Timing column (GUI-only, no model change).
        self._probe_timing.clear()
        modules = [_TimedModule(m, self._probe_timing) for m in modules]
        try:
            runner = ScanRunner(
                modules,
                concurrency=concurrency,
                on_progress=lambda done, total, elapsed: self._queue.put(("progress", (done, total, elapsed))),
            )
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                report = loop.run_until_complete(runner.run(targets, ctx=ctx))
            finally:
                self._loop = None
                loop.close()
            self._record_history(report, started)
            for finding in report.findings:
                self._queue.put(("finding", finding))
            self._queue.put(("done", len(report.findings)))
        except Exception as exc:
            logger.exception("GUI scan worker failed")
            self._queue.put(("error", str(exc)))

    def _record_history(self, report: ScanReport, started_at: float) -> None:
        """Best effort: a history problem must never break or slow a scan."""
        try:
            with HistoryStore() as store:
                store.record(report, started_at=started_at)
        except Exception:
            logger.debug("history recording failed", exc_info=True)

    def _stop(self) -> None:
        if self._ctx:
            self._ctx.cancel()
        if self._device_ctx:
            self._device_ctx.cancel()
        if self._ctx or self._device_ctx:
            self._set_progress_line(tr("cancelling"))

    def _start_self_test(self) -> None:
        if self._scanning:
            messagebox.showinfo(tr("app_title"), tr("a_scan_is_running"))
            return
        self._scanning = True
        self._set_start_enabled(False)
        self._start_progress()
        self.activity.start()
        self._set_progress_line(tr("self_test_running"))
        threading.Thread(target=self._self_test_worker, daemon=True).start()

    def _start_test_runner(self) -> None:
        """Open the dedicated test-runner window (or refocus an open one).

        The window runs pytest in a subprocess and streams the output
        itself; the main window's scan state is deliberately untouched,
        so scans can run while the test suite is going.
        """
        win = self._test_runner_window
        if win is not None and win.winfo_exists():
            win.lift()
            win.focus_force()
            return
        self._test_runner_window = TestRunnerWindow(self, on_close=self._forget_test_runner_window)

    def _forget_test_runner_window(self) -> None:
        self._test_runner_window = None

    def _self_test_worker(self) -> None:
        try:
            findings = asyncio.run(run_selftest(self._selected_modules() or self._registry.all()))
            for finding in findings:
                self._queue.put(("finding", finding))
            self._queue.put(("done", len(findings)))
            self._queue.put(("status", tr("self_test_ok", count=len(findings))))
        except Exception as exc:
            self._queue.put(("error", tr("self_test_failed", error=exc)))

    def _on_row_double_click(self, event=None) -> None:
        finding = self._resolve_clicked(event)
        if finding is None:
            return

        if finding.module == "cve":
            self._show_cve_details(finding)
            return

        set_text(self.detail, json.dumps(finding.to_json(), indent=2, default=str))

        if finding.capture:
            self.hexdump_view.set_data(finding.capture)
            self.layer_tree.set_data(finding.capture, frames=finding.frames)
        else:
            self.hexdump_view.set_data(b"")
            self.layer_tree.set_data(b"", frames=finding.frames)
        # The byte-level views live on the Analysis tab: bring it to the front so
        # the user actually sees the analysis they just triggered.
        self._tabs.select("tab_analysis")

    def _request_clear(self) -> None:
        """Keyboard-shortcut entry point: confirm once, then run the clear.

        The confirmation lives here rather than in _clear() so programmatic
        callers never meet a modal they cannot answer.
        """
        if self._findings and not messagebox.askyesno(
            tr("app_title"),
            tr("clear_confirm", n=len(self._findings)),
            default=messagebox.NO,
        ):
            return
        self._clear()

    def _clear(self) -> None:
        for tree in self._trees():
            tree.delete(*tree.get_children())
        self._findings.clear()
        self._probe_timing.clear()
        self._scan_targets.clear()
        for win, _finding in list(self._cve_detail_windows.values()):
            if win.winfo_exists():
                win.destroy()
        self._cve_detail_windows.clear()
        self.cve_pane.clear()
        self._sort_column = None
        self._sort_reverse = False
        self._unflag_all_modules()
        set_text(self.detail, "")
        self.hexdump_view.set_data(b"")
        self.layer_tree.set_data(b"", frames=[])
        self.activity.update_counts(0, progress=0.0)
        self._stage_strip.set_data(self._findings, self._scan_targets)
        self._set_status(tr("cleared"))
        self._show_help(tr("cleared_help"))

    def _unflag_all_modules(self) -> None:
        """Drop the amber finding flags from every module checkbox."""
        self._flagged_modules.clear()
        for widget in self._module_boxes.values():
            try:
                alive = widget.winfo_exists()
            except tk.TclError:
                alive = False
            if not alive:
                continue
            if ctk is not None and isinstance(widget, ctk.CTkCheckBox):
                widget.configure(text_color=gui_theme.TEXT)
            else:
                current = str(widget.cget("text"))
                if current.endswith("●"):
                    widget.configure(text=current.removesuffix(" ●"))

    def _export(self) -> None:
        if not self._findings:
            messagebox.showinfo(tr("app_title"), tr("nothing_to_export"))
            return
        path = filedialog.asksaveasfilename(
            title=tr("export_findings"),
            defaultextension=".json",
            filetypes=[(tr("json"), "*.json"), (tr("all_files"), "*.*")],
        )
        if not path:
            return
        report = self._current_report()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(report.to_json())
        self._set_status(tr("exported", count=len(self._findings), path=path))

    def _export_pcap(self) -> None:
        if not self._findings:
            messagebox.showinfo(tr("app_title"), tr("nothing_to_export"))
            return
        path = filedialog.asksaveasfilename(
            title=tr("export_pcap"),
            defaultextension=".pcap",
            filetypes=[(tr("pcap_files"), "*.pcap"), (tr("all_files"), "*.*")],
        )
        if not path:
            return
        packets = count_pcap_packets(self._findings)
        with open(path, "wb") as fh:
            fh.write(findings_to_pcap(self._findings))
        self._set_status(tr("exported_pcap", packets=packets, path=path))

    def _current_report(self) -> ScanReport:
        """Snapshot of the current model as a ScanReport (for exports)."""
        unique_targets = {(f.target.host, f.target.port) for f in self._findings}
        return ScanReport(
            targets=[Target(host, port) for host, port in sorted(unique_targets)],
            findings=self._findings,
        )

    def _export_csv(self) -> None:
        if not self._findings:
            messagebox.showinfo(tr("app_title"), tr("nothing_to_export"))
            return
        path = filedialog.asksaveasfilename(
            title=tr("export_csv"),
            defaultextension=".csv",
            filetypes=[(tr("csv_files"), "*.csv"), (tr("all_files"), "*.*")],
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(findings_to_csv(self._current_report()))
        self._set_status(tr("exported", count=len(self._findings), path=path))

    def _export_html(self) -> None:
        if not self._findings:
            messagebox.showinfo(tr("app_title"), tr("nothing_to_export"))
            return
        path = filedialog.asksaveasfilename(
            title=tr("export_html"),
            defaultextension=".html",
            filetypes=[(tr("html_files"), "*.html"), (tr("all_files"), "*.*")],
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(findings_to_html(self._current_report(), title=tr("app_title")))
        self._set_status(tr("exported", count=len(self._findings), path=path))

    def _import_json(self) -> None:
        """Append the findings of a saved JSON report back into the tables.

        Append (not replace): the import never destroys the current model,
        and Clear first gives a clean slate when that is what you want.
        Capture bytes and frames survive the round trip, so the hexdump and
        layer tree keep working on imported rows. The read is capped at
        MAX_USER_FILE_BYTES so a giant file cannot exhaust memory.
        """
        path = filedialog.askopenfilename(
            title=tr("import_json"),
            defaultextension=".json",
            filetypes=[(tr("json"), "*.json"), (tr("all_files"), "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_USER_FILE_BYTES + 1)
            if len(raw) > MAX_USER_FILE_BYTES:
                raise ValueError(f"report file exceeds the {MAX_USER_FILE_BYTES // (1024 * 1024)} MiB limit")
            imported = findings_from_json(raw.decode("utf-8"))
        except (OSError, ValueError) as exc:
            messagebox.showerror(tr("app_title"), tr("import_failed", path=path, error=exc))
            return
        if not imported:
            messagebox.showinfo(tr("app_title"), tr("import_empty"))
            return
        self._findings.extend(imported)
        for finding in imported:
            self._mark_module(finding.module)
        self._render_rows()
        self.activity.update_counts(len(self._findings))
        self._stage_strip.set_data(self._findings, self._scan_targets)
        self._set_status(tr("imported", count=len(imported), path=path))

    def _import_pcap(self) -> None:
        """Append the conversations of a classic libpcap capture to the tables.

        Append (not replace), like the JSON import: analysis/pcapreader turns
        every conversation into an info-level Finding (module "pcap") whose
        capture is the reassembled TCP stream or the concatenated datagram
        payloads, so the double-click analysis (hexdump, layer tree) works on
        imported rows just like on live scan findings. The read is capped at
        MAX_USER_FILE_BYTES so a giant file cannot exhaust memory.
        """
        path = filedialog.askopenfilename(
            title=tr("import_pcap"),
            filetypes=[(tr("pcap_files"), "*.pcap *.cap"), (tr("all_files"), "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_USER_FILE_BYTES + 1)
            if len(data) > MAX_USER_FILE_BYTES:
                raise ValueError(f"capture file exceeds the {MAX_USER_FILE_BYTES // (1024 * 1024)} MiB limit")
            parsed = read_pcap(data)
        except (OSError, ValueError) as exc:
            messagebox.showerror(tr("app_title"), tr("import_failed", path=path, error=exc))
            return
        imported = parsed.to_findings()
        if not imported:
            messagebox.showinfo(tr("app_title"), tr("import_empty"))
            return
        self._findings.extend(imported)
        for finding in imported:
            self._mark_module(finding.module)
        self._render_rows()
        self.activity.update_counts(len(self._findings))
        self._stage_strip.set_data(self._findings, self._scan_targets)
        self._set_status(tr("imported", count=len(imported), path=path))

    def _on_close(self) -> None:
        if self._ctx:
            self._ctx.cancel()
        if self._device_ctx:
            self._device_ctx.cancel()
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        self._flow_panel.stop()  # no animation callback may fire into a destroyed page
        remove_language_observer(self._on_language_changed)
        gui_theme.remove_theme_observer(self._on_theme_changed)
        self._page.destroy()
        self.destroy()

    # ------------------------------------------------------------- i18n re-render --
    def _toggle_theme(self) -> None:
        """Flip light/dark palette; the observer re-colors this window."""
        gui_theme.toggle_dark_mode()

    def _cycle_mascot(self) -> None:
        """Brand-bar click: cycle the mascot personality (sprite, tempo, mood).

        The choice is session-scoped (like the theme): every consumer follows
        immediately — window icon, the brand bar and the CVE hero, and the
        scan-activity strip from its next animation tick.
        """
        names = gui_mascot.personality_names()
        nxt = names[(names.index(gui_mascot.current_name()) + 1) % len(names)]
        gui_mascot.set_personality(nxt)
        gui_mascot.set_window_icon(self)
        self._redraw_brand()
        self._cve_hero.redraw()
        self._set_status(tr("mascot_switched", name=tr(gui_mascot.current().label_key)))

    def _redraw_brand(self) -> None:
        """Repaint the brand bar: title, version chip, tagline and mascot."""
        self._brand_title.configure(text=tr("app_title"))
        self._brand_tagline.configure(text=tr("tagline"))
        self._brand_version.configure(
            text=f"v{__version__}", bg=gui_theme.ACCENT_SOFT, fg=gui_theme.ACCENT,
        )
        self._brand_mascot.configure(bg=gui_theme.BG)
        _sw, _sh = gui_mascot.sprite_size()
        self._brand_mascot.configure(width=_sw * self._mascot_scale, height=_sh * self._mascot_scale)
        self._brand_mascot.delete("all")
        gui_mascot.draw(self._brand_mascot, 0, 0, self._mascot_scale, frame=0, palette="neon")

    def _on_theme_changed(self) -> None:
        """Theme observer: re-color this window for the new palette."""
        try:
            alive = self.winfo_exists()
        except tk.TclError:  # interpreter already destroyed
            alive = False
        if not alive:
            return
        self._apply_palette()
        self._render_rows()
        self._update_empty_placeholders()

    def _apply_palette(self) -> None:
        """Re-read the active palette into this window's widgets."""
        self.configure(bg=gui_theme.BG)
        self._redraw_brand()  # brand bar follows the new palette
        self._cve_hero.redraw()  # the CVE-tab hero follows the same palette
        self._sev_chips.configure(bg=gui_theme.BG)
        self._sev_chips.redraw()  # pill tints follow SEVERITY_TINTS of the new palette
        self._tabs.apply_palette()  # the segmented tab bar re-reads the palette
        # The findings tables register severity/zebra/hover row tags once at
        # build time; re-configure them so a dark-mode toggle re-tints rows.
        for tree in self._trees():
            gui_theme.configure_severity_tags(tree)
            gui_theme.configure_zebra_tag(tree)
            gui_theme.configure_hover_tag(tree)
        # tk.Text panes hold palette-fixed colors; refresh them too. The detail
        # pane follows the card surface; the help pane keeps its amber note
        # identity in both palettes.
        detail = getattr(self, "detail", None)
        if detail is not None:
            detail.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT)
        help_text = getattr(self, "help_text", None)
        if help_text is not None:
            help_text.configure(bg=_note_bg(), fg=gui_theme.TEXT_MUTED)
        self.hexdump_view.apply_palette()
        self.cve_pane.apply_palette()
        self._devices_pane.apply_palette()
        self._stage_strip.redraw()
        self._flow_panel.apply_palette()
        if ctk is not None and hasattr(self, "_lang_box"):
            self._lang_box.configure(
                fg_color=gui_theme.ROW_HOVER, button_color=gui_theme.BORDER,
                button_hover_color=gui_theme.TEXT_MUTED,
                dropdown_hover_color=gui_theme.ROW_HOVER,
            )
        if ctk is not None:
            # CTk widgets bake their colors at creation time; re-read the palette.
            for widget in getattr(self, "_module_boxes", {}).values():
                if isinstance(widget, ctk.CTkCheckBox):
                    widget.configure(text_color=gui_theme.TEXT)
            self.progress.configure(progress_color=gui_theme.ACCENT, fg_color=gui_theme.ROW_HOVER)

    def _on_language_selected(self, _event=None) -> None:
        """Language dropdown changed: switch and re-render."""
        codes = available_languages()
        names = [language_name(c) for c in codes]
        index = self._lang_sel.get()
        if index in names:
            set_language(codes[names.index(index)])
        elif index:
            set_language(index)

    def _on_language_changed(self) -> None:
        """Observer fired by set_language(): re-render every translated widget."""
        try:
            alive = self.winfo_exists()
        except tk.TclError:  # interpreter already destroyed
            alive = False
        if not alive:
            return
        self.title(tr("window_title"))
        self._redraw_brand()  # tagline follows the active language
        self._cve_hero.redraw()  # the CVE-tab hero tagline too
        self.start_btn.configure(text=_tool_label("start_scan"))
        if ctk is not None and hasattr(self, "_lang_box"):
            # Keep the CTk option menu in sync with the *active* language
            # (get_language), not the system locale (detect_language), so the
            # dropdown does not snap back to the OS language after a manual pick.
            self._lang_box.set(language_name(get_language()))
        self._retranslate_policy_segmented()
        self._retranslate_tabs()
        self.cve_pane.retranslate()
        self._devices_pane.retranslate()
        self._flow_panel.retranslate()
        self._history_panel.retranslate()
        self._stage_strip.redraw()
        self._retranslate_static_text()
        self._retranslate_tree_columns()
        self._refresh_severity_combo()
        self._render_rows()

    def _retranslate_tabs(self) -> None:
        """Re-label the tab strip after a language switch (keys stay stable)."""
        self._tabs.set_labels({k: _tab_label(k) for k in _TAB_KEYS})

    def _retranslate_policy_segmented(self) -> None:
        """Re-label the policy segmented control after a language switch."""
        if ctk is None or not hasattr(self, "_policy_segmented"):
            return
        seg = self._policy_segmented
        labels = [tr("policy_private"), tr("policy_public"), tr("policy_any")]
        try:
            seg.configure(values=labels)
            seg.set(labels[self._policy_mode_index(self.policy_var.get())])
        except Exception:  # nosec B110
            pass

    @staticmethod
    def _policy_mode_index(mode: str) -> int:
        try:
            return {"private": 0, "public": 1, "any": 2}[mode]
        except KeyError:
            return 0

    def _retranslate_static_text(self) -> None:
        """Re-apply translated button/label text that is not variable-driven."""
        for widget, key in self._static_text_map:
            widget.configure(text=_tool_label(key))

    def _retranslate_tree_columns(self) -> None:
        for tree, columns in ((self.tree, COLUMNS), (self.cve_tree, CVE_COLUMNS)):
            for col in columns:
                tree.heading(col, text=tr(_column_key(col)))


def main() -> int:
    from stegolinopy.logging_setup import setup_logging

    setup_logging()
    App().mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
