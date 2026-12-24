"""Tkinter GUI: scan orchestration, results table, byte-level analysis pane.
Last updated: 2026-12-24 20:24

What it is for:
    The desktop front end: pick targets/ports/modules, run scans or the
    self-test, inspect findings, and analyze captured bytes (hexdump +
    layer tree). Launch with: python -m stegolinopy.gui

Flow:
    1. Inputs: targets, ports, timeout, concurrency, module checkboxes
       (generated from default_registry()).
    2. Start Scan: parse_targets() -> ScanRunner in a worker thread;
       findings stream back via a queue polled by the Tk event loop.
    3. Double-click a row: JSON details, hexdump, and layer tree of its
       capture; "Flow" opens gui_flow.FlowAnimator for the protocol steps;
       "Pipeline" opens gui_analysis.PipelineAnimator for the analysis
       pipeline animation + data explorer.
    4. Self-Test scans a local loopback server; Run Tests shells out to
       pytest; Export JSON writes the report to disk.
    - Row identity: findings keep their own list position, and each tree row
      carries a "_findings:N" iid so selection maps back to the right finding
      even while the table is sorted.
    - Sorting is display-only: the model list order never changes; _render_rows()
      re-inserts rows in sort order with alternating-row tags.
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
import os
import queue
import subprocess  # nosec B404
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from stegolinopy import gui_theme
from stegolinopy.analysis.views import HexdumpView, LayerTreeView
from stegolinopy.core.models import DEFAULT_CONCURRENCY, Finding, ScanContext, ScanReport, Target
from stegolinopy.engine import RestrictionPolicy, ScanPolicyError, is_private, parse_targets
from stegolinopy.engine.runner import ScanRunner
from stegolinopy.gui_analysis import PipelineAnimator
from stegolinopy.gui_common import ScanActivityCanvas, set_text
from stegolinopy.gui_flow import FlowAnimator
from stegolinopy.gui_osi import OsIModelWindow
from stegolinopy.gui_scroll import ScrollablePage
from stegolinopy.gui_theme import apply_theme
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
from stegolinopy.modules import default_registry
from stegolinopy.services import TOP_PORTS as _TOP_PORTS
from stegolinopy.services import describe_port

ctk = gui_theme.ctk

logger = logging.getLogger(__name__)

COLUMNS = ("severity", "module", "osi", "target", "capture", "frames", "summary")
CVE_COLUMNS = ("severity", "id", "score", "status", "summary")

_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}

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
}

#: Emoji prefix per tool button, keyed by the tr() label key.
_TOOL_ICON = {
    "self_test": "\U0001f9ea",  # 🧪
    "run_tests": "\U0001f9ea",  # 🧪
    "flow": "\U0001f30a",      # 🌊
    "pipeline": "\U0001f4ca",  # 📊
    "osi_model": "\U0001f9e9",  # 🧩
    "analyze": "\U0001f50e",    # 🔎
    "clear": "\U0001f9f9",     # 🧹
    "export_json": "\U0001f4be",  # 💾
    "start_scan": "\u25b6",    # ▶
    "stop": "\u23f9",          # ⏹
    "theme": "\U0001f317",     # 🌗 waxing gibbous moon (light/dark toggle)
    "range_apply": "\U0001f4d0",  # 📐 triangular ruler (IP-range helper)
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
    "top": "top 54",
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


def _column_key(name: str) -> str:
    return _COLUMN_TITLE_KEYS.get(name, name)


def _preset_help(name: str) -> str:
    return tr(_PRESET_HELP_KEYS[name])


def covering_networks(first: str, last: str) -> list[str]:
    """Smallest set of CIDR blocks that exactly covers [first, last].

    Accepts IPv4 or IPv6 address literals; the endpoints may be given in
    either order (they are swapped when reversed). Raises ValueError for
    unparseable or mixed-family input — the GUI turns that into a warning
    dialog. Pure function, no Tk involved (see tests/test_gui.py).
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


def _layer_name(number: int) -> str:
    return tr(f"osi.layer.{number}.name")


def _finding_key(finding: Finding, column: str) -> Any:
    """Sort key for one finding in the given column (severity-aware, case-insensitive)."""
    if column == "severity":
        return (_SEVERITY_RANK.get(finding.severity, -1),)
    if column == "capture":
        return (len(finding.capture or b""),)
    if column == "frames":
        return (len(finding.frames or []),)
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


class App(tk.Tk):
    """Main application window."""

    def __init__(self) -> None:
        super().__init__()
        self.title(tr("window_title"))
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

        self._registry = default_registry()
        self._module_vars: dict[str, tk.BooleanVar] = {}
        self._module_boxes: dict[str, Any] = {}
        self._flagged_modules: set[str] = set()
        self._findings: list[Finding] = []
        # Open CVE detail windows keyed by id(finding); value keeps the finding
        # itself so a reused id (after GC) can never match the wrong window.
        self._cve_detail_windows: dict[int, tuple[tk.Toplevel, Finding]] = {}
        self._ctx: ScanContext | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._scanning = False
        self._scan_total = 0
        self._scan_done = 0
        self._scan_start = 0.0
        self._queue: queue.Queue = queue.Queue()
        self._static_text_map: list[tuple[Any, str]] = []
        self._sort_column: str | None = None
        self._sort_reverse = False
        self._placeholders: list[tk.Label] = []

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

        # ---- bottom: status bar (packed first so pack gives it full width) ----
        status_bar = ttk.Frame(self, padding=(8, 1, 8, 2))
        status_bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value=tr("ready"))
        ttk.Label(status_bar, textvariable=self.status_var, style="Muted.TLabel").pack(side="left")
        self.progress = self._make_progressbar(status_bar)
        self.progress.pack(side="right")

        # ---- scrollable page body --------------------------------------------
        # All page content is packed into page.body so the whole window
        # scrolls when it is taller than the window (mouse wheel or bar).
        page = ScrollablePage(self)
        page.pack()
        self._page = page
        body = page.body

        # ---- top bar: title + language -------------------------------------
        topbar = ttk.Frame(body, padding=(8, 4, 8, 0))
        topbar.pack(fill="x")
        topbar.columnconfigure(0, weight=1)
        title = ttk.Label(topbar, text="stegolinopy", style="Title.TLabel")
        title.grid(row=0, column=0, sticky="w")
        lang_frame = ttk.Frame(topbar)
        lang_frame.grid(row=0, column=1, sticky="e")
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
        # Dark-mode toggle sits right of the language picker.
        theme_btn = self._make_action_button(
            lang_frame, _tool_label("theme"), "", self._toggle_theme, "help.theme"
        )
        self._static_text_map.append((theme_btn, "theme"))
        self._static_text_map.append((title, "window_title"))

        # ---- connection card --------------------------------------------------
        conn = ttk.LabelFrame(body, text=tr("connection_frame"), style="Card.TLabelframe")
        conn.pack(fill="x", padx=8, pady=(4, 0))
        conn.columnconfigure(1, weight=3)
        conn.columnconfigure(3, weight=2)

        ttk.Label(conn, text=tr("targets_label"), style="CardMuted.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 4))
        self.host_var = tk.StringVar(value="127.0.0.1")
        if ctk is not None:
            host_entry: Any = ctk.CTkEntry(
                conn, textvariable=self.host_var, corner_radius=8, fg_color=gui_theme.CARD,
                border_color=gui_theme.BORDER, text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
            )
        else:
            host_entry = ttk.Entry(conn, textvariable=self.host_var)
        host_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        host_entry.bind("<Return>", lambda _e: self._start_scan())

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

        ttk.Label(conn, text=tr("timeout_label"), style="CardMuted.TLabel").grid(row=0, column=4, sticky="w")
        self.timeout_var = tk.DoubleVar(value=2.0)
        timeout_box = ttk.Spinbox(conn, from_=0.1, to=60.0, increment=0.5, textvariable=self.timeout_var, width=5)
        timeout_box.grid(row=0, column=5, padx=(4, 10))

        ttk.Label(conn, text=tr("concurrency_label"), style="CardMuted.TLabel").grid(row=0, column=6, sticky="w")
        self.concurrency_var = tk.IntVar(value=DEFAULT_CONCURRENCY)
        concurrency_box = ttk.Spinbox(conn, from_=1, to=4096, textvariable=self.concurrency_var, width=5)
        concurrency_box.grid(row=0, column=7, padx=(4, 0))

        # Dedicated IP-range row: two literals -> smallest CIDR cover in Targets.
        range_row = ttk.Frame(conn, style="Card.TFrame")
        range_row.grid(row=1, column=0, columnspan=8, sticky="ew", pady=(4, 0))
        ttk.Label(range_row, text=tr("range_label"), style="CardMuted.TLabel").pack(side="left", padx=(0, 4))
        ttk.Label(range_row, text=tr("range_from_label"), style="CardMuted.TLabel").pack(side="left", padx=(6, 2))
        self.range_from_var = tk.StringVar()
        from_entry: Any
        if ctk is not None:
            from_entry = ctk.CTkEntry(
                range_row, textvariable=self.range_from_var, corner_radius=8, fg_color=gui_theme.CARD,
                border_color=gui_theme.BORDER, text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
                placeholder_text="192.168.1.1", width=170,
            )
        else:
            from_entry = ttk.Entry(range_row, textvariable=self.range_from_var, width=18)
        from_entry.pack(side="left")
        from_entry.bind("<Return>", lambda _e: self._apply_ip_range())
        ttk.Label(range_row, text="\u2192", style="CardMuted.TLabel").pack(side="left", padx=(8, 2))
        ttk.Label(range_row, text=tr("range_to_label"), style="CardMuted.TLabel").pack(side="left", padx=(6, 2))
        self.range_to_var = tk.StringVar()
        to_entry: Any
        if ctk is not None:
            to_entry = ctk.CTkEntry(
                range_row, textvariable=self.range_to_var, corner_radius=8, fg_color=gui_theme.CARD,
                border_color=gui_theme.BORDER, text_color=gui_theme.TEXT, placeholder_text_color=gui_theme.TEXT_MUTED,
                placeholder_text="192.168.1.254", width=170,
            )
        else:
            to_entry = ttk.Entry(range_row, textvariable=self.range_to_var, width=18)
        to_entry.pack(side="left")
        to_entry.bind("<Return>", lambda _e: self._apply_ip_range())
        range_btn = self._make_action_button(
            range_row, _tool_label("range_apply"), "", self._apply_ip_range, "range_apply_help"
        )
        self._static_text_map.append((range_btn, "range_apply"))

        # Presets + scan-restriction policy share one compact row.
        control_row = ttk.Frame(conn, style="Card.TFrame")
        control_row.grid(row=2, column=0, columnspan=8, sticky="ew", pady=(4, 2))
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

        # ---- scan control bar: modules + primary actions + tools ---------------------
        # Everything that triggers or configures a scan lives on one row: module
        # checkboxes (wrapped into a 2-row grid), the primary actions, and the
        # tool buttons. One dense strip instead of three.
        control = ttk.Frame(body, padding=(8, 4, 8, 0))
        control.pack(fill="x")
        modules = ttk.LabelFrame(control, text=tr("modules_frame"), style="Card.TLabelframe")
        modules.pack(side="left", fill="x", expand=True)
        modules.columnconfigure(0, weight=1)
        module_row = ttk.Frame(modules, style="Card.TFrame")
        module_row.grid(row=0, column=0, sticky="ew")
        names = self._registry.names()
        per_row = max(1, (len(names) + 1) // 2)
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

        actions = ttk.Frame(control)
        actions.pack(side="left", padx=(8, 0))
        self.start_btn = self._make_action_button(
            actions, _tool_label("start_scan"), "Accent.TButton", self._start_scan, "help.start_scan"
        )
        self.stop_btn = self._make_action_button(
            actions, _tool_label("stop"), "Danger.TButton", self._stop, "help.stop", padx=(6, 0)
        )
        self._static_text_map.append((self.start_btn, "start_scan"))
        self._static_text_map.append((self.stop_btn, "stop"))

        tools = ttk.Frame(control)
        tools.pack(side="left", padx=(8, 0))
        for label_key, command, tip_key in (
            ("self_test", self._start_self_test, "help.self_test"),
            ("run_tests", self._start_test_runner, "help.run_tests"),
            ("flow", self._open_flow, "help.flow"),
            ("pipeline", self._open_pipeline, "help.pipeline"),
            ("osi_model", self._open_osi, "help.osi_model"),
            ("analyze", self._analyze_selected, "help.analyze"),
            ("clear", self._clear, "help.clear"),
            ("export_json", self._export, "help.export_json"),
        ):
            btn = self._make_action_button(tools, _tool_label(label_key), "", command, tip_key, padx=(0, 6))
            self._static_text_map.append((btn, label_key))

        # ---- findings tables -------------------------------------------------------
        # Two tables: protocol/scan findings on the left, CVE hits on the right.
        # Both share the _findings model and the severity tag palette.
        tables = ttk.Frame(body)
        tables.pack(fill="both", expand=True, padx=8, pady=(4, 0))
        tables.columnconfigure(0, weight=3)
        tables.columnconfigure(1, weight=2)
        tables.rowconfigure(0, weight=1)

        self.tree = self._make_findings_table(tables, COLUMNS, tr("findings_frame"))
        self.cve_tree = self._make_findings_table(tables, CVE_COLUMNS, tr("cve_frame"))

        # ---- bottom: compact inspector strip ---------------------------------------
        # Details + help share one row; protocol analysis + OSI filters share the
        # next. Keeps the findings table (the main content) tall.
        bottom = ttk.Frame(body)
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
                                 bg="#fffbeb", fg=gui_theme.TEXT_MUTED, relief="flat", highlightthickness=0)
        self.help_text.pack(fill="x", padx=4, pady=1)

        analysis_row = ttk.Frame(body)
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

        self.activity = ScanActivityCanvas(body, height=130)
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
        frame.grid(row=0, column=self._table_column(master), sticky="nsew")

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
            tree.column("summary", width=380)
        else:  # CVE_COLUMNS
            tree.column("severity", width=110, stretch=False, anchor="center")
            tree.column("id", width=140, stretch=False)
            tree.column("score", width=70, stretch=False, anchor="center")
            tree.column("status", width=110, stretch=False)
            tree.column("summary", width=420)
        gui_theme.configure_severity_tags(tree)
        gui_theme.configure_zebra_tag(tree)

        scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=2)
        scroll.grid(row=0, column=1, sticky="ns", pady=2)
        tree.bind("<Double-1>", self._on_row_double_click)
        tree.bind("<<TreeviewSelect>>", self._on_row_select)

        # Empty-state placeholder: a muted label centered over the table
        # while there are no findings (shown/hidden with the model).
        placeholder = tk.Label(
            frame, text=tr("empty_table_placeholder"), bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED,
            font=gui_theme.FONT_BASE,
        )
        placeholder.place(relx=0.5, rely=0.5, anchor="center")
        placeholder.place_forget()
        self._placeholders.append(placeholder)
        return tree

    def _update_empty_placeholders(self) -> None:
        """Show/hide the empty-table placeholders based on the findings model."""
        empty = not self._findings
        for placeholder in getattr(self, "_placeholders", []):
            if empty:
                placeholder.place(relx=0.5, rely=0.5, anchor="center")
            else:
                placeholder.place_forget()
    def _make_progressbar(self, master: ttk.Frame) -> Any:
        """Rounded CTkProgressBar when available, else ttk.Progressbar."""
        if ctk is not None:
            bar: Any = ctk.CTkProgressBar(
                master, height=14, corner_radius=7, progress_color=gui_theme.ACCENT,
                fg_color=gui_theme.ROW_HOVER, border_width=0,
            )
        else:
            bar = ttk.Progressbar(master, mode="indeterminate", length=160)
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
        self.bind("<Command-l>" if sys.platform == "darwin" else "<Control-l>", lambda _e: self._clear())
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
        callers pass ``event=None`` (toolbar analyze, tests) and fall back
        to the first-table-wins scan.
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
            tr("osi_help_layer", number=layer.number, name=_layer_name(layer.number), role=layer.role)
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
            self._show_cve_details(finding)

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

        hit = finding.data.get("cve")
        hit = hit if isinstance(hit, dict) else {}
        product = str(finding.data.get("product", "") or "-")
        version = str(finding.data.get("version") or "")
        service = describe_port(finding.target.port) if finding.target.port is not None else tr("no_port_target")
        cpe = str(finding.data.get("cpe", "") or "-")
        score = hit.get("base_score")
        score_text = f"{score:.1f}" if isinstance(score, (int, float)) else tr("cve.severity_unknown")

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

        if hit.get("id"):
            fields = [
                (tr("cve.dialog.id"), str(hit.get("id", "-"))),
                (tr("cve.dialog.severity"), str(hit.get("severity") or tr("cve.severity_unknown"))),
                (tr("cve.dialog.score"), score_text),
                (tr("cve.dialog.published"), str(hit.get("published", "-"))),
                (tr("cve.dialog.modified"), str(hit.get("last_modified", "-"))),
                (tr("cve.dialog.status"), str(hit.get("status", "-"))),
                (tr("cve.dialog.source"), str(hit.get("source", "-"))),
                (tr("cve.dialog.description"), str(hit.get("description", "-"))),
                (tr("cve.dialog.target"), str(finding.target)),
                (tr("cve.dialog.port"), f"{finding.target.port}: {service}"),
                (tr("cve.dialog.product"), product),
                (tr("cve.dialog.version"), version or tr("cve.severity_unknown")),
                (tr("cve.dialog.cpe"), cpe),
            ]
            if version:
                notice = tr(
                    "cve.dialog.justification.text",
                    target=finding.target.host,
                    port=finding.target.port,
                    service=service,
                    product=product,
                    version=version,
                    cpe=cpe,
                )
            else:
                notice = tr(
                    "cve.dialog.justification.text.noversion",
                    target=finding.target.host,
                    port=finding.target.port,
                    service=service,
                    product=product,
                )
            notice_title = tr("cve.dialog.justification")
        else:
            # CVE findings without NVD hit data (no product mapping, lookup
            # failed, etc.): still open a window so every click gives visible
            # feedback, showing the recorded facts plus an explanation.
            fields = [
                (tr("cve.dialog.target"), str(finding.target)),
                (tr("cve.dialog.port"), f"{finding.target.port}: {service}"),
                (tr("summary"), finding.summary),
            ]
            notice_title = tr("cve.dialog.no_data")
            notice = tr("cve.dialog.no_data_hint")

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
                elif kind == "test_output":
                    self._on_test_output(payload)
                elif kind == "status":
                    self._set_status(payload)
                elif kind == "error":
                    self._on_error(payload)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _osi_cell(self, finding: Finding) -> str:
        layer = finding.osi_layer()
        return f"L{layer.number} {_layer_name(layer.number)}" if layer else "-"

    def _tree_values(self, finding: Finding) -> tuple[str, ...]:
        capture_info = tr("capture_bytes", size=len(finding.capture)) if finding.capture else "-"
        frames_info = str(len(finding.frames)) if finding.frames else "-"
        return (self._severity_display(finding.severity), finding.module, self._osi_cell(finding),
                str(finding.target), capture_info, frames_info, finding.summary)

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
        self._update_empty_placeholders()
        if not self._findings:
            return
        indexes = list(range(len(self._findings)))
        if self._sort_column is not None:
            column = self._sort_column
            indexes.sort(key=lambda i: _finding_key(self._findings[i], column), reverse=self._sort_reverse)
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
        if selected is not None:
            iid = self._row_iid(self._findings.index(selected))
            for tree in self._trees():
                if tree.exists(iid):
                    tree.selection_set(iid)
        self._set_status(tr("sorted_by", column=tr(_column_key(column)),
                            direction=tr("sort_reverse" if self._sort_reverse else "sort_forward")))

    def _on_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        self._mark_module(finding.module)
        self._render_rows()
        if finding.module == "cve":
            self.cve_tree.yview_moveto(1.0)
        else:
            self.tree.yview_moveto(1.0)
        self._set_status(tr("findings_count", count=len(self._findings)))
        self.activity.update_counts(len(self._findings))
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
            self.progress["value"] = value

    def _start_progress(self, determinate: bool = False) -> None:
        """Begin showing progress (indeterminate pulse or determinate ramp)."""
        if ctk is not None:
            self.progress.set(0.0)
            self.progress.start()
        else:
            self.progress.configure(mode="indeterminate")
            self.progress.start(15)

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

    def _on_progress(self, done: int, total: int, elapsed: float) -> None:
        """Progress callback from the scan worker: scanned count + ETA."""
        self._scan_done = done
        self._scan_total = total
        self._set_progress_value(done, total)
        pct = (done / total * 100) if total else 0.0
        eta = (elapsed / done * (total - done)) if done else 0.0
        eta_text = f"{eta:.1f}" if eta < 10 else f"{eta:.0f}"
        self._set_status(tr("scan_progress", done=done, total=total, pct=f"{pct:.0f}", eta=eta_text))
        self.activity.update_counts(len(self._findings), progress=(done / total) if total else None)

    def _on_done(self, count: int) -> None:
        self._scanning = False
        self._set_start_enabled(True)
        self._stop_progress()
        self.activity.stop()
        elapsed = time.monotonic() - getattr(self, "_scan_start", time.monotonic())
        self._set_status(tr("scan_done", done=self._scan_done, total=self._scan_total, elapsed=elapsed))
        self._show_help(tr("scan_finished_help", count=count))

    def _on_test_output(self, output: str) -> None:
        set_text(self.detail, output)

    def _on_error(self, message: str) -> None:
        self._scanning = False
        self._set_start_enabled(True)
        self._stop_progress()
        self.activity.stop()
        self._set_status(tr("error_prefix", message=message))
        messagebox.showerror(tr("app_title"), message)

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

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

    # ----------------------------------------------------------- IP range helper --
    def _apply_ip_range(self) -> None:
        """Turn the From/To literals into the smallest CIDR cover in Targets."""
        try:
            nets = covering_networks(self.range_from_var.get(), self.range_to_var.get())
        except ValueError:
            messagebox.showwarning(tr("app_title"), tr("range_invalid"))
            return
        self.host_var.set(",".join(nets))

    # ---------------------------------------------------------------- scan flows --
    def _start_scan(self) -> None:
        if self._scanning:
            messagebox.showinfo(tr("app_title"), tr("a_scan_is_running"))
            return

        hosts = [h.strip() for h in self.host_var.get().replace(";", ",").split(",") if h.strip()]
        ports = [p.strip() for p in self.port_var.get().replace(";", ",").split(",") if p.strip()]
        if not hosts:
            messagebox.showwarning(tr("app_title"), tr("enter_target"))
            return

        policy = self._current_policy()
        try:
            targets = parse_targets(hosts, ports or None, policy=policy)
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

        self._ctx = ScanContext(timeout=float(self.timeout_var.get()))
        self._scanning = True
        self._scan_total = len(targets) * len(modules)
        self._scan_done = 0
        self._scan_start = time.monotonic()
        self._set_start_enabled(False)
        self._start_progress(determinate=True)
        self.activity.start()
        self._set_status(tr("scan_progress", done=0, total=self._scan_total, pct=0, eta="?"))
        logger.info(
            "GUI scan starting: %d target(s), modules=%s, timeout=%.1fs, concurrency=%d",
            len(targets), [m.name for m in modules], float(self.timeout_var.get()),
            int(self.concurrency_var.get()),
        )

        threading.Thread(
            target=self._scan_worker,
            args=(targets, modules, self._ctx, int(self.concurrency_var.get())),
            daemon=True,
        ).start()

    def _open_flow(self) -> None:
        """Open the animated protocol dataflow window for the currently selected module."""
        modules = self._selected_modules()
        if not modules:
            messagebox.showwarning(tr("app_title"), tr("select_module"))
            return
        names = [m.name for m in modules]
        host = self.host_var.get().strip() or "127.0.0.1"
        port_text = self.port_var.get().strip()
        port = int(port_text) if port_text.isdigit() else None
        FlowAnimator(self, names, host=host, port=port, default_module=names[0])

    def _open_pipeline(self) -> None:
        """Open the animated analysis-pipeline + data explorer window."""
        targets: list[Target] = []
        if self._ctx:
            targets = [Target(f.target.host, f.target.port) for f in self._findings]
        else:
            hosts = [h.strip() for h in self.host_var.get().replace(";", ",").split(",") if h.strip()]
            ports = [p.strip() for p in self.port_var.get().replace(";", ",").split(",") if p.strip()]
            try:
                targets = parse_targets(hosts, ports or None)
            except ValueError:
                targets = []
        PipelineAnimator(self, targets=targets, findings=list(self._findings))

    def _open_osi(self) -> None:
        """Open the ISO/OSI model teaching window."""
        OsIModelWindow(self, findings=self._findings)

    def _scan_worker(self, targets, modules, ctx: ScanContext, concurrency: int) -> None:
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
            for finding in report.findings:
                self._queue.put(("finding", finding))
            self._queue.put(("done", len(report.findings)))
        except Exception as exc:
            logger.exception("GUI scan worker failed")
            self._queue.put(("error", str(exc)))

    def _stop(self) -> None:
        if self._ctx:
            self._ctx.cancel()
            self._set_status(tr("cancelling"))

    def _start_self_test(self) -> None:
        if self._scanning:
            messagebox.showinfo(tr("app_title"), tr("a_scan_is_running"))
            return
        self._scanning = True
        self._set_start_enabled(False)
        self._start_progress()
        self.activity.start()
        self._set_status(tr("self_test_running"))
        threading.Thread(target=self._self_test_worker, daemon=True).start()

    def _start_test_runner(self) -> None:
        if self._scanning:
            messagebox.showinfo(tr("app_title"), tr("a_scan_is_running"))
            return
        self._scanning = True
        self._set_start_enabled(False)
        self._start_progress()
        self.activity.start()
        self._set_status(tr("running_pytest"))
        threading.Thread(target=self._test_runner_worker, daemon=True).start()

    def _test_runner_worker(self) -> None:
        try:
            # Prefer an explicit project root (env override or CWD with tests/),
            # falling back to the source-tree layout next to this file.
            candidates = []
            if os.environ.get("STEGOLINOPYPY_PROJECT_ROOT"):
                candidates.append(os.environ["STEGOLINOPYPY_PROJECT_ROOT"])
            candidates.append(os.getcwd())
            candidates.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
            project_root = next((c for c in candidates if os.path.isdir(os.path.join(c, "tests"))), None)
            if project_root is None:
                self._queue.put(("error", tr("pytest_not_found")))
                return
            result = subprocess.run(  # nosec B603
                [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short"],
                cwd=project_root,
                capture_output=True,
                text=True,
            )
            output = result.stdout + result.stderr
            self._queue.put(("test_output", output))
            self._queue.put(("done", result.returncode))
        except Exception as exc:
            self._queue.put(("error", tr("test_runner_failed", error=exc)))

    def _self_test_worker(self) -> None:
        async def scenario() -> list[Finding]:
            async def handle(reader, writer):
                writer.write(b"STEGOLINOPY-SELFTEST 1.0\r\n")
                await writer.drain()
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("self-test server connection closed early", exc_info=True)

            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                targets = parse_targets(["127.0.0.1"], [str(port)])
                modules = self._selected_modules() or self._registry.all()
                runner = ScanRunner(modules, concurrency=8)
                report = await runner.run(targets, ctx=ScanContext(timeout=2.0))
                return report.findings
            finally:
                server.close()
                await server.wait_closed()

        try:
            findings = asyncio.run(scenario())
            for finding in findings:
                self._queue.put(("finding", finding))
            self._queue.put(("done", len(findings)))
            self._queue.put(("status", tr("self_test_ok", count=len(findings))))
        except Exception as exc:
            self._queue.put(("error", tr("self_test_failed", error=exc)))

    def _analyze_selected(self) -> None:
        """Analyze the currently selected finding in either results table."""
        if not any(tree.selection() for tree in self._trees()):
            messagebox.showinfo(tr("app_title"), tr("select_finding_first"))
            return
        self._on_row_double_click(None)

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

    def _clear(self) -> None:
        for tree in self._trees():
            tree.delete(*tree.get_children())
        self._findings.clear()
        for win, _finding in list(self._cve_detail_windows.values()):
            if win.winfo_exists():
                win.destroy()
        self._cve_detail_windows.clear()
        self._sort_column = None
        self._sort_reverse = False
        self._unflag_all_modules()
        set_text(self.detail, "")
        self.hexdump_view.set_data(b"")
        self.layer_tree.set_data(b"", frames=[])
        self.activity.update_counts(0, progress=0.0)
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
        unique_targets = {(f.target.host, f.target.port) for f in self._findings}
        report = ScanReport(
            targets=[Target(host, port) for host, port in sorted(unique_targets)],
            findings=self._findings,
        )
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(report.to_json())
        self._set_status(tr("exported", count=len(self._findings), path=path))

    def _on_close(self) -> None:
        if self._ctx:
            self._ctx.cancel()
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        remove_language_observer(self._on_language_changed)
        gui_theme.remove_theme_observer(self._on_theme_changed)
        self._page.destroy()
        self.destroy()

    # ------------------------------------------------------------- i18n re-render --
    def _toggle_theme(self) -> None:
        """Flip light/dark palette; the observer re-colors this window."""
        gui_theme.toggle_dark_mode()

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
        # The findings tables register severity/zebra row tags once at build
        # time; re-configure them so a dark-mode toggle re-tints the rows.
        for tree in self._trees():
            gui_theme.configure_severity_tags(tree)
            gui_theme.configure_zebra_tag(tree)
        # tk.Text detail/help panes hold palette-fixed colors; refresh them too.
        for text in (getattr(self, "detail", None), getattr(self, "help_text", None)):
            if text is not None:
                text.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED)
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
        self.start_btn.configure(text=_tool_label("start_scan"))
        if ctk is not None and hasattr(self, "_lang_box"):
            # Keep the CTk option menu in sync with the *active* language
            # (get_language), not the system locale (detect_language), so the
            # dropdown does not snap back to the OS language after a manual pick.
            self._lang_box.set(language_name(get_language()))
        self._retranslate_policy_segmented()
        self._retranslate_static_text()
        self._retranslate_tree_columns()
        self._render_rows()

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
