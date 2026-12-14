"""Tkinter GUI: scan orchestration, results table, byte-level analysis pane.

What it is for:
    The desktop front end: pick targets/ports/modules, run scans or the
    self-test, inspect findings, and analyze captured bytes (hexdump +
    layer tree). Launch with: python -m netprobe.gui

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
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from netprobe.analysis import OSI_LAYERS, summarize_layer_findings
from netprobe.analysis.views import HexdumpView, LayerTreeView
from netprobe.core.models import Finding, ScanContext, ScanReport, Target
from netprobe.engine import RestrictionPolicy, ScanPolicyError, is_private, parse_targets
from netprobe.engine.runner import ScanRunner
from netprobe.gui_analysis import PipelineAnimator
from netprobe.gui_common import ScanActivityCanvas, set_text
from netprobe.gui_flow import FlowAnimator
from netprobe.gui_osi import OsIModelWindow
from netprobe.i18n import (
    add_language_observer,
    available_languages,
    detect_language,
    language_name,
    remove_language_observer,
    set_language,
    tr,
)
from netprobe.modules import default_registry
from netprobe.services import TOP_PORTS as _TOP_PORTS
from netprobe.services import describe_port

logger = logging.getLogger(__name__)

SEVERITY_COLORS = {
    "info": "#2e7d32",
    "low": "#b26a00",
    "medium": "#e65100",
    "high": "#c62828",
}

COLUMNS = ("severity", "module", "osi", "target", "capture", "frames", "summary")

# One-line "what is this good for" explanations, keyed by module name.
_MODULE_HELP_KEYS = {
    "portscan": "help.portscan",
    "banner": "help.banner",
    "httpprobe": "help.httpprobe",
    "tlsprobe": "help.tlsprobe",
    "icmp": "help.icmp",
    "snmp": "help.snmp",
    "arpscan": "help.arpscan",
}

_PRESET_HELP_KEYS = {
    "top": "preset_top",
    "wellknown": "preset_wellknown",
    "all": "preset_all",
    "custom": "preset_custom",
}

_COLUMN_HELP_KEYS = {
    "severity": "explain.severity",
    "module": "explain.module",
    "osi": "explain.osi",
    "target": "explain.target",
    "capture": "explain.capture",
    "frames": "explain.frames",
    "summary": "explain.summary",
}

_COLUMN_TITLE_KEYS = {
    "severity": "severity",
    "module": "module",
    "osi": "osi_layer_col",
    "target": "target",
    "capture": "capture",
    "frames": "frames",
    "summary": "summary",
}


def _module_help(name: str) -> str:
    key = _MODULE_HELP_KEYS.get(name)
    return tr(key) if key else tr("help.custom")


def _column_help(name: str) -> str:
    key = _COLUMN_HELP_KEYS.get(name)
    return tr(key) if key else name


def _column_key(name: str) -> str:
    return _COLUMN_TITLE_KEYS.get(name, name)


def _preset_help(name: str) -> str:
    return tr(_PRESET_HELP_KEYS[name])


def _layer_name(number: int) -> str:
    return tr(f"osi.layer.{number}.name")


class App(tk.Tk):
    """Main application window."""

    def __init__(self) -> None:
        super().__init__()
        self.title(tr("window_title"))
        self.geometry("1000x640")
        self.minsize(760, 520)

        self._registry = default_registry()
        self._module_vars: dict[str, tk.BooleanVar] = {}
        self._findings: list[Finding] = []
        self._ctx: ScanContext | None = None
        self._scanning = False
        self._queue: queue.Queue = queue.Queue()

        self._build_ui()
        self._show_help(tr("click_anything_help"))
        self.after(100, self._poll_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        add_language_observer(self._on_language_changed)

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        with contextlib.suppress(tk.TclError):
            style.theme_use("clam")

        inputs = ttk.Frame(self, padding=(10, 10, 10, 0))
        inputs.pack(fill="x")
        inputs.columnconfigure(1, weight=3)
        inputs.columnconfigure(3, weight=2)

        ttk.Label(inputs, text=tr("targets_label")).grid(row=0, column=0, sticky="w")
        self.host_var = tk.StringVar(value="127.0.0.1")
        host_entry = ttk.Entry(inputs, textvariable=self.host_var)
        host_entry.grid(row=0, column=1, sticky="ew", padx=(6, 16))
        host_entry.bind("<Return>", lambda _e: self._start_scan())

        ttk.Label(inputs, text=tr("ports_label")).grid(row=0, column=2, sticky="w")
        self.port_var = tk.StringVar(value="22,80,443,11434")
        port_entry = ttk.Entry(inputs, textvariable=self.port_var)
        port_entry.grid(row=0, column=3, sticky="ew", padx=(6, 16))
        port_entry.bind("<Return>", lambda _e: self._start_scan())

        ttk.Label(inputs, text=tr("timeout_label")).grid(row=0, column=4, sticky="w")
        self.timeout_var = tk.DoubleVar(value=2.0)
        ttk.Spinbox(inputs, from_=0.1, to=60.0, increment=0.5, textvariable=self.timeout_var, width=6).grid(
            row=0, column=5, padx=(6, 16)
        )

        ttk.Label(inputs, text=tr("concurrency_label")).grid(row=0, column=6, sticky="w")
        self.concurrency_var = tk.IntVar(value=64)
        ttk.Spinbox(inputs, from_=1, to=4096, textvariable=self.concurrency_var, width=6).grid(
            row=0, column=7, padx=(6, 0)
        )

        presets = ttk.Frame(inputs)
        presets.grid(row=1, column=0, columnspan=8, sticky="w", pady=(4, 0))
        ttk.Label(presets, text=tr("port_presets")).pack(side="left")
        ttk.Button(presets, text=tr("preset_top"), command=self._set_top_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text=tr("preset_wellknown"), command=self._set_well_known_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text=tr("preset_all"), command=self._set_all_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text=tr("preset_custom"), command=self._set_custom_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text="?", width=3, command=self._show_preset_help).pack(side="left", padx=(10, 0))

        policy_frame = ttk.Frame(inputs)
        policy_frame.grid(row=2, column=0, columnspan=8, sticky="w", pady=(4, 0))
        ttk.Label(policy_frame, text=tr("policy_label")).pack(side="left")
        self.policy_var = tk.StringVar(value="private")
        for label, value in ((tr("policy_private"), "private"), (tr("policy_public"), "public"), (tr("policy_any"), "any")):
            ttk.Radiobutton(
                policy_frame, text=label, value=value, variable=self.policy_var,
                command=self._on_policy_changed,
            ).pack(side="left", padx=(8, 0))
        self.policy_info_var = tk.StringVar(value=tr("policy_status", mode="private"))
        ttk.Label(policy_frame, textvariable=self.policy_info_var, foreground="#b26a00").pack(side="left", padx=(12, 0))

        lang_frame = ttk.Frame(inputs)
        lang_frame.grid(row=2, column=0, columnspan=8, sticky="e", pady=(4, 0))
        ttk.Label(lang_frame, text=tr("language_label")).pack(side="left")
        self._lang_var = tk.StringVar(value=detect_language())
        lang_box = ttk.Combobox(
            lang_frame,
            textvariable=self._lang_var,
            values=[language_name(code) for code in available_languages()],
            state="readonly",
            width=10,
        )
        lang_box.pack(side="left", padx=(6, 0))
        lang_box.bind("<<ComboboxSelected>>", self._on_language_selected)

        modules = ttk.LabelFrame(self, text=tr("modules_frame"), padding=(10, 6))
        modules.pack(fill="x", padx=10, pady=(8, 0))
        for i, name in enumerate(self._registry.names()):
            var = tk.BooleanVar(value=True)
            self._module_vars[name] = var
            ttk.Checkbutton(
                modules, text=name, variable=var,
                command=lambda n=name: self._show_help(_module_help(n)),  # type: ignore[misc]
            ).grid(row=0, column=i, sticky="w", padx=(0, 14))

        buttons = ttk.Frame(self, padding=(10, 8))
        buttons.pack(fill="x")
        self.start_btn = ttk.Button(buttons, text=tr("start_scan"), command=self._start_scan)
        self.start_btn.pack(side="left")
        ttk.Button(buttons, text=tr("stop"), command=self._stop).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("self_test"), command=self._start_self_test).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("run_tests"), command=self._start_test_runner).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("flow"), command=self._open_flow).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("pipeline"), command=self._open_pipeline).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("osi_model"), command=self._open_osi).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("analyze"), command=self._analyze_selected).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("clear"), command=self._clear).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text=tr("export_json"), command=self._export).pack(side="left", padx=(8, 0))
        self._static_text_map: list[tuple[ttk.Button, str]] = [
            (self.start_btn, "start_scan"),
        ]

        results = ttk.Frame(self, padding=(10, 0))
        results.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(results, columns=COLUMNS, show="headings", selectmode="browse")
        for col in COLUMNS:
            self.tree.heading(col, text=tr(_column_key(col)), command=lambda c=col: self._explain_column(c))  # type: ignore[misc]
        self.tree.column("severity", width=90, stretch=False, anchor="center")
        self.tree.column("module", width=110, stretch=False)
        self.tree.column("osi", width=130, stretch=False, anchor="center")
        self.tree.column("target", width=220)
        self.tree.column("capture", width=80, stretch=False, anchor="center")
        self.tree.column("frames", width=80, stretch=False, anchor="center")
        self.tree.column("summary", width=380)
        for severity, color in SEVERITY_COLORS.items():
            self.tree.tag_configure(severity, foreground=color)

        tree_scroll = ttk.Scrollbar(results, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        tree_scroll.grid(row=0, column=1, sticky="ns")
        results.rowconfigure(0, weight=1)
        results.columnconfigure(0, weight=1)
        self.tree.bind("<Double-1>", self._on_row_double_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_row_select)

        detail_frame = ttk.LabelFrame(self, text=tr("details_frame"), padding=(10, 4))
        detail_frame.pack(fill="x", padx=10, pady=(8, 0))
        self.detail = tk.Text(detail_frame, height=6, wrap="word", state="disabled")
        self.detail.pack(fill="x")

        analysis_frame = ttk.LabelFrame(self, text=tr("protocol_analysis"), padding=(10, 4))
        analysis_frame.pack(fill="both", expand=True, padx=10, pady=(8, 0))
        analysis_frame.rowconfigure(0, weight=1)
        analysis_frame.columnconfigure(0, weight=1)

        paned = ttk.Panedwindow(analysis_frame, orient="horizontal")
        paned.grid(row=0, column=0, sticky="nsew")

        self.hexdump_view = HexdumpView(paned)
        self.layer_tree = LayerTreeView(paned)
        paned.add(self.hexdump_view, weight=1)
        paned.add(self.layer_tree, weight=1)

        help_frame = ttk.LabelFrame(self, text=tr("what_is_this_good_for"), padding=(10, 4))
        help_frame.pack(fill="x", padx=10, pady=(8, 0))
        self.help_text = tk.Text(help_frame, height=3, wrap="word", state="disabled", bg="#fffde7")
        self.help_text.pack(fill="x")

        osi_frame = ttk.LabelFrame(self, text=tr("findings_per_osi_layer"), padding=(10, 4))
        osi_frame.pack(fill="x", padx=10, pady=(8, 0))
        self._osi_counts = {layer.number: 0 for layer in OSI_LAYERS}
        self._osi_buttons: dict[int, ttk.Button] = {}
        for layer in OSI_LAYERS:
            btn = ttk.Button(
                osi_frame,
                text=self._osi_button_text(layer.number, 0),
                width=24,
                command=lambda n=layer.number: self._toggle_osi_filter(n),  # type: ignore[misc]
            )
            btn.pack(side="left", padx=(0, 4), pady=2)
            self._osi_buttons[layer.number] = btn
        self._osi_filter: int | None = None

        self.activity = ScanActivityCanvas(self, height=96)
        self.activity.pack(fill="x", padx=10, pady=(6, 0))

        status_bar = ttk.Frame(self, padding=(10, 6))
        status_bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value=tr("ready"))
        ttk.Label(status_bar, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(status_bar, mode="indeterminate", length=160)
        self.progress.pack(side="right")

    def _show_help(self, text: str) -> None:
        """Swap the 'What is this good for?' pane content."""
        set_text(self.help_text, text)

    def _explain_column(self, column: str) -> None:
        """Column-header click: explain what that column means."""
        self._show_help(_column_help(column))

    def _show_preset_help(self) -> None:
        """'?' button: explain all four port presets at once."""
        lines = [
            tr("preset_help_line", name=name, text=_preset_help(name))
            for name in ("top", "wellknown", "all", "custom")
        ]
        self._show_help("\n".join(lines))

    def _on_row_select(self, _event) -> None:
        """Single-click a row: explain the finding (module + port meaning)."""
        selection = self.tree.selection()
        if not selection:
            return
        try:
            index = int(selection[0])
        except ValueError:
            return
        if index < 0 or index >= len(self._findings):
            return
        finding = self._findings[index]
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

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "finding":
                    self._on_finding(payload)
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

    def _osi_button_text(self, number: int, count: int) -> str:
        return tr("osi_layer_button", number=number, name=_layer_name(number), count=count)

    def _on_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        layer = finding.osi_layer()
        if layer is not None:
            self._osi_counts[layer.number] += 1
            self._osi_buttons[layer.number].configure(text=self._osi_button_text(layer.number, self._osi_counts[layer.number]))
        if self._osi_filter is not None and layer is not None and layer.number != self._osi_filter:
            return
        iid = str(len(self._findings) - 1)
        capture_info = tr("capture_bytes", size=len(finding.capture)) if finding.capture else "-"
        frames_info = str(len(finding.frames)) if finding.frames else "-"
        self.tree.insert(
            "",
            "end",
            iid=iid,
            values=(finding.severity, finding.module, self._osi_cell(finding), str(finding.target), capture_info, frames_info, finding.summary),
            tags=(finding.severity,),
        )
        self.tree.yview_moveto(1.0)
        self._set_status(tr("findings_count", count=len(self._findings)))
        self.activity.update_counts(len(self._findings))
        key = _MODULE_HELP_KEYS.get(finding.module)
        if key is not None:
            self._show_help(tr(key))

    def _toggle_osi_filter(self, number: int) -> None:
        """Filter the results table by OSI layer (click again to clear)."""
        if self._osi_filter == number:
            self._osi_filter = None
            self._apply_osi_filter()
            self._set_status(tr("osi_filter_cleared"))
            return
        self._osi_filter = number
        self._apply_osi_filter()
        summary = summarize_layer_findings(self._findings, number)
        if summary is None:
            self._set_status(tr("no_findings_at_layer", number=number))
            self._show_help(tr("osi_help_layer_empty", number=number))
            return
        self._set_status(
            tr("showing_layer", number=summary.layer.number, name=_layer_name(summary.layer.number))
        )
        self._show_help(self._layer_help_text(summary))

    def _layer_help_text(self, summary) -> str:
        """One-shot explanation of what was found at a given OSI layer."""
        lines = [
            tr(
                "osi_help_layer",
                number=summary.layer.number,
                name=_layer_name(summary.layer.number),
                role=summary.layer.role,
            ),
            tr("osi_help_layer_summary", number=summary.layer.number, name=_layer_name(summary.layer.number),
               role=summary.layer.role, count=summary.total),
            "",
        ]
        for module, count, example in summary.by_module:
            lines.append(tr("osi_help_module_line", module=module, count=count, example=example))
        return "\n".join(lines)

    def _apply_osi_filter(self) -> None:
        """Show/hide tree rows according to the active OSI layer filter."""
        for index, finding in enumerate(self._findings):
            iid = str(index)
            layer = finding.osi_layer()
            visible = self._osi_filter is None or (layer is not None and layer.number == self._osi_filter)
            if visible:
                self.tree.reattach(iid, "", "end")
            else:
                self.tree.detach(iid)

    def _on_done(self, count: int) -> None:
        self._scanning = False
        self.start_btn.state(["!disabled"])
        self.progress.stop()
        self.activity.stop()
        self._set_status(tr("findings_count", count=count))
        self._show_help(tr("scan_finished_help", count=count))

    def _on_test_output(self, output: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", output)
        self.detail.configure(state="disabled")

    def _on_error(self, message: str) -> None:
        self._scanning = False
        self.start_btn.state(["!disabled"])
        self.progress.stop()
        self.activity.stop()
        self._set_status(tr("error_prefix", message=message))
        messagebox.showerror(tr("app_title"), message)

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _selected_modules(self):
        return [self._registry.get(name) for name, var in self._module_vars.items() if var.get()]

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
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self.activity.start()
        self._set_status(tr("scanning_status", targets=len(targets), modules=len(modules)))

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
            runner = ScanRunner(modules, concurrency=concurrency)
            report = asyncio.run(runner.run(targets, ctx=ctx))
            for finding in report.findings:
                self._queue.put(("finding", finding))
            self._queue.put(("done", len(report.findings)))
        except Exception as exc:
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
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self.activity.start()
        self._set_status(tr("self_test_running"))
        threading.Thread(target=self._self_test_worker, daemon=True).start()

    def _start_test_runner(self) -> None:
        if self._scanning:
            messagebox.showinfo(tr("app_title"), tr("a_scan_is_running"))
            return
        self._scanning = True
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self.activity.start()
        self._set_status(tr("running_pytest"))
        threading.Thread(target=self._test_runner_worker, daemon=True).start()

    def _test_runner_worker(self) -> None:
        try:
            # Prefer an explicit project root (env override or CWD with tests/),
            # falling back to the source-tree layout next to this file.
            candidates = []
            if os.environ.get("NETPROBE_PROJECT_ROOT"):
                candidates.append(os.environ["NETPROBE_PROJECT_ROOT"])
            candidates.append(os.getcwd())
            candidates.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
            project_root = next((c for c in candidates if os.path.isdir(os.path.join(c, "tests"))), None)
            if project_root is None:
                self._queue.put(("error", tr("pytest_not_found")))
                return
            result = subprocess.run(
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
                writer.write(b"NETPROBE-SELFTEST 1.0\r\n")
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
            self._set_status(tr("self_test_ok", count=len(findings)))
        except Exception as exc:
            self._queue.put(("error", tr("self_test_failed", error=exc)))

    def _analyze_selected(self) -> None:
        """Analyze the currently selected finding in the results table."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo(tr("app_title"), tr("select_finding_first"))
            return
        self._on_row_double_click(None)

    def _on_row_double_click(self, _event) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        try:
            index = int(selection[0])
        except ValueError:
            return
        if index < 0 or index >= len(self._findings):
            return
        finding = self._findings[index]

        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", json.dumps(finding.to_json(), indent=2, default=str))
        self.detail.configure(state="disabled")

        if finding.capture:
            self.hexdump_view.set_data(finding.capture)
            self.layer_tree.set_data(finding.capture, frames=finding.frames)
        else:
            self.hexdump_view.set_data(b"")
            self.layer_tree.set_data(b"", frames=finding.frames)

    def _clear(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._findings.clear()
        self._osi_filter = None
        for number in self._osi_counts:
            self._osi_counts[number] = 0
            self._osi_buttons[number].configure(text=self._osi_button_text(number, 0))
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.configure(state="disabled")
        self.hexdump_view.set_data(b"")
        self.layer_tree.set_data(b"", frames=[])
        self.activity.update_counts(0, progress=0.0)
        self._set_status(tr("cleared"))
        self._show_help(tr("cleared_help"))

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
        remove_language_observer(self._on_language_changed)
        self.destroy()

    def _on_language_selected(self, _event) -> None:
        """Language dropdown changed: switch and re-render."""
        codes = available_languages()
        names = [language_name(c) for c in codes]
        index = self._lang_var.get()
        if index in names:
            set_language(codes[names.index(index)])
        elif index:
            set_language(index)

    def _on_language_changed(self) -> None:
        """Observer fired by set_language(): re-render every translated widget."""
        self.title(tr("window_title"))
        self.start_btn.configure(text=tr("start_scan"))
        self._retranslate_static_text()
        self._retranslate_osi_buttons()
        self._retranslate_tree_columns()
        self._retranslate_capture_info()
        if self._osi_filter is not None:
            self._toggle_osi_filter(self._osi_filter)

    def _retranslate_static_text(self) -> None:
        """Re-apply translated button/label text that is not variable-driven."""
        for widget, key in self._static_text_map:
            widget.configure(text=tr(key))

    def _retranslate_osi_buttons(self) -> None:
        for number, btn in self._osi_buttons.items():
            btn.configure(text=self._osi_button_text(number, self._osi_counts.get(number, 0)))

    def _retranslate_tree_columns(self) -> None:
        for col in COLUMNS:
            self.tree.heading(col, text=tr(_column_key(col)))

    def _retranslate_capture_info(self) -> None:
        for index, finding in enumerate(self._findings):
            capture_info = tr("capture_bytes", size=len(finding.capture)) if finding.capture else "-"
            frames_info = str(len(finding.frames)) if finding.frames else "-"
            values = list(self.tree.item(str(index), "values"))
            if len(values) >= len(COLUMNS):
                values[COLUMNS.index("capture")] = capture_info
                values[COLUMNS.index("frames")] = frames_info
                values[COLUMNS.index("summary")] = finding.summary
                self.tree.item(str(index), values=values)


def main() -> int:
    App().mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
