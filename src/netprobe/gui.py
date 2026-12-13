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
HEADINGS = {
    "severity": "Severity",
    "module": "Module",
    "osi": "OSI Layer",
    "target": "Target",
    "capture": "Capture",
    "frames": "Frames",
    "summary": "Summary",
}

# One-line "what is this good for" explanations, keyed by module name.
_MODULE_HELP = {
    "portscan": "Which TCP ports are open? Maps the attack surface of a host; "
                "closed ports are as informative as open ones (host is up).",
    "banner": "What service/version answered on an open port? Identifies the "
              "software behind a port (e.g. 'SSH-2.0-OpenSSH') for fingerprinting.",
    "httpprobe": "What does the web server say? HTTP status, server header, and "
                 "redirects reveal the stack and misconfigurations.",
    "tlsprobe": "Is TLS configured correctly? Certificate chain, issuer, and "
                "cipher suites show encryption strength and trust problems.",
    "icmp": "Is the host reachable at all? Echo round-trip time measures latency "
            "and packet loss independently of any TCP service.",
    "snmp": "What hardware is behind this IP? Queries SNMP MIB-2 (sysDescr, "
            "sysName, sysObjectID) on routers/switches/APs/printers to identify the device.",
    "arpscan": "Which MAC address owns this IP? Reads the OS ARP cache to map "
            "local-link IPs to hardware addresses (with OUI vendor lookup).",
}

_PRESET_HELP = {
    "top": "The 54 most-scanned ports (SSH, HTTPS, databases, message brokers): "
           "a fast first pass that finds the services that matter.",
    "wellknown": "Ports 1-1024 are reserved by IANA for system services; scanning "
                 "them finds standard infrastructure (DNS, SMTP, RPC, etc.).",
    "all": "Ports 1-65535: the complete TCP surface. Slow — raise concurrency "
           "and timeout; useful for auditing unknown hosts or finding custom services.",
    "custom": "Type your own comma-separated list or ranges (e.g. '22,80,8000-8100') "
              "to probe exactly what you care about.",
}

_COLUMN_HELP = {
    "severity": "How concerning the finding is: info (observation), low/medium/high "
                "(increasing risk). Currently all findings are informational.",
    "module": "Which scan module produced this row — click a module checkbox to "
              "learn what that probe does.",
    "osi": "Where in the ISO/OSI 7-layer model this observation was made: "
           "L7 application (banner/HTTP/SNMP), L4 transport (open TCP ports), "
           "L3 network (ICMP), L2 data link (ARP/MAC).",
    "target": "The (host, port) this observation is about.",
    "capture": "Bytes captured from the wire for this finding, if the module recorded "
               "any; double-click to inspect them in the hexdump/layer views.",
    "frames": "Per-direction segment records (client->server / server->client) — a "
              "rough view of how much data each side sent.",
    "summary": "One-line human-readable result, e.g. the HTTP status line or banner.",
}


class App(tk.Tk):
    """Main application window."""

    def __init__(self) -> None:
        super().__init__()
        self.title("netprobe - network scanner")
        self.geometry("1000x640")
        self.minsize(760, 520)

        self._registry = default_registry()
        self._module_vars: dict[str, tk.BooleanVar] = {}
        self._findings: list[Finding] = []
        self._ctx: ScanContext | None = None
        self._scanning = False
        self._queue: queue.Queue = queue.Queue()

        self._build_ui()
        self._show_help("Welcome to netprobe. Click anything — module checkboxes, "
                        "port presets, table headers, or a findings row — and this "
                        "pane explains what it is and why it matters.")
        self.after(100, self._poll_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        with contextlib.suppress(tk.TclError):
            style.theme_use("clam")

        inputs = ttk.Frame(self, padding=(10, 10, 10, 0))
        inputs.pack(fill="x")
        inputs.columnconfigure(1, weight=3)
        inputs.columnconfigure(3, weight=2)

        ttk.Label(inputs, text="Targets:").grid(row=0, column=0, sticky="w")
        self.host_var = tk.StringVar(value="127.0.0.1")
        host_entry = ttk.Entry(inputs, textvariable=self.host_var)
        host_entry.grid(row=0, column=1, sticky="ew", padx=(6, 16))
        host_entry.bind("<Return>", lambda _e: self._start_scan())

        ttk.Label(inputs, text="Ports:").grid(row=0, column=2, sticky="w")
        self.port_var = tk.StringVar(value="22,80,443,11434")
        port_entry = ttk.Entry(inputs, textvariable=self.port_var)
        port_entry.grid(row=0, column=3, sticky="ew", padx=(6, 16))
        port_entry.bind("<Return>", lambda _e: self._start_scan())

        ttk.Label(inputs, text="Timeout (s):").grid(row=0, column=4, sticky="w")
        self.timeout_var = tk.DoubleVar(value=2.0)
        ttk.Spinbox(inputs, from_=0.1, to=60.0, increment=0.5, textvariable=self.timeout_var, width=6).grid(
            row=0, column=5, padx=(6, 16)
        )

        ttk.Label(inputs, text="Concurrency:").grid(row=0, column=6, sticky="w")
        self.concurrency_var = tk.IntVar(value=64)
        ttk.Spinbox(inputs, from_=1, to=4096, textvariable=self.concurrency_var, width=6).grid(
            row=0, column=7, padx=(6, 0)
        )

        presets = ttk.Frame(inputs)
        presets.grid(row=1, column=0, columnspan=8, sticky="w", pady=(4, 0))
        ttk.Label(presets, text="Port presets:").pack(side="left")
        ttk.Button(presets, text="Top ports", command=self._set_top_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text="Well-known (1-1024)", command=self._set_well_known_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text="All ports", command=self._set_all_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text="Custom", command=self._set_custom_ports).pack(side="left", padx=(6, 0))
        ttk.Button(presets, text="?", width=3, command=self._show_preset_help).pack(side="left", padx=(10, 0))

        policy_frame = ttk.Frame(inputs)
        policy_frame.grid(row=2, column=0, columnspan=8, sticky="w", pady=(4, 0))
        ttk.Label(policy_frame, text="Scan restriction:").pack(side="left")
        self.policy_var = tk.StringVar(value="private")
        for label, value in (("Private only", "private"), ("Public only", "public"), ("Any", "any")):
            ttk.Radiobutton(
                policy_frame, text=label, value=value, variable=self.policy_var,
                command=self._on_policy_changed,
            ).pack(side="left", padx=(8, 0))
        self.policy_info_var = tk.StringVar(value="policy: private (default)")
        ttk.Label(policy_frame, textvariable=self.policy_info_var, foreground="#b26a00").pack(side="left", padx=(12, 0))

        modules = ttk.LabelFrame(self, text="Modules (click a name to learn what it probes)", padding=(10, 6))
        modules.pack(fill="x", padx=10, pady=(8, 0))
        for i, name in enumerate(self._registry.names()):
            var = tk.BooleanVar(value=True)
            self._module_vars[name] = var
            ttk.Checkbutton(
                modules, text=name, variable=var,
                command=lambda n=name: self._show_help(_MODULE_HELP.get(n, f"module '{n}'")),  # type: ignore[misc]
            ).grid(row=0, column=i, sticky="w", padx=(0, 14))

        buttons = ttk.Frame(self, padding=(10, 8))
        buttons.pack(fill="x")
        self.start_btn = ttk.Button(buttons, text="Start Scan", command=self._start_scan)
        self.start_btn.pack(side="left")
        ttk.Button(buttons, text="Stop", command=self._stop).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Self-Test", command=self._start_self_test).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Run Tests", command=self._start_test_runner).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Flow", command=self._open_flow).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Pipeline", command=self._open_pipeline).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="OSI Model", command=self._open_osi).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Analyze", command=self._analyze_selected).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Clear", command=self._clear).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Export JSON", command=self._export).pack(side="left", padx=(8, 0))

        results = ttk.Frame(self, padding=(10, 0))
        results.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(results, columns=COLUMNS, show="headings", selectmode="browse")
        for col in COLUMNS:
            self.tree.heading(col, text=HEADINGS[col], command=lambda c=col: self._explain_column(c))  # type: ignore[misc]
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

        detail_frame = ttk.LabelFrame(self, text="Details (double-click a row)", padding=(10, 4))
        detail_frame.pack(fill="x", padx=10, pady=(8, 0))
        self.detail = tk.Text(detail_frame, height=6, wrap="word", state="disabled")
        self.detail.pack(fill="x")

        analysis_frame = ttk.LabelFrame(self, text="Protocol analysis (double-click a row with capture)", padding=(10, 4))
        analysis_frame.pack(fill="both", expand=True, padx=10, pady=(8, 0))
        analysis_frame.rowconfigure(0, weight=1)
        analysis_frame.columnconfigure(0, weight=1)

        paned = ttk.Panedwindow(analysis_frame, orient="horizontal")
        paned.grid(row=0, column=0, sticky="nsew")

        self.hexdump_view = HexdumpView(paned)
        self.layer_tree = LayerTreeView(paned)
        paned.add(self.hexdump_view, weight=1)
        paned.add(self.layer_tree, weight=1)

        help_frame = ttk.LabelFrame(self, text="What is this good for?", padding=(10, 4))
        help_frame.pack(fill="x", padx=10, pady=(8, 0))
        self.help_text = tk.Text(help_frame, height=3, wrap="word", state="disabled", bg="#fffde7")
        self.help_text.pack(fill="x")

        osi_frame = ttk.LabelFrame(self, text="Findings per OSI layer (click a layer to filter the table)", padding=(10, 4))
        osi_frame.pack(fill="x", padx=10, pady=(8, 0))
        self._osi_counts = {layer.number: 0 for layer in OSI_LAYERS}
        self._osi_buttons: dict[int, ttk.Button] = {}
        for layer in OSI_LAYERS:
            btn = ttk.Button(
                osi_frame,
                text=f"L{layer.number} {layer.name}: 0",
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
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(status_bar, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(status_bar, mode="indeterminate", length=160)
        self.progress.pack(side="right")

    def _show_help(self, text: str) -> None:
        """Swap the 'What is this good for?' pane content."""
        set_text(self.help_text, text)

    def _explain_column(self, column: str) -> None:
        """Column-header click: explain what that column means."""
        self._show_help(_COLUMN_HELP.get(column, f"column '{column}'"))

    def _show_preset_help(self) -> None:
        """'?' button: explain all four port presets at once."""
        lines = [f"{label}: {text}" for label, text in _PRESET_HELP.items()]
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
        module_help = _MODULE_HELP.get(finding.module, "custom module (no built-in explanation)")
        if finding.target.port is not None:
            port_help = describe_port(finding.target.port)
        else:
            port_help = "no port (ICMP/hostname-only target)"
        layer = finding.osi_layer()
        osi_help = f"L{layer.number} {layer.name} — {layer.role}" if layer else "unmapped (custom module)"
        self._show_help(
            f"[{finding.severity}] {finding.module} -> {finding.target}\n"
            f"Module: {module_help}\n"
            f"Port {finding.target.port}: {port_help}\n"
            f"OSI model: {osi_help}\n"
            f"Summary: {finding.summary}"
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
        return f"L{layer.number} {layer.name}" if layer else "-"

    def _on_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        layer = finding.osi_layer()
        if layer is not None:
            self._osi_counts[layer.number] += 1
            self._osi_buttons[layer.number].configure(text=f"L{layer.number} {layer.name}: {self._osi_counts[layer.number]}")
        if self._osi_filter is not None and layer is not None and layer.number != self._osi_filter:
            return
        iid = str(len(self._findings) - 1)
        capture_info = f"{len(finding.capture)} B" if finding.capture else "-"
        frames_info = str(len(finding.frames)) if finding.frames else "-"
        self.tree.insert(
            "",
            "end",
            iid=iid,
            values=(finding.severity, finding.module, self._osi_cell(finding), str(finding.target), capture_info, frames_info, finding.summary),
            tags=(finding.severity,),
        )
        self.tree.yview_moveto(1.0)
        self._set_status(f"{len(self._findings)} findings")
        self.activity.update_counts(len(self._findings))
        if finding.module in _MODULE_HELP:
            self._show_help(_MODULE_HELP[finding.module])

    def _toggle_osi_filter(self, number: int) -> None:
        """Filter the results table by OSI layer (click again to clear)."""
        if self._osi_filter == number:
            self._osi_filter = None
            self._apply_osi_filter()
            self._set_status("OSI filter cleared")
            return
        self._osi_filter = number
        self._apply_osi_filter()
        summary = summarize_layer_findings(self._findings, number)
        if summary is None:
            self._set_status(f"No findings at L{number} yet")
            self._show_help(f"Layer {number} — no findings recorded at this layer yet.")
            return
        self._set_status(f"Showing findings at L{summary.layer.number} {summary.layer.name}")
        self._show_help(self._layer_help_text(summary))

    def _layer_help_text(self, summary) -> str:
        """One-shot explanation of what was found at a given OSI layer."""
        lines = [
            f"Layer {summary.layer.number}: {summary.layer.name} — {summary.layer.role}",
            f"{summary.total} finding(s) observed at this layer so far.",
            "",
        ]
        for module, count, example in summary.by_module:
            lines.append(f"  • {module}: {count} finding(s), e.g. \"{example}\"")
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
        self._set_status(f"Done: {count} findings")
        self._show_help(
            f"Scan finished: {count} finding(s). Click a row to learn what its module "
            "probes and what its port usually carries; double-click to inspect the capture."
        )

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
        self._set_status(f"Error: {message}")
        messagebox.showerror("netprobe", message)

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _selected_modules(self):
        return [self._registry.get(name) for name, var in self._module_vars.items() if var.get()]

    def _set_top_ports(self) -> None:
        self.port_var.set(",".join(str(p) for p in _TOP_PORTS))
        self._set_status(f"Top ports preset: {len(_TOP_PORTS)} ports")
        self._show_help(_PRESET_HELP["top"])

    def _set_well_known_ports(self) -> None:
        self.port_var.set("1-1024")
        self._set_status("Well-known ports preset: 1-1024")
        self._show_help(_PRESET_HELP["wellknown"])

    def _set_all_ports(self) -> None:
        self.port_var.set("1-65535")
        self._set_status("All ports preset: 1-65535 (slow; use high concurrency)")
        self._show_help(_PRESET_HELP["all"])

    def _set_custom_ports(self) -> None:
        self.port_var.set("")
        self._set_status("Custom ports: enter comma-separated list or range")
        self._show_help(_PRESET_HELP["custom"])

    def _on_policy_changed(self) -> None:
        """Radio button changed: refresh the policy info label + help pane."""
        mode = self.policy_var.get()
        if mode == "private":
            text = ("Private-only mode (default): only private/reserved ranges "
                    "(RFC 1918, loopback, link-local, CGNAT, ::1, fe80::/10, fc00::/7) "
                    "may be scanned. Public IPs are blocked.")
        elif mode == "public":
            text = ("Public-only mode: only globally routable (public) IPs may be "
                    "scanned; private ranges are blocked. You will be asked to "
                    "confirm before each scan.")
        else:
            text = ("Any mode: all ranges allowed — including public IPs. You will "
                    "be asked to confirm before each scan that touches a public IP.")
        self.policy_info_var.set(f"policy: {mode}")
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
            shown += f", ... ({len(public_hosts)} total)"
        return messagebox.askyesno(
            "netprobe - confirm scan",
            "You are about to scan addresses that are NOT private/reserved:\n\n"
            f"  {shown}\n\n"
            "Scanning public addresses may be illegal or unwanted on networks you "
            "do not own. Only continue if you have explicit authorization.\n\n"
            "Proceed?",
            icon="warning",
            default=messagebox.NO,
        )

    def _start_scan(self) -> None:
        if self._scanning:
            messagebox.showinfo("netprobe", "A scan is already running")
            return

        hosts = [h.strip() for h in self.host_var.get().replace(";", ",").split(",") if h.strip()]
        ports = [p.strip() for p in self.port_var.get().replace(";", ",").split(",") if p.strip()]
        if not hosts:
            messagebox.showwarning("netprobe", "Enter at least one target")
            return

        policy = self._current_policy()
        try:
            targets = parse_targets(hosts, ports or None, policy=policy)
        except ScanPolicyError as exc:
            messagebox.showerror("netprobe - restricted target", str(exc))
            self._show_help(
                f"Blocked by scan restriction policy ({policy.describe()}):\n{exc}\n"
                "Switch the restriction mode (Private only / Public only / Any) "
                "or remove the disallowed target."
            )
            return
        except ValueError as exc:
            messagebox.showerror("netprobe", str(exc))
            return
        if not targets:
            messagebox.showwarning("netprobe", "No targets parsed from input")
            return

        modules = self._selected_modules()
        if not modules:
            messagebox.showwarning("netprobe", "Select at least one module")
            return

        if not self._confirm_public_scan(targets):
            self._set_status("Scan cancelled by user (public-IP confirmation declined)")
            self._show_help("Scan cancelled: you declined to scan public addresses.")
            return

        self._ctx = ScanContext(timeout=float(self.timeout_var.get()))
        self._scanning = True
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self.activity.start()
        self._set_status(f"Scanning {len(targets)} targets with {len(modules)} modules...")

        threading.Thread(
            target=self._scan_worker,
            args=(targets, modules, self._ctx, int(self.concurrency_var.get())),
            daemon=True,
        ).start()

    def _open_flow(self) -> None:
        """Open the animated protocol dataflow window for the currently selected module."""
        modules = self._selected_modules()
        if not modules:
            messagebox.showwarning("netprobe", "Select at least one module")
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
        OsIModelWindow(self)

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
            self._set_status("Cancelling...")

    def _start_self_test(self) -> None:
        if self._scanning:
            messagebox.showinfo("netprobe", "A scan is already running")
            return
        self._scanning = True
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self.activity.start()
        self._set_status("Self-test running...")
        threading.Thread(target=self._self_test_worker, daemon=True).start()

    def _start_test_runner(self) -> None:
        if self._scanning:
            messagebox.showinfo("netprobe", "A scan is already running")
            return
        self._scanning = True
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self.activity.start()
        self._set_status("Running pytest...")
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
                self._queue.put(("error", "Could not locate the tests/ directory for the pytest runner"))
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
            self._queue.put(("error", f"Test runner failed: {exc}"))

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
            self._set_status(f"Self-test OK: {len(findings)} findings against local server")
        except Exception as exc:
            self._queue.put(("error", f"Self-test failed: {exc}"))

    def _analyze_selected(self) -> None:
        """Analyze the currently selected finding in the results table."""
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("netprobe", "Select a finding first")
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
            layer = next(layer for layer in OSI_LAYERS if layer.number == number)
            self._osi_buttons[number].configure(text=f"L{layer.number} {layer.name}: 0")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.configure(state="disabled")
        self.hexdump_view.set_data(b"")
        self.layer_tree.set_data(b"", frames=[])
        self.activity.update_counts(0, progress=0.0)
        self._set_status("Cleared")
        self._show_help("Cleared all findings. Run a scan or click a module checkbox to learn more.")

    def _export(self) -> None:
        if not self._findings:
            messagebox.showinfo("netprobe", "Nothing to export")
            return
        path = filedialog.asksaveasfilename(
            title="Export findings",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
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
        self._set_status(f"Exported {len(self._findings)} findings to {path}")

    def _on_close(self) -> None:
        if self._ctx:
            self._ctx.cancel()
        self.destroy()


def main() -> int:
    App().mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
