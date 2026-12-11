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
       capture; "Flow" opens gui_flow.FlowAnimator for the protocol steps.
    4. Self-Test scans a local loopback server; Run Tests shells out to
       pytest; Export JSON writes the report to disk.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import json
import queue
import threading

import os
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from netprobe.analysis import HexdumpView, LayerTreeView, analyze
from netprobe.core.models import Finding, ScanContext, ScanReport, Target
from netprobe.engine import parse_targets
from netprobe.engine.runner import ScanRunner
from netprobe.gui_flow import FlowAnimator
from netprobe.modules import default_registry

SEVERITY_COLORS = {
    "info": "#2e7d32",
    "low": "#b26a00",
    "medium": "#e65100",
    "high": "#c62828",
}

COLUMNS = ("severity", "module", "target", "capture", "frames", "summary")
HEADINGS = {
    "severity": "Severity",
    "module": "Module",
    "target": "Target",
    "capture": "Capture",
    "frames": "Frames",
    "summary": "Summary",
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
        self.after(100, self._poll_queue)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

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

        modules = ttk.LabelFrame(self, text="Modules", padding=(10, 6))
        modules.pack(fill="x", padx=10, pady=(8, 0))
        for i, name in enumerate(self._registry.names()):
            var = tk.BooleanVar(value=True)
            self._module_vars[name] = var
            ttk.Checkbutton(modules, text=name, variable=var).grid(row=0, column=i, sticky="w", padx=(0, 14))

        buttons = ttk.Frame(self, padding=(10, 8))
        buttons.pack(fill="x")
        self.start_btn = ttk.Button(buttons, text="Start Scan", command=self._start_scan)
        self.start_btn.pack(side="left")
        ttk.Button(buttons, text="Stop", command=self._stop).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Self-Test", command=self._start_self_test).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Run Tests", command=self._start_test_runner).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Flow", command=self._open_flow).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Analyze", command=self._analyze_selected).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Clear", command=self._clear).pack(side="left", padx=(8, 0))
        ttk.Button(buttons, text="Export JSON", command=self._export).pack(side="left", padx=(8, 0))

        results = ttk.Frame(self, padding=(10, 0))
        results.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(results, columns=COLUMNS, show="headings", selectmode="browse")
        for col in COLUMNS:
            self.tree.heading(col, text=HEADINGS[col])
        self.tree.column("severity", width=90, stretch=False, anchor="center")
        self.tree.column("module", width=110, stretch=False)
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

        status_bar = ttk.Frame(self, padding=(10, 6))
        status_bar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(status_bar, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(status_bar, mode="indeterminate", length=160)
        self.progress.pack(side="right")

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

    def _on_finding(self, finding: Finding) -> None:
        self._findings.append(finding)
        iid = str(len(self._findings) - 1)
        capture_info = f"{len(finding.capture)} B" if finding.capture else "-"
        frames_info = str(len(finding.frames)) if finding.frames else "-"
        self.tree.insert(
            "",
            "end",
            iid=iid,
            values=(finding.severity, finding.module, str(finding.target), capture_info, frames_info, finding.summary),
            tags=(finding.severity,),
        )
        self.tree.yview_moveto(1.0)
        self._set_status(f"{len(self._findings)} findings")

    def _on_done(self, count: int) -> None:
        self._scanning = False
        self.start_btn.state(["!disabled"])
        self.progress.stop()
        self._set_status(f"Done: {count} findings")

    def _on_test_output(self, output: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", output)
        self.detail.configure(state="disabled")

    def _on_error(self, message: str) -> None:
        self._scanning = False
        self.start_btn.state(["!disabled"])
        self.progress.stop()
        self._set_status(f"Error: {message}")
        messagebox.showerror("netprobe", message)

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _selected_modules(self):
        return [self._registry.get(name) for name, var in self._module_vars.items() if var.get()]

    def _start_scan(self) -> None:
        if self._scanning:
            messagebox.showinfo("netprobe", "A scan is already running")
            return

        hosts = [h.strip() for h in self.host_var.get().replace(";", ",").split(",") if h.strip()]
        ports = [p.strip() for p in self.port_var.get().replace(";", ",").split(",") if p.strip()]
        if not hosts:
            messagebox.showwarning("netprobe", "Enter at least one target")
            return

        try:
            targets = parse_targets(hosts, ports or None)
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

        self._ctx = ScanContext(timeout=float(self.timeout_var.get()))
        self._scanning = True
        self.start_btn.state(["disabled"])
        self.progress.start(15)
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
        self._set_status("Self-test running...")
        threading.Thread(target=self._self_test_worker, daemon=True).start()

    def _start_test_runner(self) -> None:
        if self._scanning:
            messagebox.showinfo("netprobe", "A scan is already running")
            return
        self._scanning = True
        self.start_btn.state(["disabled"])
        self.progress.start(15)
        self._set_status("Running pytest...")
        threading.Thread(target=self._test_runner_worker, daemon=True).start()

    def _test_runner_worker(self) -> None:
        try:
            project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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
                    pass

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
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.configure(state="disabled")
        self.hexdump_view.set_data(b"")
        self.layer_tree.set_data(b"", frames=[])
        self._set_status("Cleared")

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