"""Animated analysis-pipeline visualization + comprehensive data explorer.

What it is for:
    Two linked views in one window:
      1. PipelineAnimator — animates the full analysis pipeline as tokens
         travelling through stages (Targets -> Engine -> Modules -> Capture
         -> Parser -> Findings -> GUI), with per-stage detail logging.
      2. DataExplorer — for the selected finding, shows everything
         retrievable: capture stats, hexdump, the application-layer tree
         (TLS/HTTP/SSH/raw), the packet-level framing (IPv4/TCP/UDP/ICMP),
         the TCP frame summary, the Finding's JSON, and the Finding metadata
         (module/target/severity/summary).

Flow:
    - gui.py "Pipeline" button opens PipelineAnimator with the current
      targets/findings.
    - The finding selector (combobox at the top of the explorer) switches
      between findings; the packet view and JSON update accordingly.
    - Playback controls come from gui_common.TransportControls.
    - python -m netprobe.gui_analysis runs it standalone with demo data.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
import tkinter as tk
from tkinter import ttk

from netprobe.analysis.packets import parse_packets
from netprobe.analysis.views import HexdumpView, LayerTreeView
from netprobe.core.models import Finding, Target
from netprobe.gui_common import TransportControls, append_log, set_text

STAGES = [
    ("targets", "Targets", "#1565c0"),
    ("engine", "Engine", "#2e7d32"),
    ("modules", "Modules", "#e65100"),
    ("capture", "Capture", "#6a1b9a"),
    ("parser", "Parser", "#00838f"),
    ("findings", "Findings", "#b26a00"),
    ("gui", "GUI", "#546e7a"),
]

_STAGE_DESC = {
    "targets": "parse_targets() -> (host, port) pairs from user input",
    "engine": "ScanRunner: one asyncio task per (module, target), semaphore-bounded concurrency, per-target timeout via wait_for",
    "modules": "module.run(target, ctx): probe the wire — TCP connect, HEAD request, TLS handshake, ICMP echo",
    "capture": "WireCapture tee proxy: records both directions into a 1 MiB buffer + per-frame (direction, size) records",
    "parser": "parse_bytes()/parse_frames()/parse_packets() -> Layer trees (app content + wire framing)",
    "findings": "Finding(module, target, severity, summary, data, capture, frames)",
    "gui": "Treeview rows + HexdumpView / LayerTreeView / packet framing view",
}


def _stage_tokens(stage: str, findings: list[Finding], targets: list[Target]) -> str:
    """Human-readable per-stage token description for the log."""
    if stage == "targets":
        return f"{len(targets)} targets: {', '.join(str(t) for t in targets[:4]) or '(none)'}"
    if stage == "engine":
        return f"scheduling {len(findings)} finding(s) with bounded concurrency"
    if stage == "modules":
        mods = sorted({f.module for f in findings}) or ["(none)"]
        return f"modules: {', '.join(mods)}"
    if stage == "capture":
        total = sum(len(f.capture or b"") for f in findings)
        frames = sum(len(f.frames) for f in findings)
        return f"{total} B captured, {frames} segment frame record(s)"
    if stage == "parser":
        kinds = sorted({f.module for f in findings}) or ["(none)"]
        return f"parsing: {', '.join(kinds)} -> Layer trees"
    if stage == "findings":
        sev = sorted({f.severity for f in findings}) or []
        return f"{len(findings)} finding(s): severities {', '.join(sev) or '(none)'}"
    if stage == "gui":
        return "rendering rows, hexdump, layer trees, packet framing"
    return ""

class PipelineAnimator(tk.Toplevel):
    """Toplevel window animating the analysis pipeline as a token flow."""

    def __init__(self, master, targets: list[Target] | None = None,
                 findings: list[Finding] | None = None):
        super().__init__(master)
        self.title("netprobe - analysis pipeline")
        self.geometry("1020x760")
        self.minsize(860, 600)

        self._targets = targets or []
        self._findings = findings or []
        self._playing = False
        self._stage_i = 0
        self._tick_ms = 30

        self._build()
        self._reset_pipeline()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ UI --
    def _build(self) -> None:
        controls = ttk.Frame(self, padding=(10, 8))
        controls.pack(fill="x")

        self._transport = TransportControls(
            controls,
            on_toggle=self._toggle_play,
            on_step=self._step_once,
            on_reset=self._reset_pipeline,
        )
        self._transport.pack(side="left")

        canvas_frame = ttk.Frame(self, padding=(10, 0))
        canvas_frame.pack(fill="x")
        self._canvas = tk.Canvas(
            canvas_frame, width=940, height=170, bg="#fafafa", highlightthickness=0
        )
        self._canvas.pack(fill="x")

        self._explorer = DataExplorer(self, findings=self._findings, targets=self._targets)
        self._explorer.pack(fill="both", expand=True, padx=10, pady=(6, 6))

    # ------------------------------------------------------------- pipeline --
    def _reset_pipeline(self) -> None:
        self._playing = False
        self._transport.set_playing(False)
        self._stage_i = 0
        self._canvas.delete("all")
        self._draw_stages(active=-1)
        self._transport.set_status(
            f"{len(self._targets)} targets queued; press Play to animate the pipeline"
        )
        self._explorer.set_finding(self._findings[0] if self._findings else None)

    def _draw_stages(self, active: int) -> None:
        canvas = self._canvas
        canvas.delete("all")
        w = max(canvas.winfo_width(), 600)
        h = max(canvas.winfo_height(), 140)
        n = len(STAGES)
        box_w = 96
        box_h = 40
        gap = max(18, (w - 40 - n * box_w) / max(1, n - 1))
        y = h // 2

        for i, (_key, label, color) in enumerate(STAGES):
            x0 = 20 + i * (box_w + gap)
            x1 = x0 + box_w
            is_active = i == active
            canvas.create_rectangle(
                x0, y - box_h // 2, x1, y + box_h // 2,
                fill=color if is_active else "#eceff1",
                outline=color if is_active else "#90a4ae",
                width=2 if is_active else 1,
            )
            canvas.create_text(
                (x0 + x1) // 2, y, text=label,
                fill="white" if is_active else "#37474f",
                font=("TkDefaultFont", 10, "bold"),
            )
            if i < n - 1:
                canvas.create_line(
                    x1, y, x0 + box_w + gap - 6, y,
                    fill="#78909c", arrow="last", width=1,
                )

    def _toggle_play(self) -> None:
        if self._playing:
            self._playing = False
            self._transport.set_playing(False)
            self._transport.set_status("Paused")
            return
        if self._stage_i >= len(STAGES):
            self._reset_pipeline()
        self._playing = True
        self._transport.set_playing(True)
        self._advance()

    def _step_once(self) -> None:
        if self._playing:
            return
        if self._stage_i >= len(STAGES):
            self._reset_pipeline()
            return
        self._playing = True
        self._transport.set_playing(True)
        self._advance()
        self._playing = False
        self._transport.set_playing(False)

    def _advance(self) -> None:
        if not self._playing:
            return
        if self._stage_i >= len(STAGES):
            self._playing = False
            self._transport.set_playing(False)
            self._transport.set_status("Pipeline complete")
            return
        key, label, _color = STAGES[self._stage_i]
        self._stage_i += 1
        self._draw_stages(active=self._stage_i - 1)
        self._log_stage(key, label)
        self._transport.set_status(f"{self._stage_i}/{len(STAGES)}: {label}")
        if self._stage_i >= len(STAGES):
            self._playing = False
        else:
            self.after(max(120, int(700 / self._transport.speed)), self._advance)

    def _log_stage(self, key: str, label: str) -> None:
        detail = _stage_tokens(key, self._findings, self._targets)
        self._explorer.log(f"[{label}] {_STAGE_DESC[key]}")
        if detail:
            self._explorer.log(f"    -> {detail}")

    def _on_close(self) -> None:
        self._playing = False
        self.destroy()


class DataExplorer(tk.Frame):
    """Comprehensive finding detail: stats, hexdump, app tree, packet framing, JSON."""

    def __init__(self, master, findings: list[Finding] | None = None,
                 targets: list[Target] | None = None, height: int = 10):
        super().__init__(master)
        self._findings = findings or []
        self._targets = targets or []
        self._finding: Finding | None = None

        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 4))

        ttk.Label(top, text="Finding:").pack(side="left")
        self._finding_var = tk.StringVar()
        self._finding_combo = ttk.Combobox(
            top, textvariable=self._finding_var, state="readonly", width=60
        )
        labels = [self._finding_label(f) for f in self._findings]
        self._finding_combo["values"] = labels or ["(no findings)"]
        if labels:
            self._finding_combo.current(0)
        self._finding_combo.pack(side="left", padx=(6, 0), fill="x", expand=True)
        self._finding_combo.bind("<<ComboboxSelected>>", self._on_finding_selected)

        paned = ttk.Panedwindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True)

        left = ttk.Frame(paned)
        self._stats = tk.Text(
            left, font=("Menlo", 11), height=height, wrap="none", state="disabled", bg="#f5f5f5"
        )
        stats_scroll = ttk.Scrollbar(left, orient="vertical", command=self._stats.yview)
        self._stats.configure(yscrollcommand=stats_scroll.set)
        self._stats.pack(side="left", fill="both", expand=True)
        stats_scroll.pack(side="right", fill="y")
        paned.add(left, weight=1)

        self._hexdump_view = HexdumpView(paned)
        paned.add(self._hexdump_view, weight=1)

        self._tree_view = LayerTreeView(paned, heading="Layer / Field")
        paned.add(self._tree_view, weight=1)

        self._packet_view = LayerTreeView(paned, heading="Packet / Field")
        paned.add(self._packet_view, weight=1)

        json_frame = ttk.Frame(paned)
        self._json = tk.Text(
            json_frame, font=("Menlo", 11), height=height, wrap="none",
            state="disabled", bg="#f5f5f5",
        )
        json_scroll = ttk.Scrollbar(json_frame, orient="vertical", command=self._json.yview)
        self._json.configure(yscrollcommand=json_scroll.set)
        self._json.pack(side="left", fill="both", expand=True)
        json_scroll.pack(side="right", fill="y")
        paned.add(json_frame, weight=1)

        self.set_finding(self._findings[0] if self._findings else None)

    # -------------------------------------------------------------- findings --
    def _finding_label(self, finding: Finding) -> str:
        cap = len(finding.capture) if finding.capture else 0
        frames = len(finding.frames)
        return (
            f"{finding.module} -> {finding.target} "
            f"[{finding.severity}] cap:{cap}B frames:{frames}"
        )

    def _on_finding_selected(self, _event) -> None:
        idx = self._finding_combo.current()
        if 0 <= idx < len(self._findings):
            self.set_finding(self._findings[idx])

    def set_finding(self, finding: Finding | None) -> None:
        """Render everything retrievable for one finding."""
        self._finding = finding
        if finding is None:
            set_text(self._stats, "(no findings yet — run a scan first)")
            self._hexdump_view.set_data(b"")
            set_text(self._json, "(no finding)")
            self._tree_view.set_data(b"")
            self._packet_view.set_data(b"")
            return

        self._render_stats(finding)
        self._render_hexdump(finding)
        self._render_app_tree(finding)
        self._render_packet_tree(finding)
        set_text(self._json, json.dumps(finding.to_json(), indent=2, default=str))

    # ---------------------------------------------------------------- renders --
    def _render_stats(self, finding: Finding) -> None:
        data = finding.capture or b""
        lines = [
            f"module:    {finding.module}",
            f"target:    {finding.target}",
            f"severity:  {finding.severity}",
            f"summary:   {finding.summary}",
            f"capture:   {len(data)} bytes" + (" (none)" if not data else ""),
            f"frames:    {len(finding.frames)} segment record(s)",
        ]
        if data:
            c2s = sum(size for d, size in finding.frames if d == "c2s")
            s2c = sum(size for d, size in finding.frames if d == "s2c")
            lines.append(f"c2s:       {c2s} B")
            lines.append(f"s2c:       {s2c} B")
        if finding.data:
            lines.append("data fields:")
            for key, value in finding.data.items():
                lines.append(f"  {key}: {value}")
        set_text(self._stats, "\n".join(lines))

    def _render_hexdump(self, finding: Finding) -> None:
        self._hexdump_view.set_data(finding.capture or b"")

    def _render_app_tree(self, finding: Finding) -> None:
        self._tree_view.set_data(finding.capture or b"", frames=finding.frames)

    def _render_packet_tree(self, finding: Finding) -> None:
        data = finding.capture or b""
        packets = parse_packets(data)
        self._packet_view.set_data(b"")
        if packets:
            self._packet_view.insert_layers(packets)

    def log(self, message: str) -> None:
        append_log(self._json, message)


def _demo_data() -> tuple[list[Target], list[Finding]]:
    """Synthetic targets/findings for standalone launch."""
    targets = [Target("example.com", 443), Target("127.0.0.1", 80)]
    capture = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 1256\r\n"
        b"\r\n"
    )
    findings = [
        Finding(
            module="httpprobe",
            target=targets[1],
            severity="info",
            summary="HTTP/1.1 200 OK",
            data={"status_line": "HTTP/1.1 200 OK", "headers": ["Server: nginx"]},
            capture=capture,
            frames=[("c2s", 60), ("s2c", 120)],
        ),
    ]
    return targets, findings


def main() -> int:
    root = tk.Tk()
    root.withdraw()
    targets, findings = _demo_data()
    app = PipelineAnimator(root, targets=targets, findings=findings)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
