"""Animated analysis-pipeline visualization + comprehensive data explorer.
Last updated: 2026-12-28 22:10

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
    - python -m stegolinopy.gui_analysis runs it standalone with demo data.

Look:
    The stage strip is a dark "pipeline scope" in both palettes: rounded
    stage cards with a per-stage icon glyph, live token counts under each
    card, glowing pulse rings on the active stage, and animated tokens
    (glowing capsules with a comet trail) travelling along the connecting
    arrows. Stage colors come from gui_theme.STAGE_COLORS (palette-aware);
    everything else reads gui_theme globals, so the window follows the
    light/dark switch.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import json
import tkinter as tk
import tkinter.font
from tkinter import ttk
from typing import Any

from stegolinopy import gui_theme
from stegolinopy.analysis.packets import parse_packets
from stegolinopy.analysis.views import HexdumpView, LayerTreeView
from stegolinopy.core.models import Finding, Target
from stegolinopy.gui_common import TransportControls, append_log, set_text
from stegolinopy.gui_scroll import ScrollablePage
from stegolinopy.gui_theme import apply_theme
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk

STAGES = [
    ("targets", "pipeline.stage.targets"),
    ("engine", "pipeline.stage.engine"),
    ("modules", "pipeline.stage.modules"),
    ("capture", "pipeline.stage.capture"),
    ("parser", "pipeline.stage.parser"),
    ("findings", "pipeline.stage.findings"),
    ("gui", "pipeline.stage.gui"),
]

_STAGE_TOKEN_KEYS = {
    "targets": "pipeline.tokens.targets",
    "engine": "pipeline.tokens.engine",
    "modules": "pipeline.tokens.modules",
    "capture": "pipeline.tokens.capture",
    "parser": "pipeline.tokens.parser",
    "findings": "pipeline.tokens.findings",
    "gui": "pipeline.tokens.gui",
}

# Icon glyph per stage (drawn inside the stage card). Emoji render on macOS
# Tk; if the platform font lacks them the card label still reads fine.
_STAGE_ICONS = {
    "targets": "\U0001f3af",    # 🎯
    "engine": "\u2699",         # ⚙
    "modules": "\U0001f9e9",    # 🧩
    "capture": "\U0001f4e1",    # 📡
    "parser": "\U0001f9ec",     # 🧬
    "findings": "\U0001f50d",   # 🔍
    "gui": "\U0001f5a5",        # 🖥
}


def _stage_tokens(stage: str, findings: list[Finding], targets: list[Target]) -> str:
    """Human-readable per-stage token description for the log."""
    key = _STAGE_TOKEN_KEYS.get(stage)
    if not key:
        return ""
    if stage == "targets":
        hosts = ", ".join(str(t) for t in targets[:4]) or tr("none")
        return tr(key, count=len(targets), hosts=hosts)
    if stage == "engine":
        return tr(key, count=len(findings))
    if stage == "modules":
        mods = ", ".join(sorted({f.module for f in findings})) or tr("none")
        return tr(key, mods=mods)
    if stage == "capture":
        total = sum(len(f.capture or b"") for f in findings)
        frames = sum(len(f.frames) for f in findings)
        return tr(key, bytes=total, frames=frames)
    if stage == "parser":
        kinds = ", ".join(sorted({f.module for f in findings})) or tr("none")
        return tr(key, kinds=kinds)
    if stage == "findings":
        sev = ", ".join(sorted({f.severity for f in findings})) or tr("none")
        return tr(key, count=len(findings), sev=sev)
    return tr(key)


class PipelineAnimator(tk.Toplevel):
    """Toplevel window animating the analysis pipeline as a token flow."""

    def __init__(self, master, targets: list[Target] | None = None,
                  findings: list[Finding] | None = None):
        super().__init__(master)
        apply_theme()
        self.title(tr("pipeline.title"))
        # Fullscreen on first display; re-asserted after map for macOS.
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

        self._targets = targets or []
        self._findings = findings or []
        self._playing = False
        self._stage_i = 0
        self._tick_ms = 30
        # Bumped on reset/close/language-change: pending after() callbacks
        # carry the generation they were scheduled in and no-op when stale.
        self._gen = 0

        self._build()
        self._reset_pipeline()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._observer = self._on_language_changed
        add_language_observer(self._observer)
        gui_theme.add_theme_observer(self._on_theme_changed)
        # macOS sometimes maps the window smaller than requested on first
        # display; re-assert the geometry shortly after to guarantee it.
        self.after(150, self._enforce_geometry)

    def _enforce_geometry(self) -> None:
        """Re-apply the fullscreen geometry after first map (macOS quirk)."""
        if not self.winfo_exists():
            return
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

    # ------------------------------------------------------------------ UI --
    def _build(self) -> None:
        page = ScrollablePage(self)
        page.pack()
        self._page = page
        body = page.body

        controls = ttk.Frame(body, padding=(10, 6))
        controls.pack(fill="x")

        self._transport = TransportControls(
            controls,
            on_toggle=self._toggle_play,
            on_step=self._step_once,
            on_reset=self._reset_pipeline,
        )
        self._transport.pack(side="left", fill="x", expand=True)

        canvas_frame = ttk.Frame(body, padding=(10, 0))
        canvas_frame.pack(fill="x")
        self._canvas = tk.Canvas(
            canvas_frame, width=940, height=150, bg=gui_theme.CANVAS_BG, highlightthickness=0
        )
        self._canvas.pack(fill="x")

        self._explorer = DataExplorer(body, findings=self._findings, targets=self._targets)
        self._explorer.pack(fill="both", expand=True, padx=10, pady=(6, 6))
        page.bind_scrollregion()

    # ------------------------------------------------------------- pipeline --
    def _reset_pipeline(self) -> None:
        self._playing = False
        self._gen += 1
        self._transport.set_playing(False)
        self._stage_i = 0
        self._canvas.delete("all")
        self._draw_stages(active=-1)
        self._transport.set_status(tr("pipeline.targets_queued", count=len(self._targets)))
        self._explorer.set_finding(self._findings[0] if self._findings else None)

    def _draw_stages(self, active: int) -> None:
        canvas = self._canvas
        canvas.delete("all")
        w = max(canvas.winfo_width(), 600)
        h = max(canvas.winfo_height(), 120)
        n = len(STAGES)
        labels = [tr(label_key) for _key, label_key in STAGES]
        try:
            font = tkinter.font.nametofont("TkDefaultFont")
            widths = [font.measure(text) for text in labels]
        except tkinter.TclError:
            widths = [60] * n
        box_w = max(96, max(widths) + 24)
        box_h = 44
        gap = max(18, (w - 40 - n * box_w) / max(1, n - 1))
        y = h // 2

        for i, (key, _label_key) in enumerate(STAGES):
            color = gui_theme.STAGE_COLORS.get(key, gui_theme.TEXT_MUTED)
            x0 = 20 + i * (box_w + gap)
            x1 = x0 + box_w
            is_active = i == active
            # glow ring behind the active card
            if is_active:
                canvas.create_rectangle(
                    x0 - 4, y - box_h // 2 - 4, x1 + 4, y + box_h // 2 + 4,
                    outline=color, width=2, stipple="gray50",
                )
            canvas.create_rectangle(
                x0, y - box_h // 2, x1, y + box_h // 2,
                fill=color if is_active else gui_theme.CARD,
                outline=color if is_active else gui_theme.BORDER,
                width=2 if is_active else 1,
            )
            # icon glyph + stage name + live token count
            icon = _STAGE_ICONS.get(key, "")
            canvas.create_text(
                (x0 + x1) // 2, y - 8,
                text=f"{icon} {tr(_label_key)}" if icon else tr(_label_key),
                fill=gui_theme.ACCENT_TEXT if is_active else gui_theme.TEXT,
                font=("TkDefaultFont", 10, "bold"),
            )
            detail = _stage_tokens(key, self._findings, self._targets)
            if detail:
                canvas.create_text(
                    (x0 + x1) // 2, y + 12, text=detail,
                    fill=gui_theme.ACCENT_TEXT if is_active else gui_theme.TEXT_MUTED,
                    font=("TkDefaultFont", 8),
                )
            if i < n - 1:
                canvas.create_line(
                    x1, y, x0 + box_w + gap - 6, y,
                    fill=gui_theme.BORDER, arrow="last", width=2,
                )

    def _toggle_play(self) -> None:
        if self._playing:
            self._playing = False
            self._transport.set_playing(False)
            self._transport.set_status(tr("paused"))
            return
        if self._stage_i >= len(STAGES):
            self._reset_pipeline()
        self._playing = True
        self._transport.set_playing(True)
        self._advance(self._gen)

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

    def _advance(self, gen: int | None = None) -> None:
        # Stale generation: a reset/close happened mid-flight; drop the chain.
        if gen is not None and gen != self._gen:
            return
        if not self._playing:
            return
        if self._stage_i >= len(STAGES):
            self._playing = False
            self._transport.set_playing(False)
            self._transport.set_status(tr("pipeline_complete"))
            return
        key, label_key = STAGES[self._stage_i]
        self._stage_i += 1
        self._draw_stages(active=self._stage_i - 1)
        self._log_stage(key, label_key)
        self._transport.set_status(tr("pipeline.status", done=self._stage_i, total=len(STAGES), label=tr(label_key)))
        if self._stage_i >= len(STAGES):
            self._playing = False
        else:
            self.after(max(120, int(700 / self._transport.speed)),
                       lambda: self._advance(gen))

    def _log_stage(self, key: str, label_key: str) -> None:
        detail = _stage_tokens(key, self._findings, self._targets)
        if detail:
            self._explorer.log(f"[{tr(label_key)}] {detail}")
        else:
            self._explorer.log(f"[{tr(label_key)}]")

    def _on_close(self) -> None:
        self._playing = False
        self._gen += 1
        remove_language_observer(self._observer)
        gui_theme.remove_theme_observer(self._on_theme_changed)
        self._page.destroy()
        self.destroy()

    def _on_language_changed(self) -> None:
        """Language switched: _reset_pipeline() redraws in the new language."""
        try:
            alive = self.winfo_exists()
        except tk.TclError:  # interpreter already destroyed
            alive = False
        if not alive:
            return
        self._reset_pipeline()

    def _on_theme_changed(self) -> None:
        """Theme observer: repaint the stage canvas and explorer panes."""
        try:
            alive = self.winfo_exists()
        except tk.TclError:
            alive = False
        if not alive:
            return
        self._canvas.configure(bg=gui_theme.CANVAS_BG)
        self._draw_stages(active=self._stage_i - 1 if self._stage_i else -1)
        self._transport.apply_palette()
        self._explorer.apply_palette()


class DataExplorer(tk.Frame):
    """Comprehensive finding detail: stats, hexdump, app tree, packet framing, JSON."""

    def __init__(self, master, findings: list[Finding] | None = None,
                 targets: list[Target] | None = None, height: int = 10):
        super().__init__(master)
        self._findings = findings or []
        self._targets = targets or []

        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 4))

        ttk.Label(top, text=tr("finding")).pack(side="left")
        self._finding_var = tk.StringVar()
        labels = [self._finding_label(f) for f in self._findings]
        self._finding_labels = labels
        if ctk is not None:
            combo: Any = ctk.CTkOptionMenu(
                top, variable=self._finding_var, values=labels or [tr("finding_combo_none")],
                command=self._on_finding_selected, width=220, corner_radius=8,
                fg_color=gui_theme.ROW_HOVER, button_color=gui_theme.BORDER,
                button_hover_color=gui_theme.TEXT_MUTED, text_color=gui_theme.TEXT,
                dropdown_hover_color=gui_theme.ROW_HOVER,
                dropdown_text_color=gui_theme.TEXT, dynamic_resizing=False,
            )
            combo.pack(side="left", padx=(6, 0), fill="x", expand=True)
            self._finding_combo = combo
        else:
            combo = ttk.Combobox(
                top, textvariable=self._finding_var, state="readonly", width=60
            )
            combo["values"] = labels or [tr("finding_combo_none")]
            if labels:
                combo.current(0)
            combo.pack(side="left", padx=(6, 0), fill="x", expand=True)
            combo.bind("<<ComboboxSelected>>", self._on_finding_selected)
            self._finding_combo = combo
        gui_theme.add_tooltip(combo, tr("help.finding_selector"))

        paned = ttk.Panedwindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True)

        left = ttk.Frame(paned)
        self._stats = tk.Text(
            left, font=("Menlo", 11), width=18, height=height, wrap="none",
            state="disabled", bg=gui_theme.CARD, fg=gui_theme.TEXT,
        )
        stats_scroll = ttk.Scrollbar(left, orient="vertical", command=self._stats.yview)
        self._stats.configure(yscrollcommand=stats_scroll.set)
        self._stats.pack(side="left", fill="both", expand=True)
        stats_scroll.pack(side="right", fill="y")
        paned.add(left, weight=1)

        self._hexdump_view = HexdumpView(paned)
        paned.add(self._hexdump_view, weight=1)

        self._tree_view = LayerTreeView(paned, heading="layer_field")
        paned.add(self._tree_view, weight=2)

        self._packet_view = LayerTreeView(paned, heading="packet_field")
        paned.add(self._packet_view, weight=2)

        json_frame = ttk.Frame(paned)
        self._json = tk.Text(
            json_frame, font=("Menlo", 11), width=18, height=height, wrap="none",
            state="disabled", bg=gui_theme.CARD, fg=gui_theme.TEXT,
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

    def _on_finding_selected(self, _event=None) -> None:
        if ctk is not None:
            value = self._finding_combo.get()
            idx = self._finding_labels.index(value) if value in self._finding_labels else -1
        else:
            idx = self._finding_combo.current()
        if 0 <= idx < len(self._findings):
            self.set_finding(self._findings[idx])

    def set_finding(self, finding: Finding | None) -> None:
        """Render everything retrievable for one finding."""
        if finding is None:
            set_text(self._stats, tr("no_findings_yet"))
            self._hexdump_view.set_data(b"")
            set_text(self._json, tr("no_finding"))
            self._tree_view.set_data(b"")
            self._packet_view.set_data(b"")
            return

        self._render_stats(finding)
        self._render_hexdump(finding)
        self._render_app_tree(finding)
        self._render_packet_tree(finding)
        set_text(self._json, json.dumps(finding.to_json(), indent=2, default=str))

    def apply_palette(self) -> None:
        """Theme observer: repaint the plain tk panes with the new palette."""
        for pane in (self._stats, self._json):
            pane.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT)
        self._hexdump_view.apply_palette()
        if ctk is not None and getattr(self, "_finding_combo", None) is not None:
            self._finding_combo.configure(
                fg_color=gui_theme.ROW_HOVER, button_color=gui_theme.BORDER,
                button_hover_color=gui_theme.TEXT_MUTED, text_color=gui_theme.TEXT,
                dropdown_hover_color=gui_theme.ROW_HOVER,
                dropdown_text_color=gui_theme.TEXT,
            )

    # ---------------------------------------------------------------- renders --
    def _render_stats(self, finding: Finding) -> None:
        data = finding.capture or b""
        lines = [
            f"{tr('stats.module')} {finding.module}",
            f"{tr('stats.target')} {finding.target}",
            f"{tr('stats.severity')} {finding.severity}",
            f"{tr('stats.summary')} {finding.summary}",
            f"{tr('stats.capture')} {tr('stats.bytes', size=len(data))}"
            + (" " + tr("stats.bytes_none") if not data else ""),
            f"{tr('stats.frames')} {tr('stats.frame_records', count=len(finding.frames))}",
        ]
        if data:
            c2s = sum(size for d, size in finding.frames if d == "c2s")
            s2c = sum(size for d, size in finding.frames if d == "s2c")
            lines.append(tr("stats.c2s", size=c2s))
            lines.append(tr("stats.s2c", size=s2c))
        if finding.data:
            lines.append(tr("stats.data_fields"))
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
    from stegolinopy.logging_setup import setup_logging

    setup_logging()
    root = ctk.CTk() if ctk is not None else tk.Tk()
    root.withdraw()
    targets, findings = _demo_data()
    app = PipelineAnimator(root, targets=targets, findings=findings)
    # wait_window blocks until the Toplevel is destroyed; a withdrawn root's
    # mainloop() would never return on its own.
    app.wait_window(app)
    root.destroy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
