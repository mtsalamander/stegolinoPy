"""Analysis-pipeline visuals: stage strip, token animation, data explorer.
Last updated: 2026-12-31 21:40

What it is for:
    Three linked views of the analysis pipeline:
      1. PipelineStageStrip — the live per-stage token card embedded in the
         main window's Scan tab (mirrors the web client's PipelineStages):
         one chip per stage carrying its icon, name and current token counts.
      2. PipelineAnimator — the standalone animation of the full pipeline as
         tokens travelling through stages (Targets -> Engine -> Modules ->
         Capture -> Parser -> Findings -> GUI), with per-stage detail logging.
      3. DataExplorer — for the selected finding, shows everything
         retrievable: capture stats, hexdump, the application-layer tree
         (TLS/HTTP/SSH/raw), the packet-level framing (IPv4/TCP/UDP/ICMP),
         the TCP frame summary, the Finding's JSON, and the Finding metadata
         (module/target/severity/summary).

Flow:
    - gui.py embeds PipelineStageStrip in the Scan tab and feeds it the
      current targets/findings as they arrive (set_data/redraw).
    - The finding selector (combobox at the top of the explorer) switches
      between findings; the packet view and JSON update accordingly.
    - Playback controls come from gui_common.TransportControls.
    - python -m stegolinopy.gui_analysis runs the animator standalone with
      demo data (also the stegolinopy-analysis console script).

Look:
    The stage strip is a light card row of seven equal-width stage chips in
    both palettes. The animator is a dark "pipeline scope": rounded stage
    cards with a per-stage icon glyph, live token counts under each card,
    glowing pulse rings on the active stage, and animated tokens (glowing
    capsules with a comet trail) travelling along the connecting arrows.
    Stage colors come from gui_theme.STAGE_COLORS (palette-aware);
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

from stegolinopy import gui_theme, pipeline
from stegolinopy.analysis.packets import parse_packets
from stegolinopy.analysis.views import HexdumpView, LayerTreeView
from stegolinopy.core.models import Finding, Target
from stegolinopy.gui_common import TransportControls, append_log, set_text
from stegolinopy.gui_scroll import ScrollablePage
from stegolinopy.gui_theme import apply_theme
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk

# The stage tables and the token renderer live in pipeline.py so the web
# client animates the exact same stages, glyphs and text.
STAGES = pipeline.STAGES
_STAGE_ICONS = pipeline.STAGE_ICONS


def _stage_tokens(stage: str, findings: list[Finding], targets: list[Target]) -> str:
    """Human-readable per-stage token description for the log."""
    return pipeline.render_stage_token(stage, findings, targets)


class PipelineStageStrip(ttk.LabelFrame):
    """Live stage-token card for the Scan tab (the web client's PipelineStages).

    One chip per pipeline stage — icon, stage name, and the muted per-stage
    token line — plus a hint row while no scan data exists. Registers no
    observers of its own: the host App calls set_data()/redraw() when
    findings, targets, language or theme change.
    """

    def __init__(self, master) -> None:
        super().__init__(
            master, text=tr("pipeline.title"),
            style="Card.TLabelframe", padding=(10, 4, 10, 8),
        )
        self._findings: list[Finding] = []
        self._targets: list[Target] = []
        self._hint_var: tk.StringVar = tk.StringVar(value=tr("web_pipeline_needs_job"))
        self._hint = tk.Label(
            self, textvariable=self._hint_var, bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED,
            font=gui_theme.FONT_SMALL, anchor="w",
        )
        self._chip_row = tk.Frame(self, bg=gui_theme.CARD)
        self._chip_cards: list[tk.Frame] = []
        self._chip_names: list[tk.Label] = []
        self._chip_tokens: list[tk.Label] = []
        for i, (_key, _label_key) in enumerate(STAGES):
            card = tk.Frame(
                self._chip_row, bg=gui_theme.CARD, highlightthickness=1,
                highlightbackground=gui_theme.BORDER,
            )
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 4, 0), pady=4)
            name = tk.Label(
                card, bg=gui_theme.CARD, fg=gui_theme.TEXT, anchor="w",
                font=("TkDefaultFont", 10, "bold"),
            )
            name.pack(fill="x", padx=8, pady=(6, 0))
            token = tk.Label(
                card, bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED, anchor="w",
                justify="left", font=gui_theme.FONT_SMALL,
            )
            token.pack(fill="x", padx=8, pady=(0, 6))
            self._chip_cards.append(card)
            self._chip_names.append(name)
            self._chip_tokens.append(token)
            self._chip_row.columnconfigure(i, weight=1, uniform="stage")
        self._chip_row.bind("<Configure>", self._on_row_configure, add="+")
        self._render()

    def set_data(self, findings: list[Finding], targets: list[Target]) -> None:
        """Store the current scan data and redraw (called by the host App)."""
        self._findings = findings
        self._targets = targets
        self._render()

    def redraw(self) -> None:
        """Re-apply palette and language (host observers call this)."""
        self._render()

    def _on_row_configure(self, _event: object = None) -> None:
        """Keep the token lines inside their cards as the column resizes."""
        for card, token in zip(self._chip_cards, self._chip_tokens, strict=True):
            token.configure(wraplength=max(card.winfo_width() - 16, 60))

    def _render(self) -> None:
        if not self._targets and not self._findings:
            self._chip_row.pack_forget()
            self._hint_var.set(tr("web_pipeline_needs_job"))
            self._hint.pack(fill="x", pady=4)
            return
        self._hint.pack_forget()
        self._chip_row.pack(fill="x")
        for i, (key, label_key) in enumerate(STAGES):
            card, name_label, token_label = self._chip_cards[i], self._chip_names[i], self._chip_tokens[i]
            card.configure(bg=gui_theme.CARD, highlightbackground=gui_theme.BORDER)
            name_label.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT)
            token_label.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED)
            icon = _STAGE_ICONS.get(key, "")
            name_label.configure(text=f"{icon} {tr(label_key)}" if icon else tr(label_key))
            token_label.configure(text=_stage_tokens(key, self._findings, self._targets))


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
