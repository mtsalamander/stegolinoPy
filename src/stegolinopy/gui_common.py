"""Shared GUI building blocks for the stegolinopy Tk front ends.
Last updated: 2026-12-31 14:41

What it is for:
    DRY helpers used by gui.py, gui_flow.py, gui_cve.py and gui_analysis.py:
      - TransportControls: play/pause/step/reset buttons + speed scale +
        status label, the same control strip in both animators.
      - set_text(): swap a tk.Text widget's content safely.
      - append_log(): append a line to a scrolled, read-only tk.Text log.
      - ScanActivityCanvas: an always-on-canvas "scan in progress" animation
        with a galloping stegosaurus, progress bar, and finding counter.
      - HeroBanner: the gradient brand strip (main window + CVE dashboard).
      - SeverityChips: the clickable severity dashboard pills.
      - TabStrip: the flat tab bar (CTkSegmentedButton or ttk.Notebook).

Flow:
    An animator constructs a TransportControls in its control frame, points
    its callbacks (on_toggle/on_step/on_reset/on_speed) at its own methods,
    and calls controls.set_status(...) as playback progresses.
    The main window packs a ScanActivityCanvas near the status bar; it
    animates while start()/stop() are toggled around a scan.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk
from typing import Any

from stegolinopy import __version__, gui_mascot, gui_theme
from stegolinopy.i18n import tr

ctk = gui_theme.ctk


def set_text(widget: tk.Text, content: str) -> None:
    """Replace a tk.Text widget's content (re-enabling it first)."""
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", content)
    widget.configure(state="disabled")


def append_log(widget: tk.Text, message: str) -> None:
    """Append a line to a scrolled, disabled-state tk.Text log."""
    widget.configure(state="normal")
    widget.insert("end", message + "\n")
    widget.see("end")
    widget.configure(state="disabled")


class TransportControls(ttk.Frame):
    """Play/pause/step/reset buttons + speed scale + status label.

    All callbacks are optional; the animator wires them in after construction.
    """

    def __init__(self, master, on_toggle=None, on_step=None, on_reset=None,
                 on_speed=None, speed_from: float = 0.25, speed_to: float = 4.0,
                 **kwargs):
        super().__init__(master, **kwargs)
        self._speed = 1.0
        self._buttons: list[Any] = []

        self._play_btn = self._make_button(tr("play"), self._handle_toggle)
        self._play_btn.pack(side="left")
        self._make_button(tr("step"), self._handle_step, padx=(8, 0)).pack(side="left")
        self._make_button(tr("reset"), self._handle_reset, padx=(8, 0)).pack(side="left")

        ttk.Label(self, text=tr("speed")).pack(side="left", padx=(16, 4))
        self._scale = ttk.Scale(self, from_=speed_from, to=speed_to, command=self._handle_speed)
        self._scale.pack(side="left", fill="x", expand=True)

        self._status_var = tk.StringVar(value=tr("ready"))
        self._status_label = ttk.Label(self, textvariable=self._status_var)
        self._status_label.pack(side="left", padx=(12, 0))

        self._on_toggle = on_toggle
        self._on_step = on_step
        self._on_reset = on_reset
        self._on_speed = on_speed

    def _make_button(self, text: str, command, padx: int | tuple = (0, 0)) -> Any:
        """Rounded CTkButton when available, else ttk.Button."""
        if ctk is not None:
            btn: Any = ctk.CTkButton(
                self, text=text, command=command, corner_radius=8, height=26,
                fg_color=gui_theme.ROW_HOVER, hover_color=gui_theme.TEXT_MUTED,
                text_color=gui_theme.TEXT, border_width=0, width=96,
            )
            btn.pack(side="left", padx=padx)
            self._buttons.append(btn)
        else:
            btn = ttk.Button(self, text=text, command=command)
            btn.pack(side="left", padx=padx)
        return btn

    def apply_palette(self) -> None:
        """Theme observer: repaint the transport buttons (CTk bakes colors)."""
        if ctk is None:
            return
        for btn in self._buttons:
            btn.configure(
                fg_color=gui_theme.ROW_HOVER, hover_color=gui_theme.TEXT_MUTED,
                text_color=gui_theme.TEXT,
            )

    @property
    def status_var(self) -> tk.StringVar:
        return self._status_var

    @property
    def speed(self) -> float:
        return self._speed

    def set_status(self, message: str) -> None:
        self._status_var.set(message)

    def set_playing(self, playing: bool) -> None:
        self._play_btn.configure(text=tr("pause") if playing else tr("play"))

    def _handle_toggle(self) -> None:
        if self._on_toggle is not None:
            self._on_toggle()

    def _handle_step(self) -> None:
        if self._on_step is not None:
            self._on_step()

    def _handle_reset(self) -> None:
        if self._on_reset is not None:
            self._on_reset()

    def _handle_speed(self, value) -> None:
        self._speed = float(value)
        if self._on_speed is not None:
            self._on_speed(self._speed)


class ScanActivityCanvas(tk.Canvas):
    """Animated "scan in progress" strip: galloping mascot + progress.

    Pure Tk; the owner just calls start()/stop() around a scan and
    update_counts() when findings arrive. The animation is the 4-frame
    pixel-art gallop cycle from gui_mascot (legs alternate planted/gathered,
    tail wags) while a scan runs; the sprite, tempo, mood glyphs and
    self-introduction all follow the active gui_mascot personality.
    """

    def __init__(self, master, height: int = 120, **kwargs):
        super().__init__(master, height=height, bg=gui_theme.CANVAS_BG, highlightthickness=0, **kwargs)
        self._active = False
        self._frame = 0
        self._phase = 0
        self._findings = 0
        self._progress = 0.0
        #: animation ticks the mascot's high-severity exclaim stays on screen
        self._alert_ticks = 0
        #: findings count per animation tick — the sparkline's time series
        self._samples: list[int] = []
        self.bind("<Configure>", lambda _e: self._redraw())

    # ------------------------------------------------------------- lifecycle --
    def start(self) -> None:
        """Begin the gallop animation."""
        if self._active:
            return
        self._active = True
        self._frame = 0
        self._phase = 0
        self._alert_ticks = 0
        self._samples = []
        self._pump()

    def stop(self) -> None:
        """Stop the animation and show the final state."""
        self._active = False
        self._alert_ticks = 0
        self._redraw()

    def update_counts(self, findings: int, progress: float | None = None,
                      severity: str | None = None) -> None:
        """Refresh the finding counter / progress fraction (0..1 or None).

        A finding with severity "high" makes the mascot react: its exclaim
        pops above it for a few animation ticks.
        """
        self._findings = findings
        if progress is not None:
            self._progress = progress
        if severity == "high":
            self._alert_ticks = 8
        if self._active:
            self._redraw()

    # -------------------------------------------------------------- drawing --
    def _pump(self) -> None:
        """Animation tick: rotate frames, redraw, reschedule."""
        if not self._active:
            return
        self._frame = (self._frame + 1) % gui_mascot.frame_count()
        self._phase = (self._phase + 1) % 60
        if self._alert_ticks > 0:
            self._alert_ticks -= 1
        # One sparkline sample per tick; keep the most recent window only.
        self._samples.append(self._findings)
        if len(self._samples) > 120:
            self._samples = self._samples[-120:]
        self._redraw()
        self.after(gui_mascot.current().tempo_ms, self._pump)

    def _redraw(self) -> None:
        self.delete("all")
        w = max(self.winfo_width(), 400)
        h = max(self.winfo_height(), 40)
        # Scope-fixed colors: the scan-activity canvas stays dark in both
        # palettes (like the flow/pipeline/OSI scope canvases), so the
        # neon pixel-art dino always reads on the dark bg.
        scale = max(2, min(4, h // 16))
        dino_w, dino_h = gui_mascot.sprite_size()
        bob = (self._phase % 2) * scale if self._active else 0
        gui_mascot.draw(
            self, 16, (h - dino_h * scale) // 2 + bob, scale,
            frame=self._frame % gui_mascot.frame_count(),
        )
        if self._active:
            # the current mascot personality introduces itself while it gallops
            self.create_text(
                16 + dino_w * scale + 24, h // 2 + bob, text=tr(gui_mascot.current().intro_key),
                anchor="w", fill="#ffe082", font=("TkDefaultFont", 9, "italic"),
                justify="left",
            )
            # little "notes" flying off while it gallops
            notes = gui_mascot.current().notes
            note_char = notes[self._phase // 20 % len(notes)]
            self.create_text(
                16 + dino_w * scale // 2, 18 - bob, text=note_char,
                fill="#ffe082", font=("TkDefaultFont", 12, "bold"),
            )
            # the mascot's exclaim while a high-severity finding is fresh
            if self._alert_ticks > 0:
                self.create_text(
                    16 + 4 * scale, (h - dino_h * scale) // 2, text=gui_mascot.current().react,
                    anchor="s", fill="#ef5350", font=("TkDefaultFont", 11, "bold"),
                )

        # progress bar + finding counter on the right side
        bar_x0, bar_x1 = w - 220, w - 20
        bar_y = h // 2 - 10
        self.create_rectangle(bar_x0, bar_y, bar_x1, bar_y + 14, outline="#546e7a", fill="#37474f")
        if self._active:
            # indeterminate shimmer: a moving bright segment
            frac = (self._phase % 30) / 30.0
            seg = 40
            x = bar_x0 + int((bar_x1 - bar_x0 - seg) * frac)
            self.create_rectangle(x, bar_y, x + seg, bar_y + 14, fill="#4fc3f7", outline="")
        elif self._progress > 0:
            self.create_rectangle(
                bar_x0, bar_y, bar_x0 + int((bar_x1 - bar_x0) * self._progress), bar_y + 14,
                fill="#66bb6a", outline="",
            )
        self.create_text(
            (bar_x0 + bar_x1) // 2, bar_y + 7,
            text=tr("stego_findings", count=self._findings)
            + (tr("stego_scanning") if self._active else ""),
            fill="#eceff1", font=("TkDefaultFont", 9, "bold"),
        )
        # findings-over-time sparkline riding just above the progress bar
        if len(self._samples) >= 2 and max(self._samples) > 0:
            self._draw_sparkline(bar_x0, bar_y - 4, bar_x1)

    def _draw_sparkline(self, x0: int, baseline: int, x1: int) -> None:
        """Findings-count-over-time as a bright line above the progress bar.

        Samples come from the animation ticks; the tallest sample sets the
        scale, so the line always grows from the baseline as findings arrive.
        """
        samples = self._samples[-120:]
        top = max(samples)
        span = max(1, len(samples) - 1)
        height = 22
        points: list[int] = []
        for i, value in enumerate(samples):
            points.append(x0 + int((x1 - x0) * i / span))
            points.append(baseline - int(height * value / top))
        self.create_line(*points, fill="#4fc3f7", width=2)


class HeroBanner(tk.Canvas):
    """Gradient hero banner: brand title, tagline, version chip, mascot.

    A horizontal indigo->cyan gradient strip across the top of the main
    window. Every color is read from gui_theme at draw time (the owner calls
    redraw() from its theme observer), the tagline from tr("tagline") and
    the title from tr("app_title") (both refreshed on language switch), and
    the version chip from the package __version__. The silhouette mascot
    (the current gui_mascot personality) stands guard on the right edge.
    """

    def __init__(self, master, height: int = 76, **kwargs):
        super().__init__(master, height=height, highlightthickness=0, **kwargs)
        self._last_width = -1
        self.bind("<Configure>", self._on_configure)

    def _on_configure(self, event: tk.Event) -> None:
        # The height is fixed; only width changes trigger a repaint.
        if event.width != self._last_width:
            self._last_width = event.width
            self.redraw()

    def redraw(self) -> None:
        """Repaint gradient, title, tagline, version chip and mascot."""
        self.delete("all")
        w = self.winfo_width()
        h = self.winfo_height()
        if w <= 1 or h <= 1:
            return  # not mapped yet; <Configure> will fire then
        self._draw_gradient(w, h)
        self._draw_title(w, h)
        self._draw_mascot(w, h)

    def _draw_gradient(self, w: int, h: int) -> None:
        step = 8  # px per strip: smooth enough, few canvas items
        strips = max(1, (w + step - 1) // step)
        for i in range(strips):
            t = i / max(1, strips - 1)
            self.create_rectangle(
                i * step, 0, min(i * step + step, w), h,
                fill=gui_theme.mix(gui_theme.ACCENT, gui_theme.ACCENT_2, t),
                outline="",
            )

    def _draw_title(self, w: int, h: int) -> None:
        # Brand title with a soft shadow so it stays readable on the bright
        # cyan end of the gradient; tagline sits under it.
        shadow = gui_theme.mix(gui_theme.ACCENT_DARK, "#000000", 0.4)
        title_y = int(h * 0.36)
        self.create_text(17, title_y + 1, text=tr("app_title"), anchor="w",
                         fill=shadow, font=("TkDefaultFont", 18, "bold"))
        self.create_text(16, title_y, text=tr("app_title"), anchor="w",
                         fill="#ffffff", font=("TkDefaultFont", 18, "bold"))
        self.create_text(16, int(h * 0.72), text=tr("tagline"), anchor="w",
                         fill="#e0e7ff", font=gui_theme.FONT_SMALL)

    def _draw_mascot(self, w: int, h: int) -> None:
        if w < 420:
            return  # too narrow: keep the tagline readable instead
        scale = 3
        dino_w, dino_h = gui_mascot.sprite_size()
        dino_x = w - dino_w * scale - 16
        gui_mascot.draw(self, dino_x, (h - dino_h * scale) // 2, scale,
                        frame=0, palette="silhouette")
        # version chip left of the mascot
        chip_cx = dino_x - 46
        self.create_rectangle(chip_cx - 32, h // 2 - 11, chip_cx + 32, h // 2 + 11,
                              fill="#ffffff", outline="")
        self.create_text(chip_cx, h // 2, text=f"v{__version__}", anchor="center",
                         fill=gui_theme.ACCENT, font=("TkDefaultFont", 9, "bold"))


class SeverityChips(tk.Canvas):
    """Live severity dashboard: one clickable pill per severity level.

    Each pill shows the current findings count for one severity level, tinted
    with the palette's severity tint and outlined in the severity color, so
    the dashboard follows the theme like the tables do. Clicking a pill asks
    the owner to narrow the findings tables to that severity (clicking the
    active pill clears the filter again). Colors are read from gui_theme at
    draw time; the owner re-configures bg and calls redraw() from its theme
    observer.
    """

    SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high")

    def __init__(self, master, on_click: Callable[[str], None], **kwargs):
        super().__init__(master, height=30, highlightthickness=0, bg=gui_theme.BG, **kwargs)
        self._on_click = on_click
        self._counts: dict[str, int] = dict.fromkeys(self.SEVERITIES, 0)
        self.bind("<Button-1>", self._on_press)
        self.bind("<Configure>", lambda _e: self.redraw())
        # hand cursor while over a pill (tag bindings apply to future items too)
        self.tag_bind("chip", "<Enter>", lambda _e: self.configure(cursor="hand2"))
        self.tag_bind("chip", "<Leave>", lambda _e: self.configure(cursor="arrow"))

    def counts(self) -> dict[str, int]:
        """The live per-severity counts the pills display."""
        return dict(self._counts)

    def update_counts(self, counts: dict[str, int]) -> None:
        """Set the per-severity counts and repaint."""
        self._counts = {s: int(counts.get(s, 0)) for s in self.SEVERITIES}
        self.redraw()

    def _on_press(self, event: tk.Event) -> None:
        """Click on a pill: report that severity to the owner (first hit wins)."""
        for item in self.find_overlapping(event.x, event.y, event.x, event.y):
            for tag in self.gettags(item):
                if tag in self.SEVERITIES:
                    self._on_click(tag)
                    return

    def redraw(self) -> None:
        self.delete("all")
        w = self.winfo_width()
        h = max(self.winfo_height(), 20)
        if w <= 1:
            return  # not mapped yet; <Configure> will fire then
        x = 4
        for sev in self.SEVERITIES:
            color = gui_theme.SEVERITY_COLORS[sev]
            tint = gui_theme.SEVERITY_TINTS[sev]
            label = f"{sev} {self._counts[sev]}"
            chip_w = max(72, len(label) * 7 + 30)
            self.create_rectangle(x, 3, x + chip_w, h - 3, fill=tint, outline=color)
            self.create_text(x + chip_w // 2, h // 2, text=label, fill=color,
                            font=gui_theme.FONT_SMALL, tags=("chip", sev))
            x += chip_w + 8


class TabStrip:
    """Flat tab bar over a stack of content frames (the web app's nav, Tk-style).

    With customtkinter: a CTkSegmentedButton above a frame stack — the same
    segmented look, but the tabs are keyed by stable ids (the i18n keys), so
    re-labelling after a language switch is just configure(values=...). Plain
    customtkinter CTkTabview keys its tabs by their display name, which would
    force private-API surgery to re-translate. Without customtkinter: a plain
    ttk.Notebook — on aqua its tabs cannot be restyled into the flat look, but
    a notebook is the honest fallback.

    Usage:
        tabs = TabStrip(master, keys, {k: label(k) for k in keys})
        frame = tabs.frame("tab_scan")   # build content into this
        tabs.select("tab_scan")          # bring a tab to the front
        tabs.set_labels(new_labels)      # after a language switch
    """

    def __init__(self, master: tk.Misc, keys: tuple[str, ...], labels: dict[str, str]) -> None:
        self._keys = list(keys)
        self._labels = dict(labels)
        self._current = self._keys[0]
        self._frames: dict[str, ttk.Frame] = {}
        # Exactly one of the two backends exists, chosen by `ctk`; the methods
        # below guard on the same condition.
        self._seg: Any
        self._notebook: ttk.Notebook
        if ctk is not None:
            self._seg = ctk.CTkSegmentedButton(
                master,
                values=[labels[k] for k in keys],
                command=self._on_command,
                corner_radius=8,
                fg_color=gui_theme.ROW_HOVER,
                selected_color=gui_theme.ACCENT,
                selected_hover_color=gui_theme.ACCENT_DARK,
                unselected_color=gui_theme.ROW_HOVER,
                unselected_hover_color=gui_theme.BORDER,
                text_color=gui_theme.TEXT,
                font=gui_theme.FONT_BASE,
            )
            self._seg.pack(fill="x")
            stack = ttk.Frame(master)
            stack.pack(fill="both", expand=True, pady=(6, 0))
            for k in keys:
                frame = ttk.Frame(stack)
                self._frames[k] = frame
                if k == self._current:
                    frame.pack(fill="both", expand=True)
        else:
            notebook = ttk.Notebook(master)
            notebook.pack(fill="both", expand=True)
            self._notebook = notebook
            for k in keys:
                frame = ttk.Frame(notebook)
                self._frames[k] = frame
                notebook.add(frame, text=labels[k])

    def frame(self, key: str) -> ttk.Frame:
        """The content frame of tab ``key`` — build the tab's widgets into it."""
        return self._frames[key]

    def select(self, key: str) -> None:
        """Bring tab ``key`` to the front."""
        self._current = key
        if ctk is not None:
            self._seg.set(self._labels[key])
            for k, frame in self._frames.items():
                if k == key:
                    frame.pack(fill="both", expand=True)
                else:
                    frame.pack_forget()
        else:
            self._notebook.select(self._frames[key])

    def set_labels(self, labels: dict[str, str]) -> None:
        """Re-label every tab after a language switch (the keys stay stable)."""
        self._labels.update(labels)
        if ctk is not None:
            self._seg.configure(values=[self._labels[k] for k in self._keys])
            self._seg.set(self._labels[self._current])
        else:
            for i, k in enumerate(self._keys):
                self._notebook.tab(i, text=self._labels[k])

    def apply_palette(self) -> None:
        """Re-read the palette colors (CTk widgets bake them in at creation)."""
        if ctk is None:
            return
        self._seg.configure(
            fg_color=gui_theme.ROW_HOVER,
            selected_color=gui_theme.ACCENT,
            selected_hover_color=gui_theme.ACCENT_DARK,
            unselected_color=gui_theme.ROW_HOVER,
            unselected_hover_color=gui_theme.BORDER,
            text_color=gui_theme.TEXT,
        )

    def _on_command(self, value: str) -> None:
        """Segmented-button callback: map the selected label back to its key."""
        for k in self._keys:
            if self._labels[k] == value:
                self.select(k)
                return
