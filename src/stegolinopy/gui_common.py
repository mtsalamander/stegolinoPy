"""Shared GUI building blocks for the stegolinopy Tk front ends.
Last updated: 2026-12-27 17:56

What it is for:
    DRY helpers used by gui.py, gui_flow.py and gui_analysis.py:
      - TransportControls: play/pause/step/reset buttons + speed scale +
        status label, the same control strip in both animators.
      - set_text(): swap a tk.Text widget's content safely.
      - append_log(): append a line to a scrolled, read-only tk.Text log.
      - ScanActivityCanvas: an always-on-canvas "scan in progress" animation
        with a galloping stegosaurus, progress bar, and finding counter.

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
from tkinter import ttk
from typing import Any

from stegolinopy import gui_mascot, gui_theme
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
    """Animated "scan in progress" strip: galloping stegosaurus + progress.

    Pure Tk; the owner just calls start()/stop() around a scan and
    update_counts() when findings arrive. The animation is the 4-frame
    pixel-art gallop cycle from gui_mascot (legs alternate planted/gathered,
    tail wags) while a scan runs.
    """

    def __init__(self, master, height: int = 120, **kwargs):
        super().__init__(master, height=height, bg=gui_theme.CANVAS_BG, highlightthickness=0, **kwargs)
        self._active = False
        self._frame = 0
        self._phase = 0
        self._findings = 0
        self._progress = 0.0
        self.bind("<Configure>", lambda _e: self._redraw())

    # ------------------------------------------------------------- lifecycle --
    def start(self) -> None:
        """Begin the gallop animation."""
        if self._active:
            return
        self._active = True
        self._frame = 0
        self._phase = 0
        self._pump()

    def stop(self) -> None:
        """Stop the animation and show the final state."""
        self._active = False
        self._redraw()

    def update_counts(self, findings: int, progress: float | None = None) -> None:
        """Refresh the finding counter / progress fraction (0..1 or None)."""
        self._findings = findings
        if progress is not None:
            self._progress = progress
        if self._active:
            self._redraw()

    # -------------------------------------------------------------- drawing --
    def _pump(self) -> None:
        """Animation tick: rotate frames, redraw, reschedule."""
        if not self._active:
            return
        self._frame = (self._frame + 1) % gui_mascot.frame_count()
        self._phase = (self._phase + 1) % 60
        self._redraw()
        self.after(140, self._pump)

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
            # the stegosaurus introduces itself while it gallops
            self.create_text(
                16 + dino_w * scale + 24, h // 2 + bob, text=tr("stego_intro"),
                anchor="w", fill="#ffe082", font=("TkDefaultFont", 9, "italic"),
                justify="left",
            )
            # little "notes" flying off while it gallops
            notes = ["~", "*", "~"]
            note_char = notes[self._phase // 20 % len(notes)]
            self.create_text(
                16 + dino_w * scale // 2, 18 - bob, text=note_char,
                fill="#ffe082", font=("TkDefaultFont", 12, "bold"),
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
