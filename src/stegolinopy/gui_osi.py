"""OSI model window: interactive 7-layer view of stegolinopy's protocols.
Last updated: 2026-12-29 18:55

What it is for:
    A standalone teaching window: the ISO/OSI model rendered as seven
    layers, each listing the protocols/components stegolinopy maps onto it
    (from analysis/osi_model.py). Click a layer to highlight it and see
    its role; click an entry to see the note. When findings are supplied
    (the GUI passes its live findings list), the detail pane also shows
    what the last scan run found at each layer.

Flow:
    LayerList renders OSI_LAYERS top-down (7 -> 1); selecting a layer
    filters the entry list; entries come from LAYER_MAP. Launch with:
    python -m stegolinopy.gui_osi  (or the GUI's "OSI Model" button).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import tkinter as tk
from collections.abc import Sequence
from tkinter import ttk
from typing import Any

from stegolinopy import gui_theme
from stegolinopy.analysis.osi_model import (
    LAYER_MAP,
    entry_name,
    entry_note,
    layer_name,
    layer_role,
)
from stegolinopy.core.models import OSI_LAYERS, Finding, OsiLayer
from stegolinopy.gui_scroll import ScrollablePage
from stegolinopy.gui_theme import apply_theme
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk


#: Emoji glyph per OSI layer number (7 -> 1, top-down).
_LAYER_ICON = {
    7: "\U0001f4f1",  # 📱 application: apps & protocols
    6: "\U0001f510",  # 🔐 presentation: encryption/format
    5: "\U0001f91d",  # 🤝 session: session control
    4: "\U0001f69a",  # 🚚 transport: delivery
    3: "\U0001f310",  # 🌐 network: routing
    2: "\U0001f517",  # 🔗 data link: frames
    1: "\U0001f4bf",  # 💿 physical: bits
}

#: Fill colors for the layer buttons: "idle" (no findings at this layer),
#: "has findings", "selected". Selected wins over findings; findings win
#: over idle. Idle uses the palette ROW_HOVER tint so it flips with the
#: theme; the findings fill is a fixed amber whose text color is picked
#: per theme so it stays AA-readable in both palettes.
_BUTTON_FILL_FINDINGS = "#fde68a"  # amber-200: something was found here
_BUTTON_TEXT_FINDINGS_DARK = "#422006"  # amber-950: AA-readable text on the fill


class OsIModelWindow(tk.Toplevel):
    """Interactive ISO/OSI model explorer."""

    def __init__(self, master, findings: Sequence[Finding] | None = None) -> None:
        super().__init__(master)
        apply_theme()
        self.title(tr("osi_title"))
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")
        self._findings: Sequence[Finding] = findings if findings is not None else []
        self._selected: OsiLayer = OSI_LAYERS[0]

        self._build()
        self._select_layer(OSI_LAYERS[0])
        self._schedule_refresh()
        self._observer = self._on_language_changed
        add_language_observer(self._observer)
        gui_theme.add_theme_observer(self._on_theme_changed)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        # macOS sometimes maps the window smaller than requested on first
        # display; re-assert the geometry shortly after to guarantee it.
        self.after(150, self._enforce_geometry)

    def _enforce_geometry(self) -> None:
        """Re-apply the fullscreen geometry after first map (macOS quirk)."""
        if not self.winfo_exists():
            return
        self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

    def _on_close(self) -> None:
        remove_language_observer(self._observer)
        gui_theme.remove_theme_observer(self._on_theme_changed)
        self._page.destroy()
        self.destroy()

    def _schedule_refresh(self) -> None:
        """Re-render the detail pane while findings arrive (guarded poll)."""
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        self._refresh_button_styles()
        if self._findings:
            self._render_detail(self._selected)
        self.after(500, self._schedule_refresh)

    def _refresh_button_styles(self) -> None:
        """Re-color the layer buttons to match the current findings set."""
        selected = self._selected.number
        for number, btn in self._layer_buttons.items():
            self._style_layer_button(btn, number, selected)

    def _on_language_changed(self) -> None:
        """Language switched: retitle, relabel layer buttons, re-render detail."""
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        self.title(tr("osi_title"))
        self._header_label.configure(text=tr("osi_header"))
        self._detail_frame.configure(text=tr("osi_what_lives_here"))
        self._tip_label.configure(text=tr("osi_tip"))
        for number, btn in self._layer_buttons.items():
            btn.configure(text=tr("osi_layer_line", number=number,
                                    name=f"{_LAYER_ICON.get(number, '')} {layer_name(number)}".strip()))
        self._render_detail(self._selected)

    def _on_theme_changed(self) -> None:
        """Theme observer: repaint layer buttons, tip label and detail pane."""
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        self._tip_label.configure(foreground=gui_theme.TEXT_MUTED)
        self._detail.configure(bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED,
                               insertbackground=gui_theme.TEXT_MUTED)
        self._refresh_button_styles()

    def _build(self) -> None:
        page = ScrollablePage(self)
        page.pack()
        self._page = page
        body = page.body

        header = ttk.Frame(body, padding=(12, 10, 12, 0))
        header.pack(fill="x")
        self._header_label = ttk.Label(
            header,
            text=tr("osi_header"),
            wraplength=700,
        )
        self._header_label.pack(fill="x")

        body_frame = ttk.Frame(body, padding=(12, 8))
        body_frame.pack(fill="both", expand=True)

        # Left: layer buttons (7 -> 1, top-down like a textbook)
        layer_frame = ttk.Frame(body_frame)
        layer_frame.pack(side="left", fill="y", padx=(0, 10))
        self._layer_buttons: dict[int, Any] = {}
        for layer in OSI_LAYERS:
            text = tr("osi_layer_line", number=layer.number,
                      name=f"{_LAYER_ICON.get(layer.number, '')} {layer_name(layer.number)}".strip())
            if ctk is not None:
                btn: Any = ctk.CTkButton(
                    layer_frame,
                    text=text,
                    width=220,
                    corner_radius=10,
                    fg_color=gui_theme.ROW_HOVER,
                    hover_color=gui_theme.TEXT_MUTED,
                    text_color=gui_theme.TEXT,
                    command=lambda n=layer.number: self._select_layer_by_number(n),
                )
                btn.pack(pady=2, padx=2)
            else:
                btn = ttk.Button(
                    layer_frame,
                    text=text,
                    width=22,
                    command=lambda n=layer.number: self._select_layer_by_number(n),  # type: ignore[misc]
                )
                btn.pack(pady=2)
            self._layer_buttons[layer.number] = btn

        # Right: entries for the selected layer
        self._detail_frame = ttk.LabelFrame(body_frame, text=tr("osi_what_lives_here"), padding=(10, 6))
        self._detail_frame.pack(side="left", fill="both", expand=True)
        self._detail = tk.Text(self._detail_frame, wrap="word", state="disabled", height=20,
                               bg=gui_theme.CARD, fg=gui_theme.TEXT_MUTED,
                               insertbackground=gui_theme.TEXT_MUTED)
        self._detail.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(self._detail_frame, orient="vertical", command=self._detail.yview)
        self._detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")

        footer = ttk.Frame(body, padding=(12, 0, 12, 10))
        footer.pack(fill="x")
        self._tip_label = ttk.Label(
            footer,
            text=tr("osi_tip"),
            foreground=gui_theme.TEXT_MUTED,
        )
        self._tip_label.pack(fill="x")
        page.bind_scrollregion()

    def _select_layer_by_number(self, number: int) -> None:
        for layer in OSI_LAYERS:
            if layer.number == number:
                self._select_layer(layer)
                return

    def _select_layer(self, layer: OsiLayer) -> None:
        self._selected = layer
        for number, btn in self._layer_buttons.items():
            self._style_layer_button(btn, number, layer.number)
        self._render_detail(layer)

    def _style_layer_button(self, btn: Any, number: int, selected_number: int) -> None:
        """Color one layer button: idle, findings-tinted, or selected."""
        has_findings = self._layer_finding_count(number) > 0
        if ctk is not None:
            if number == selected_number:
                fill, fg = gui_theme.ACCENT, gui_theme.ACCENT_TEXT
            elif has_findings:
                fill = _BUTTON_FILL_FINDINGS
                fg = _BUTTON_TEXT_FINDINGS_DARK if gui_theme.is_dark() else gui_theme.TEXT
            else:
                fill, fg = gui_theme.ROW_HOVER, gui_theme.TEXT
            btn.configure(fg_color=fill, text_color=fg)
        else:
            btn.state(["pressed" if number == selected_number else "!pressed"])

    def _layer_finding_count(self, number: int) -> int:
        """How many current findings were observed at one OSI layer."""
        return sum(
            1 for f in self._findings
            if (lay := f.osi_layer()) is not None and lay.number == number
        )

    def _render_detail(self, layer: OsiLayer) -> None:
        entries = [e for e in LAYER_MAP if e.layer == layer.number]
        self._detail.configure(state="normal")
        self._detail.delete("1.0", "end")
        self._detail.insert(
            "1.0",
            tr("osi_help_layer", number=layer.number, name=layer_name(layer.number),
              role=layer_role(layer.number)) + "\n\n",
        )
        if entries:
            for entry in entries:
                self._detail.insert("end", f"  • {entry_name(entry)}\n      {entry_note(entry)}\n")
        else:
            self._detail.insert("end", tr("osi_no_components"))
        self._insert_findings(layer.number)
        self._detail.configure(state="disabled")
        self._detail.yview_moveto(0.0)

    def _insert_findings(self, layer_number: int) -> None:
        """Append the last-run findings observed at one layer, if any."""
        at_layer = [f for f in self._findings if (lay := f.osi_layer()) and lay.number == layer_number]
        if not at_layer:
            return
        self._detail.insert("end", "\n" + tr("osi_window_findings_section") + "\n")
        for finding in at_layer:
            self._detail.insert(
                "end",
                tr(
                    "osi_window_finding_line",
                    severity=finding.severity,
                    module=finding.module,
                    target=finding.target,
                    summary=finding.summary,
                )
                + "\n",
            )


def main() -> int:
    from stegolinopy.logging_setup import setup_logging

    setup_logging()
    root = ctk.CTk() if ctk is not None else tk.Tk()
    root.withdraw()
    win = OsIModelWindow(root)
    # wait_window blocks until the window is destroyed; a withdrawn root's
    # mainloop() would never return on its own.
    win.wait_window(win)
    root.destroy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
