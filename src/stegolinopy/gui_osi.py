"""OSI model window: interactive 7-layer view of stegolinopy's protocols.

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
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import tkinter as tk
from collections.abc import Sequence
from tkinter import ttk
from typing import Any

from stegolinopy import gui_theme
from stegolinopy.analysis.osi_model import LAYER_MAP, OSI_LAYERS, OsiLayer
from stegolinopy.core.models import Finding
from stegolinopy.gui_theme import apply_theme
from stegolinopy.i18n import add_language_observer, remove_language_observer, tr

ctk = gui_theme.ctk


def _layer_name(number: int) -> str:
    key = f"osi.layer.{number}.name"
    return tr(key)


def _layer_role(number: int) -> str:
    key = f"osi.layer.{number}.role"
    return tr(key)


class OsIModelWindow(tk.Toplevel):
    """Interactive ISO/OSI model explorer."""

    def __init__(self, master, findings: Sequence[Finding] | None = None) -> None:
        super().__init__(master)
        apply_theme()
        self.title(tr("osi_title"))
        self.geometry("760x560")
        self.minsize(620, 420)
        self._findings: Sequence[Finding] = findings if findings is not None else []
        self._selected: OsiLayer = OSI_LAYERS[0]

        self._build()
        self._select_layer(OSI_LAYERS[0])
        self._schedule_refresh()
        self._observer = self._on_language_changed
        add_language_observer(self._observer)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self) -> None:
        remove_language_observer(self._observer)
        self.destroy()

    def _schedule_refresh(self) -> None:
        """Re-render the detail pane while findings arrive (guarded poll)."""
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        if self._findings:
            self._render_detail(self._selected)
        self.after(500, self._schedule_refresh)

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
            btn.configure(text=tr("osi_layer_line", number=number, name=_layer_name(number)))
        self._render_detail(self._selected)

    def _build(self) -> None:
        header = ttk.Frame(self, padding=(12, 10, 12, 0))
        header.pack(fill="x")
        self._header_label = ttk.Label(
            header,
            text=tr("osi_header"),
            wraplength=700,
        )
        self._header_label.pack(fill="x")

        body = ttk.Frame(self, padding=(12, 8))
        body.pack(fill="both", expand=True)

        # Left: layer buttons (7 -> 1, top-down like a textbook)
        layer_frame = ttk.Frame(body)
        layer_frame.pack(side="left", fill="y", padx=(0, 10))
        self._layer_buttons: dict[int, Any] = {}
        for layer in OSI_LAYERS:
            text = tr("osi_layer_line", number=layer.number, name=_layer_name(layer.number))
            if ctk is not None:
                btn: Any = ctk.CTkButton(
                    layer_frame,
                    text=text,
                    width=220,
                    corner_radius=10,
                    fg_color="#e2e8f0",
                    hover_color="#cbd5e1",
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
        self._detail_frame = ttk.LabelFrame(body, text=tr("osi_what_lives_here"), padding=(10, 6))
        self._detail_frame.pack(side="left", fill="both", expand=True)
        self._detail = tk.Text(self._detail_frame, wrap="word", state="disabled", height=20)
        self._detail.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(self._detail_frame, orient="vertical", command=self._detail.yview)
        self._detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")

        footer = ttk.Frame(self, padding=(12, 0, 12, 10))
        footer.pack(fill="x")
        self._tip_label = ttk.Label(
            footer,
            text=tr("osi_tip"),
            foreground="#666",
        )
        self._tip_label.pack(fill="x")

    def _select_layer_by_number(self, number: int) -> None:
        for layer in OSI_LAYERS:
            if layer.number == number:
                self._select_layer(layer)
                return

    def _select_layer(self, layer: OsiLayer) -> None:
        self._selected = layer
        for number, btn in self._layer_buttons.items():
            if ctk is not None:
                selected = number == layer.number
                btn.configure(
                    fg_color=gui_theme.ACCENT if selected else "#e2e8f0",
                    text_color=gui_theme.ACCENT_TEXT if selected else gui_theme.TEXT,
                )
            else:
                btn.state(["pressed" if number == layer.number else "!pressed"])
        self._render_detail(layer)

    def _render_detail(self, layer: OsiLayer) -> None:
        entries = [e for e in LAYER_MAP if e.layer == layer.number]
        self._detail.configure(state="normal")
        self._detail.delete("1.0", "end")
        self._detail.insert(
            "1.0",
            tr("osi_help_layer", number=layer.number, name=_layer_name(layer.number),
              role=_layer_role(layer.number)) + "\n\n",
        )
        if entries:
            for entry in entries:
                self._detail.insert("end", f"  • {entry.name}\n      {entry.note}\n")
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
    OsIModelWindow(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
