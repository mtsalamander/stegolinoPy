"""OSI model window: interactive 7-layer view of netprobe's protocols.

What it is for:
    A standalone teaching window: the ISO/OSI model rendered as seven
    layers, each listing the protocols/components netprobe maps onto it
    (from analysis/osi_model.py). Click a layer to highlight it and see
    its role; click an entry to see the note.

Flow:
    LayerList renders OSI_LAYERS top-down (7 -> 1); selecting a layer
    filters the entry list; entries come from LAYER_MAP. Launch with:
    python -m netprobe.gui_osi  (or the GUI's "OSI Model" button).
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from netprobe.analysis.osi_model import LAYER_MAP, OSI_LAYERS, OsiLayer


class OsIModelWindow(tk.Toplevel):
    """Interactive ISO/OSI model explorer."""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("netprobe - OSI model")
        self.geometry("760x560")
        self.minsize(620, 420)

        self._build()
        self._select_layer(OSI_LAYERS[0])

    def _build(self) -> None:
        header = ttk.Frame(self, padding=(12, 10, 12, 0))
        header.pack(fill="x")
        ttk.Label(
            header,
            text="ISO/OSI 7-layer model — click a layer to see which protocols "
                 "and netprobe components live there.",
            wraplength=700,
        ).pack(fill="x")

        body = ttk.Frame(self, padding=(12, 8))
        body.pack(fill="both", expand=True)

        # Left: layer buttons (7 -> 1, top-down like a textbook)
        layer_frame = ttk.Frame(body)
        layer_frame.pack(side="left", fill="y", padx=(0, 10))
        self._layer_buttons: dict[int, ttk.Button] = {}
        for layer in OSI_LAYERS:
            btn = ttk.Button(
                layer_frame,
                text=f"L{layer.number}  {layer.name}",
                width=22,
                command=lambda n=layer.number: self._select_layer_by_number(n),  # type: ignore[misc]
            )
            btn.pack(pady=2)
            self._layer_buttons[layer.number] = btn

        # Right: entries for the selected layer
        detail = ttk.LabelFrame(body, text="What lives here", padding=(10, 6))
        detail.pack(side="left", fill="both", expand=True)
        self._detail = tk.Text(detail, wrap="word", state="disabled", height=20)
        self._detail.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(detail, orient="vertical", command=self._detail.yview)
        self._detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")

        footer = ttk.Frame(self, padding=(12, 0, 12, 10))
        footer.pack(fill="x")
        ttk.Label(
            footer,
            text="Tip: TCP sits at layer 4 (Transport), IP/ICMP at layer 3 (Network), "
                 "Ethernet/ARP/MAC at layer 2 (Data Link), cables/radio at layer 1.",
            foreground="#666",
        ).pack(fill="x")

    def _select_layer_by_number(self, number: int) -> None:
        for layer in OSI_LAYERS:
            if layer.number == number:
                self._select_layer(layer)
                return

    def _select_layer(self, layer: OsiLayer) -> None:
        for number, btn in self._layer_buttons.items():
            btn.state(["pressed" if number == layer.number else "!pressed"])
        entries = [e for e in LAYER_MAP if e.layer == layer.number]
        self._detail.configure(state="normal")
        self._detail.delete("1.0", "end")
        self._detail.insert("1.0", f"Layer {layer.number}: {layer.name}\n{layer.role}\n\n")
        if entries:
            for entry in entries:
                self._detail.insert("end", f"  • {entry.name}\n      {entry.note}\n")
        else:
            self._detail.insert("end", "  (no netprobe components mapped to this layer)")
        self._detail.configure(state="disabled")
        self._detail.yview_moveto(0.0)


def main() -> int:
    root = tk.Tk()
    root.withdraw()
    OsIModelWindow(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
