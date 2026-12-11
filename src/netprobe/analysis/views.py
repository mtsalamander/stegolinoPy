"""Tkinter views for captured bytes: hexdump and layer tree.

What it is for:
    The GUI presentation of captured wire bytes: a monospace hexdump pane
    and an expandable tree of parsed protocol layers/fields.

Flow:
    gui.py double-click -> set_data(capture) on both views:
    HexdumpView renders hexdump(data); LayerTreeView parses the bytes via
    parse_bytes() and inserts one row per layer, expanding nested layers
    recursively.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from netprobe.analysis.parser import Field, Layer, hexdump, parse_bytes, parse_frames

LAYER_COLORS = {
    "TLS": "#e65100",
    "HTTP": "#6a1b9a",
    "SSH": "#2e7d32",
    "Raw": "#546e7a",
}


class HexdumpView(tk.Frame):
    """Monospace hexdump display."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        self._text = tk.Text(
            self, font=("Menlo", 11), height=8, wrap="none", state="disabled", bg="#f5f5f5"
        )
        scroll = ttk.Scrollbar(self, orient="vertical", command=self._text.yview)
        self._text.configure(yscrollcommand=scroll.set)
        self._text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def set_data(self, data: bytes) -> None:
        self._text.configure(state="normal")
        self._text.delete("1.0", "end")
        self._text.insert("1.0", hexdump(data) if data else "(no data captured)")
        self._text.configure(state="disabled")


class LayerTreeView(tk.Frame):
    """Tree view of parsed protocol layers with expandable fields."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        self._tree = ttk.Treeview(self, columns=("name", "value", "offset", "length"), show="tree headings")
        self._tree.heading("#0", text="Layer / Field")
        self._tree.heading("name", text="Name")
        self._tree.heading("value", text="Value")
        self._tree.heading("offset", text="Offset")
        self._tree.heading("length", text="Length")
        self._tree.column("#0", width=200)
        self._tree.column("name", width=140)
        self._tree.column("value", width=300)
        self._tree.column("offset", width=70, anchor="e")
        self._tree.column("length", width=70, anchor="e")

        scroll = ttk.Scrollbar(self, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=scroll.set)
        self._tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        self._tree.bind("<<TreeviewSelect>>", self._on_select)
        self._layers: list[Layer] = []
        self._field_map: dict[str, Field] = {}

    def set_data(self, data: bytes, frames: list[tuple[str, int]] | None = None) -> None:
        self._tree.delete(*self._tree.get_children())
        self._layers.clear()
        self._field_map.clear()

        if frames:
            root = parse_frames(frames)
            self._layers.append(root)
            self._insert_layer("", root)

        if not data:
            return

        root = parse_bytes(data)
        self._layers.append(root)
        self._insert_layer("", root)

    def _insert_layer(self, parent: str, layer: Layer) -> str:
        item = self._tree.insert(
            parent, "end", text=f"[{layer.name}]", values=("", "", "", ""), open=True
        )
        for field in layer.fields:
            self._field_map[f"{item}:{field.name}"] = field
            self._tree.insert(
                item,
                "end",
                text=field.name,
                values=(field.name, field.value, field.offset, field.length),
            )
        for child in layer.children:
            self._insert_layer(item, child)
        return item

    def _on_select(self, _event) -> None:
        pass


def analyze(data: bytes) -> Layer:
    """Parse bytes and return the layer tree (for external use)."""
    return parse_bytes(data)