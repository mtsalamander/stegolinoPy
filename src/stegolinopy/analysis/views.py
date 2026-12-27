"""Tkinter views for captured bytes: hexdump and layer tree.
Last updated: 2026-12-27 19:42

What it is for:
    The GUI presentation of captured wire bytes: a monospace hexdump pane
    and an expandable tree of parsed protocol layers/fields.

Flow:
    gui.py double-click -> set_data(capture) on both views:
    HexdumpView renders hexdump(data); LayerTreeView parses the bytes via
    parse_bytes()/parse_frames() and inserts one row per layer, expanding
    nested layers recursively.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from stegolinopy import gui_theme
from stegolinopy.analysis.parser import Layer, hexdump, parse_bytes, parse_frames
from stegolinopy.i18n import tr


class HexdumpView(tk.Frame):
    """Monospace hexdump display."""

    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        # fg must be set explicitly: Tk's default foreground (systemTextColor)
        # is black on a light Aqua appearance, which is invisible on the dark
        # palette's BG. The owning window re-invokes apply_palette() on every
        # theme flip (same convention as gui_analysis.DataExplorer).
        self._text = tk.Text(
            self, font=("Menlo", 10), width=18, height=5, wrap="none",
            state="disabled", bg=gui_theme.BG, fg=gui_theme.TEXT,
            insertbackground=gui_theme.TEXT,
        )
        scroll = ttk.Scrollbar(self, orient="vertical", command=self._text.yview)
        self._text.configure(yscrollcommand=scroll.set)
        self._text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def apply_palette(self) -> None:
        """Re-color from the (possibly flipped) palette globals."""
        self._text.configure(bg=gui_theme.BG, fg=gui_theme.TEXT,
                             insertbackground=gui_theme.TEXT)

    def set_data(self, data: bytes) -> None:
        self._text.configure(state="normal")
        self._text.delete("1.0", "end")
        self._text.insert("1.0", hexdump(data) if data else tr("no_data_captured"))
        self._text.configure(state="disabled")


class LayerTreeView(tk.Frame):
    """Tree view of parsed protocol layers with expandable fields.

    Can be embedded in any parent; the packet-framing tree in
    gui_analysis.DataExplorer reuses this widget directly.
    """

    def __init__(self, master, heading: str | None = None, **kwargs):
        super().__init__(master, **kwargs)
        self._heading_key = "layer_field" if heading is None else heading
        self._last_data = b""
        self._last_frames: list[tuple[str, int]] | None = None
        self._last_layers: list[Layer] | None = None
        self._tree = ttk.Treeview(
            self, columns=("name", "value", "offset", "length"), show="tree headings",
            height=6,
        )
        self._tree.heading("#0", text=tr(self._heading_key))
        self._tree.heading("name", text=tr("name"))
        self._tree.heading("value", text=tr("value"))
        self._tree.heading("offset", text=tr("offset"))
        self._tree.heading("length", text=tr("length"))
        self._tree.column("#0", width=56)
        self._tree.column("name", width=40)
        self._tree.column("value", width=90)
        self._tree.column("offset", width=34, anchor="e")
        self._tree.column("length", width=34, anchor="e")

        scroll = ttk.Scrollbar(self, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=scroll.set)
        self._tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def set_data(self, data: bytes, frames: list[tuple[str, int]] | None = None) -> None:
        self._last_data = data
        self._last_frames = frames
        self._last_layers = None
        self._render_tree()

    def insert_layers(self, layers: list[Layer]) -> None:
        """Append already-parsed layers (used by the packet-framing view)."""
        self._last_layers = list(layers)
        self._render_tree()

    def _render_tree(self) -> None:
        self._tree.delete(*self._tree.get_children())
        if self._last_frames:
            root = parse_frames(self._last_frames)
            self._insert_layer("", root)
        if self._last_layers:
            for layer in self._last_layers:
                self._insert_layer("", layer)
        if self._last_data:
            root = parse_bytes(self._last_data)
            self._insert_layer("", root)

    def _insert_layer(self, parent: str, layer: Layer) -> str:
        item = self._tree.insert(
            parent, "end", text=f"[{layer.name}]", values=("", "", "", ""), open=True
        )
        for field in layer.fields:
            self._tree.insert(
                item,
                "end",
                text=field.name,
                values=(field.name, field.value, field.offset, field.length),
            )
        for child in layer.children:
            self._insert_layer(item, child)
        return item
