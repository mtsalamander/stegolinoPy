"""Visual theme for the stegolinopy Tk front ends: palette + ttk/CTk styling.

What it is for:
    One place that defines the app's colors and the widget styles used by
    every window (main window, flow, analysis, OSI explorer). Keeps the
    front ends from hard-coding colors and gives the UI a consistent,
    modern look: rounded CTk cards and buttons, a light modern palette,
    severity-tinted tree rows, striped tables, and structured section
    headers.

Flow:
    Each window calls apply_theme() once during construction; it configures
    the shared ttk.Style and the customtkinter appearance (idempotent) and
    returns the palette so widgets can reference the same colors. Severity
    colors live here too so the findings table and any future widgets stay
    in sync. Tooltips and the striped-row palette are shared helpers used
    by the GUI front ends.

Dependency note:
    customtkinter is an optional dependency: when it is not installed the
    app falls back to the pure-ttk styling below (the CTk helpers no-op),
    so the zero-dependency build still works.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

try:  # optional dependency: rounded CTk widgets when available
    import customtkinter as ctk
except ImportError:
    ctk = None

# --- palette -----------------------------------------------------------------
BG = "#f8fafc"           # window background (cool neutral)
CARD = "#ffffff"          # card / section background
BORDER = "#e2e8f0"        # hairline borders (slate-200)
TEXT = "#0f172a"          # primary text (slate-900)
TEXT_MUTED = "#64748b"    # secondary text (slate-500)
ACCENT = "#4f46e5"        # indigo-600 primary action
ACCENT_DARK = "#4338ca"
ACCENT_TEXT = "#ffffff"
ACCENT_SOFT = "#eef2ff"   # indigo-50 tinted fills
DANGER = "#e11d48"        # rose-600 destructive
DANGER_TEXT = "#ffffff"
CANVAS_BG = "#0f172a"     # dark activity canvas (slate-900)
ROW_HOVER = "#f1f5f9"     # slate-100 row hover tint
ROW_SELECTED = "#e0e7ff"  # indigo-100 selected row tint
SEVERITY_COLORS = {
    "info": "#16a34a",     # green-600
    "low": "#d97706",      # amber-600
    "medium": "#ea580c",   # orange-600
    "high": "#dc2626",     # red-600
}

_UI_FONTS_READY = False

#: Consistent UI font sizes (TkDefaultFont resolves to Helvetica on macOS,
#: TkDefaultFont's native face elsewhere — no hard-coded platform fonts).
FONT_BASE: tuple = ("TkDefaultFont", 10)
FONT_SMALL: tuple = ("TkDefaultFont", 9)
FONT_TITLE: tuple = ("TkDefaultFont", 12, "bold")
FONT_MONO: tuple = ("TkFixedFont", 10)


def _setup_fonts() -> None:
    """Bump the base font size once (macOS default Tk font is tiny)."""
    global _UI_FONTS_READY
    if _UI_FONTS_READY:
        return
    _UI_FONTS_READY = True
    with contextlib.suppress(tk.TclError):
        tk.Tcl().eval("ttk::style configure . -font {TkDefaultFont 11}")


def _setup_ctk() -> None:
    """Configure customtkinter once (no-op when the package is absent)."""
    if ctk is None:
        return
    with contextlib.suppress(Exception):
        ctk.set_appearance_mode("light")
        ctk.set_default_color_theme("blue")


def apply_theme() -> ttk.Style:
    """Configure and return the shared ttk.Style for all stegolinopy windows."""
    _setup_fonts()
    _setup_ctk()
    style = ttk.Style()
    with contextlib.suppress(tk.TclError):
        style.theme_use("clam")

    # --- base -----------------------------------------------------------------
    style.configure(".", background=BG, foreground=TEXT, font=FONT_BASE)
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD)
    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("Title.TLabel", background=BG, foreground=ACCENT_DARK, font=FONT_TITLE)
    style.configure("Muted.TLabel", background=BG, foreground=TEXT_MUTED)
    style.configure("Card.TLabel", background=CARD, foreground=TEXT)
    style.configure("CardMuted.TLabel", background=CARD, foreground=TEXT_MUTED)

    # --- sections ----------------------------------------------------------------
    # A LabelFrame styled as a titled card section: flat, hairline border, no
    # chunky 3D bevels — a modern card look.
    style.configure(
        "Card.TLabelframe", background=CARD, borderwidth=1, relief="flat",
        bordercolor=BORDER, padding=(8, 4),
    )
    style.configure(
        "Card.TLabelframe.Label", background=CARD, foreground=ACCENT,
        font=("TkDefaultFont", 9, "bold"),
    )

    # --- inputs -----------------------------------------------------------------
    style.configure("TEntry", fieldbackground="white", bordercolor=BORDER, lightcolor=BORDER,
                    darkcolor=BORDER, padding=(6, 3))
    style.configure("TSpinbox", fieldbackground="white", bordercolor=BORDER, padding=(6, 3), arrowcolor=TEXT_MUTED)
    style.configure("TCombobox", fieldbackground="white", bordercolor=BORDER, padding=(6, 3))
    style.map("TCombobox", fieldbackground=[("readonly", "white")])

    # --- buttons ------------------------------------------------------------------
    # Flat, pill-ish neutral buttons: no border, subtle tinted fill that darkens on
    # hover — the standard modern web-app button idiom.
    style.configure(
        "TButton", background="#eef2f6", foreground=TEXT, borderwidth=0,
        lightcolor="#eef2f6", darkcolor="#eef2f6", focuscolor="none", padding=(8, 4),
        font=FONT_BASE,
    )
    style.map(
        "TButton",
        background=[("active", "#e2e8f0"), ("pressed", "#cbd5e1")],
    )
    style.configure(
        "Accent.TButton", background=ACCENT, foreground=ACCENT_TEXT,
        borderwidth=0, lightcolor=ACCENT, darkcolor=ACCENT,
        font=FONT_TITLE, padding=(10, 5),
    )
    style.map(
        "Accent.TButton",
        background=[("active", ACCENT_DARK), ("pressed", "#3730a3")],
    )
    style.configure(
        "Danger.TButton", background=DANGER, foreground=DANGER_TEXT,
        borderwidth=0, lightcolor=DANGER, darkcolor=DANGER,
        font=FONT_TITLE, padding=(10, 5),
    )
    style.map("Danger.TButton", background=[("active", "#be123c")])

    # --- checks / radios ---------------------------------------------------------------
    style.configure("TCheckbutton", background=BG, foreground=TEXT)
    style.map("TCheckbutton", background=[("active", BG)])
    style.configure("TRadiobutton", background=BG, foreground=TEXT)
    style.map("TRadiobutton", background=[("active", BG)])

    # --- tree / table ----------------------------------------------------------------
    # Clean data table: white body, muted header, hairline border, hover tint.
    style.configure(
        "Treeview", background="white", fieldbackground="white", foreground=TEXT,
        bordercolor=BORDER, rowheight=22, font=FONT_BASE,
    )
    style.configure(
        "Treeview.Heading", background="#f1f5f9", foreground=TEXT_MUTED,
        bordercolor=BORDER, font=FONT_SMALL, padding=(4, 3),
    )
    style.map(
        "Treeview",
        background=[("selected", ROW_SELECTED)],
        foreground=[("selected", TEXT)],
    )
    style.map("Treeview.Heading", background=[("active", "#e2e8f0")])

    # --- progress / scale -----------------------------------------------------------------
    style.configure(
        "Horizontal.TProgressbar", background=ACCENT, bordercolor=BORDER,
        lightcolor=ACCENT, darkcolor=ACCENT, troughcolor="#e2e8f0",
    )
    style.configure("Horizontal.TScale", background=BG)

    # --- paned --------------------------------------------------------------------------
    style.configure("TPanedwindow", background=BG)

    return style


# ---------------------------------------------------------------------------
# Shared helpers used by every front end.
# ---------------------------------------------------------------------------


class ToolTip:
    """A small delayed hover tooltip for a widget (shared helper).

    Pure Tk: no third-party dependency, no native toolkit quirks. Attaches
    to any widget; the tooltip text is re-read on every hover so callers can
    pass a callable for translations that change at runtime.
    """

    def __init__(self, widget: tk.Widget, text: str | Callable[[], str], delay: int = 550) -> None:
        self._widget = widget
        self._text = text
        self._delay = delay
        self._tip: tk.Toplevel | None = None
        self._after_id: str | None = None

        widget.bind("<Enter>", self._schedule, add=True)
        widget.bind("<Leave>", self._hide, add=True)
        widget.bind("<ButtonPress>", self._hide, add=True)

    def _resolve_text(self) -> str:
        return self._text() if callable(self._text) else self._text

    def _schedule(self, _event) -> None:
        self._cancel()
        self._after_id = self._widget.after(self._delay, self._show)

    def _show(self) -> None:
        text = self._resolve_text()
        if not text or self._tip is not None:
            return
        self._tip = tk.Toplevel(self._widget)
        self._tip.wm_overrideredirect(True)
        px, py = _pointer_position(self._widget)
        self._tip.wm_geometry(f"+{px}+{py + 18}")
        label = tk.Label(
            self._tip, text=text, justify="left", background="#fffbeb",
            foreground=TEXT, relief="flat", borderwidth=1, font=FONT_SMALL,
            wraplength=260,
        )
        label.pack(padx=8, pady=4)

    def _hide(self, _event=None) -> None:
        self._cancel()
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None

    def _cancel(self) -> None:
        if self._after_id is not None:
            self._widget.after_cancel(self._after_id)
            self._after_id = None


def _pointer_position(widget: tk.Widget) -> tuple[int, int]:
    """Pointer position, derived from the widget's own window (never a new root)."""
    try:
        return widget.winfo_pointerx(), widget.winfo_pointery()
    except tk.TclError:
        return 0, 0


def add_tooltip(widget: tk.Widget, text: str | Callable[[], str], delay: int = 550) -> ToolTip:
    """Convenience factory: attach a ToolTip to a widget."""
    return ToolTip(widget, text, delay)


def configure_severity_tags(tree: ttk.Treeview) -> None:
    """Configure severity foreground tags on a findings Treeview.

    NOTE: ttk Treeview item tags only style text/foreground, not the row
    background — striping is a theme-level concern (Treeview fieldbackground),
    so only the severity foreground tag is needed here.
    """
    for severity, color in SEVERITY_COLORS.items():
        tree.tag_configure(severity, foreground=color)
