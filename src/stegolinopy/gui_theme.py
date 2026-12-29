"""Visual theme for the stegolinopy Tk front ends: palette + ttk/CTk styling.
Last updated: 2026-12-29 17:56

What it is for:
    One place that defines the app's colors and the widget styles used by
    every window (main window, flow, analysis, OSI explorer). Keeps the
    front ends from hard-coding colors and gives the UI a consistent,
    modern look: rounded CTk cards and buttons, a dark-first modern
    palette,
    severity-tinted tree rows, striped tables, and structured section
    headers. Supports a light/dark palette switch (set_dark_mode) that
    live-updates every open window. The scope colors used by the flow
    (LANE_COLORS) and pipeline (STAGE_COLORS) visualizations live here
    too, so they follow the palette as well.

Flow:
    Each window calls apply_theme() once during construction; it configures
    the shared ttk.Style and the customtkinter appearance (idempotent) and
    returns the palette so widgets can reference the same colors. Severity
    colors live here too so the findings table and any future widgets stay
    in sync. Tooltips and the striped-row palette are shared helpers used
    by the GUI front ends. Widgets that want to react to the palette switch
    register a callback via add_theme_observer() and re-read gui_theme's
    palette attributes (module globals are swapped in place, so plain
    ``gui_theme.TEXT`` references always see the active palette).

Dependency note:
    customtkinter is an optional dependency: when it is not installed the
    app falls back to the pure-ttk styling below (the CTk helpers no-op),
    so the zero-dependency build still works.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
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
# Active palette (module globals; swapped in place by set_dark_mode so every
# `gui_theme.X` reference in any module sees the new values immediately).
# The app ships dark-first — a network scanner's native habitat — and the
# theme toggle flips to the light counterpart.
_DARK = True

BG = "#f8fafc"           # window background (cool neutral)
CARD = "#ffffff"          # card / section background
BORDER = "#e2e8f0"        # hairline borders (slate-200)
TEXT = "#0f172a"          # primary text (slate-900)
TEXT_MUTED = "#64748b"    # secondary text (slate-500)
ACCENT = "#4f46e5"        # indigo-600 primary action
ACCENT_DARK = "#4338ca"
ACCENT_TEXT = "#ffffff"
ACCENT_SOFT = "#eef2ff"   # indigo-50 tinted fills
ACCENT_2 = "#06b6d4"      # cyan-500 gradient partner
DANGER = "#e11d48"        # rose-600 destructive
DANGER_TEXT = "#ffffff"
CANVAS_BG = "#0f172a"     # dark activity canvas (slate-900)
ROW_HOVER = "#f1f5f9"     # slate-100 row hover tint
ROW_SELECTED = "#e0e7ff"  # indigo-100 selected row tint
ROW_ZEBRA = "#f8fafc"     # slate-50 striped table rows
# 700-level foregrounds: the 600-level hues fell below WCAG AA (4.5:1)
# against the -50 tints below (3.1-4.4:1); 700-level clears it everywhere.
SEVERITY_COLORS = {
    "info": "#15803d",     # green-700
    "low": "#b45309",      # amber-700
    "medium": "#c2410c",   # orange-700
    "high": "#b91c1c",     # red-700
}
SEVERITY_TINTS = {
    "info": "#f0fdf4",     # green-50 row tint
    "low": "#fffbeb",      # amber-50 row tint
    "medium": "#fff7ed",   # orange-50 row tint
    "high": "#fef2f2",     # red-50 row tint
}
LANE_COLORS = {
    "DNS": "#818cf8",      # indigo-400
    "TCP": "#34d399",      # emerald-400
    "TLS": "#fb923c",      # orange-400
    "HTTP": "#c084fc",     # purple-400
    "ICMP": "#94a3b8",     # slate-400
    "APP": "#22d3ee",      # cyan-400
    "UDP": "#2dd4bf",      # teal-400
    "ARP": "#fb7185",      # rose-400
}
STAGE_COLORS = {
    "targets": "#4f46e5",  # indigo-600
    "engine": "#16a34a",   # green-600
    "modules": "#ea580c",  # orange-600
    "capture": "#9333ea",  # purple-600
    "parser": "#0891b2",   # cyan-600
    "findings": "#d97706", # amber-600
    "gui": "#64748b",      # slate-500
}

#: The dark-mode counterparts of the palette globals above. set_dark_mode()
#: swaps the module globals between these two dicts; anything reading
#: gui_theme.X at draw time picks the change up.
_LIGHT_PALETTE = {
    "BG": BG,
    "CARD": CARD,
    "BORDER": BORDER,
    "TEXT": TEXT,
    "TEXT_MUTED": TEXT_MUTED,
    "ACCENT": ACCENT,
    "ACCENT_DARK": ACCENT_DARK,
    "ACCENT_TEXT": ACCENT_TEXT,
    "ACCENT_SOFT": ACCENT_SOFT,
    "ACCENT_2": ACCENT_2,
    "DANGER": DANGER,
    "DANGER_TEXT": DANGER_TEXT,
    "CANVAS_BG": CANVAS_BG,
    "ROW_HOVER": ROW_HOVER,
    "ROW_SELECTED": ROW_SELECTED,
    "ROW_ZEBRA": ROW_ZEBRA,
    "SEVERITY_COLORS": SEVERITY_COLORS,
    "SEVERITY_TINTS": SEVERITY_TINTS,
    "LANE_COLORS": LANE_COLORS,
    "STAGE_COLORS": STAGE_COLORS,
}
_DARK_PALETTE = {
    "BG": "#0f172a",           # slate-900 window background
    "CARD": "#1e293b",         # slate-800 card / section background
    "BORDER": "#334155",       # slate-700 hairline borders
    "TEXT": "#e2e8f0",         # slate-200 primary text
    "TEXT_MUTED": "#94a3b8",   # slate-400 secondary text
    "ACCENT": "#6366f1",       # indigo-500 primary action
    "ACCENT_DARK": "#818cf8",  # indigo-400 (lighter = "more accent" on dark)
    "ACCENT_TEXT": "#ffffff",
    "ACCENT_SOFT": "#312e81",  # indigo-900 tinted fills
    "ACCENT_2": "#22d3ee",     # cyan-400 gradient partner
    "DANGER": "#f43f5e",       # rose-500 destructive
    "DANGER_TEXT": "#ffffff",
    "CANVAS_BG": "#020617",    # near-black activity canvas
    "ROW_HOVER": "#273449",    # slate-800 row hover tint
    "ROW_SELECTED": "#3730a3", # indigo-800 selected row tint
    "ROW_ZEBRA": "#162032",    # between slate-800/900 striped rows
    "SEVERITY_COLORS": {
        "info": "#4ade80",     # green-400
        "low": "#fbbf24",      # amber-400
        "medium": "#fb923c",   # orange-400
        "high": "#f87171",     # red-400
    },
    "SEVERITY_TINTS": {
        "info": "#052e16",     # green-950 row tint
        "low": "#451a03",      # amber-950 row tint
        "medium": "#431407",   # orange-950 row tint
        "high": "#450a0a",     # red-950 row tint
    },
    "LANE_COLORS": {
        "DNS": "#a5b4fc",      # indigo-300
        "TCP": "#6ee7b7",      # emerald-300
        "TLS": "#fdba74",      # orange-300
        "HTTP": "#d8b4fe",     # purple-300
        "ICMP": "#94a3b8",     # slate-400
        "APP": "#67e8f9",      # cyan-300
        "UDP": "#5eead4",      # teal-300
        "ARP": "#fda4af",      # rose-300
    },
    "STAGE_COLORS": {
        "targets": "#6366f1",  # indigo-500
        "engine": "#4ade80",   # green-400
        "modules": "#fb923c",  # orange-400
        "capture": "#a855f7",  # purple-500
        "parser": "#22d3ee",   # cyan-400
        "findings": "#fbbf24", # amber-400
        "gui": "#94a3b8",      # slate-400
    },
}

#: Live theme observers (windows re-color themselves on the flip).
_theme_observers: list[Callable[[], None]] = []

#: Palette-independent colors that must not be swapped by set_dark_mode.
_FIXED_COLORS: dict[str, str] = {
    "ACCENT_TEXT": "#ffffff",   # white text on accent/danger fills, both modes
    "DANGER_TEXT": "#ffffff",
}

# Ship dark-first: swap the module globals to the dark counterparts once at
# import time (the same in-place swap set_dark_mode() performs, minus the
# re-style and observer notification, which need live widgets). The plain
# assignments at the top of this file stay the light values — _LIGHT_PALETTE
# captured them before the swap, so both palettes remain fully available.
for _name, _value in _DARK_PALETTE.items():
    if _name in _FIXED_COLORS:
        continue
    globals()[_name] = _value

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


def mix(color_a: str, color_b: str, t: float) -> str:
    """Linear blend of two #rrggbb colors (t=0 -> a, t=1 -> b)."""
    a = color_a.lstrip("#")
    b = color_b.lstrip("#")
    ca = (int(a[0:2], 16), int(a[2:4], 16), int(a[4:6], 16))
    cb = (int(b[0:2], 16), int(b[2:4], 16), int(b[4:6], 16))
    out = [round(ca[i] + (cb[i] - ca[i]) * t) for i in range(3)]
    return "#{:02x}{:02x}{:02x}".format(*out)


def _setup_ctk() -> None:
    """Configure customtkinter once (no-op when the package is absent)."""
    if ctk is None:
        return
    with contextlib.suppress(Exception):
        ctk.set_appearance_mode("dark" if _DARK else "light")
        ctk.set_default_color_theme("blue")


def is_dark() -> bool:
    """Whether the dark palette is currently active."""
    return _DARK


def set_dark_mode(dark: bool) -> None:
    """Flip the active palette and re-style every open window.

    Swaps the module globals of this module in place (every ``gui_theme.X``
    reference picks the new values up), tells customtkinter about the new
    appearance mode, re-runs apply_theme(), and notifies registered theme
    observers so live windows can re-color their widgets.
    """
    global _DARK, BG, CARD, BORDER, TEXT, TEXT_MUTED, ACCENT, ACCENT_DARK
    global ACCENT_TEXT, ACCENT_SOFT, ACCENT_2, DANGER, DANGER_TEXT
    global CANVAS_BG, ROW_HOVER, ROW_SELECTED, ROW_ZEBRA
    global SEVERITY_COLORS, SEVERITY_TINTS, LANE_COLORS, STAGE_COLORS
    _DARK = dark
    palette = _DARK_PALETTE if dark else _LIGHT_PALETTE
    for name in _LIGHT_PALETTE:
        if name in _FIXED_COLORS:
            continue
        globals()[name] = palette[name]
    _setup_ctk()
    apply_theme()
    for observer in list(_theme_observers):
        with contextlib.suppress(Exception):
            observer()


def add_theme_observer(callback: Callable[[], None]) -> None:
    """Register a callback fired after every palette flip.

    Observers should be idempotent and must tolerate being destroyed; the
    dispatcher swallows per-observer exceptions so one dead window cannot
    break the flip for the others.
    """
    if callback not in _theme_observers:
        _theme_observers.append(callback)


def remove_theme_observer(callback: Callable[[], None]) -> None:
    """Unregister a previously added theme observer."""
    if callback in _theme_observers:
        _theme_observers.remove(callback)


def toggle_dark_mode() -> None:
    """Flip between the light and dark palette."""
    set_dark_mode(not _DARK)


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
    # fieldbackground tracks the card background so entries/comboboxes blend
    # into their card on both palettes (a hard-coded white would glare on dark).
    style.configure("TEntry", fieldbackground=CARD, bordercolor=BORDER, lightcolor=BORDER,
                    darkcolor=BORDER, padding=(6, 3))
    style.configure("TSpinbox", fieldbackground=CARD, bordercolor=BORDER, padding=(6, 3), arrowcolor=TEXT_MUTED)
    style.configure("TCombobox", fieldbackground=CARD, bordercolor=BORDER, padding=(6, 3))
    style.map("TCombobox", fieldbackground=[("readonly", CARD)])

    # --- buttons ------------------------------------------------------------------
    # Flat, pill-ish neutral buttons: no border, subtle tinted fill that darkens on
    # hover — the standard modern web-app button idiom. The neutral fill is
    # derived from the palette so it works on both light and dark.
    _neutral = mix(CARD, TEXT_MUTED, 0.08)
    _neutral_active = mix(CARD, TEXT_MUTED, 0.18)
    _neutral_pressed = mix(CARD, TEXT_MUTED, 0.28)
    style.configure(
        "TButton", background=_neutral, foreground=TEXT, borderwidth=0,
        lightcolor=_neutral, darkcolor=_neutral, focuscolor=ACCENT, padding=(8, 4),
        font=FONT_BASE,
    )
    style.map(
        "TButton",
        background=[("active", _neutral_active), ("pressed", _neutral_pressed)],
    )
    style.configure(
        "Accent.TButton", background=ACCENT, foreground=ACCENT_TEXT,
        borderwidth=0, lightcolor=ACCENT, darkcolor=ACCENT,
        font=FONT_TITLE, padding=(10, 5),
    )
    style.map(
        "Accent.TButton",
        background=[("active", ACCENT_DARK), ("pressed", mix(ACCENT, "#000000", 0.25))],
    )
    style.configure(
        "Danger.TButton", background=DANGER, foreground=DANGER_TEXT,
        borderwidth=0, lightcolor=DANGER, darkcolor=DANGER,
        font=FONT_TITLE, padding=(10, 5),
    )
    style.map("Danger.TButton", background=[("active", mix(DANGER, "#000000", 0.25))])

    # --- checks / radios ---------------------------------------------------------------
    style.configure("TCheckbutton", background=BG, foreground=TEXT)
    style.map("TCheckbutton", background=[("active", BG)])
    style.configure("TRadiobutton", background=BG, foreground=TEXT)
    style.map("TRadiobutton", background=[("active", BG)])

    # --- tree / table ----------------------------------------------------------------
    # Clean data table: card body, muted header, hairline border, hover tint.
    # Row striping + severity row tints come from item tags (see
    # configure_severity_tags), which paint on Tk 8.6's classic Treeview.
    style.configure(
        "Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
        bordercolor=BORDER, rowheight=24, font=FONT_BASE,
    )
    style.configure(
        "Treeview.Heading", background=ROW_HOVER, foreground=TEXT_MUTED,
        bordercolor=BORDER, font=FONT_SMALL, padding=(6, 4),
    )
    style.map(
        "Treeview",
        background=[("selected", ROW_SELECTED)],
        foreground=[("selected", TEXT)],
    )
    style.map("Treeview.Heading", background=[("active", BORDER)])

    # --- progress / scale -----------------------------------------------------------------
    # Indigo -> cyan gradient fill (clam renders the progressbar as a solid
    # fill from lightcolor/darkcolor; we approximate a gradient with a mid
    # blend so the bar reads as richer than a flat single color).
    style.configure(
        "Horizontal.TProgressbar", background=ACCENT, bordercolor=BORDER,
        lightcolor=mix(ACCENT, ACCENT_2, 0.35), darkcolor=ACCENT,
        troughcolor=BORDER,
    )
    style.configure("Horizontal.TScale", background=BG)

    # --- paned --------------------------------------------------------------------------
    style.configure("TPanedwindow", background=BG)

    # --- notebook -------------------------------------------------------------------------
    # Tab strip that blends into the window background; the selected tab takes
    # the card color so the active page reads as one continuous card surface.
    style.configure(
        "TNotebook", background=BG, borderwidth=0, tabmargins=(2, 6, 2, 0),
    )
    style.configure(
        "TNotebook.Tab", background=ROW_HOVER, foreground=TEXT_MUTED,
        borderwidth=0, padding=(16, 5), font=FONT_SMALL,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", CARD)], foreground=[("selected", ACCENT_DARK)],
    )

    return style


# ---------------------------------------------------------------------------
# Shared helpers used by every front end.
# ---------------------------------------------------------------------------


class ToolTip:
    """A small delayed hover tooltip for a widget (shared helper).

    Pure Tk: no third-party dependency, no native toolkit quirks. Attaches
    to any widget; the tooltip text is re-read on every hover so callers can
    pass a callable for translations that change at runtime.

    Implementation note: on macOS, borderless ``wm_overrideredirect``
    Toplevel windows linger in the window server and show up as stray
    empty "tk" windows. To avoid that, the tooltip is rendered as an
    overlay *inside* the widget's own window using ``place()``, so no
    separate top-level window is ever created.
    """

    def __init__(self, widget: tk.Widget, text: str | Callable[[], str], delay: int = 550) -> None:
        self._widget = widget
        self._text = text
        self._delay = delay
        self._tip: tk.Label | None = None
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
        # Render the tooltip as an overlay inside the widget's own window.
        self._tip = tk.Label(
            self._widget, text=text, justify="left", background="#fffbeb" if not _DARK else "#422006",
            foreground=TEXT, relief="flat", borderwidth=1, font=FONT_SMALL,
            wraplength=260,
        )
        self._tip.place(relx=1.0, rely=1.0, anchor="nw", x=4, y=4)
        self._tip.lift()

    def _hide(self, _event=None) -> None:
        self._cancel()
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None

    def _cancel(self) -> None:
        if self._after_id is not None:
            self._widget.after_cancel(self._after_id)
            self._after_id = None


def add_tooltip(widget: tk.Widget, text: str | Callable[[], str], delay: int = 550) -> ToolTip:
    """Convenience factory: attach a ToolTip to a widget."""
    return ToolTip(widget, text, delay)


def configure_severity_tags(tree: ttk.Treeview) -> None:
    """Configure severity tags on a findings Treeview: colored text + tinted row.

    Tk 8.6's classic Treeview honors item-tag ``background`` (verified on
    macOS/Tk 8.6.17): the tag tints the whole row. Severity therefore gets
    both a colored foreground (severity text) and a soft tinted row
    background. On a Tk build that ignores tag backgrounds the tag simply
    has no effect, and the severity text color still conveys the severity.
    """
    for severity, color in SEVERITY_COLORS.items():
        tint = SEVERITY_TINTS.get(severity)
        if tint is not None:
            tree.tag_configure(severity, foreground=color, background=tint)
        else:
            tree.tag_configure(severity, foreground=color)


def configure_zebra_tag(tree: ttk.Treeview) -> None:
    """Configure the alternating-row tag (odd rows get a faint slate fill)."""
    tree.tag_configure("odd", background=ROW_ZEBRA)


def configure_hover_tag(tree: ttk.Treeview) -> None:
    """Configure the pointer-hover tag (the row under the mouse lights up).

    The hover tag is listed first on a row's tags so its background wins over
    the severity tint and the zebra fill while the pointer is over the row.
    """
    tree.tag_configure("hover", background=ROW_HOVER)
