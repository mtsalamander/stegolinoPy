"""Scrollable page scaffolding for the Tk front ends.
Last updated: 2026-12-29 17:56

What it is for:
    The main window and the animator windows have tall, dense layouts that
    get clipped on small screens or when the user resizes. ScrollablePage
    wraps a window's body in a canvas + vertical scrollbar pair so the whole
    page scrolls when it overflows.

Flow:
    A window constructs a ScrollablePage(self) after apply_theme(); it
    configures the shared ttk style and returns (canvas, inner_frame).
    The window then packs content into inner_frame exactly as it did into
    the window itself. After building, the window calls
    page.bind_scrollregion() so scrolling follows content size.

Why a canvas:
    Tkinter has no native scroll-frame; a canvas with a window item is the
    standard pure-Tk scrollable-body idiom. The canvas draws nothing itself
    — it only hosts the inner frame and forwards scrolling.

Wheel routing:
    Several scrollable pages can be open at once (main window + flow +
    analysis). Tk's `bind all` bindings accumulate per interpreter, so the
    dispatcher is installed exactly once and routes every wheel event to
    the page under the pointer — falling back to the most recently created
    live page.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import tkinter as tk
from tkinter import ttk

#: Live pages, creation order; used to route wheel events.
_pages: list[ScrollablePage] = []

#: The wheel dispatcher is installed exactly once per interpreter: Tk's
#: `bind all` accumulates, so one install per page would multiply the scroll
#: speed by the number of open pages.
_wheel_installed = False


def _dispatch_wheel(event) -> None:
    """Route a wheel event to the page under the pointer."""
    page = _page_under_pointer()
    if page is not None:
        page.scroll_wheel(event)


def _install_wheel_bindings(canvas: tk.Canvas) -> None:
    """Install the interpreter-wide wheel dispatcher (idempotent)."""
    global _wheel_installed
    if _wheel_installed:
        return
    canvas.bind_all("<MouseWheel>", _dispatch_wheel)
    canvas.bind_all("<Button-4>", _dispatch_wheel)
    canvas.bind_all("<Button-5>", _dispatch_wheel)
    _wheel_installed = True


def _page_under_pointer() -> ScrollablePage | None:
    """The most recently created page whose canvas contains the pointer.

    Falls back to the most recently created live page when the pointer is
    outside every canvas (e.g. over window chrome).
    """
    px: int | None = None
    py: int | None = None
    for page in _pages:
        try:
            root = page.window.winfo_toplevel()
            px, py = root.winfo_pointerx(), root.winfo_pointery()
            break
        except tk.TclError:
            continue
    fallback: ScrollablePage | None = None
    for page in reversed(_pages):
        try:
            if not page.canvas.winfo_exists():
                continue
            if fallback is None:
                fallback = page
            if px is None or py is None:
                continue
            x0, y0 = page.canvas.winfo_rootx(), page.canvas.winfo_rooty()
            x1, y1 = x0 + page.canvas.winfo_width(), y0 + page.canvas.winfo_height()
            inside = x0 <= px <= x1 and y0 <= py <= y1
        except tk.TclError:
            continue
        if inside:
            return page
    return fallback


class ScrollablePage:
    """A canvas+scrollbar wrapper that turns a window body into a scroll page.

    Usage:
        page = ScrollablePage(window)
        page.pack()
        content = ttk.Frame(page.body)
        ... build widgets into content ...
        page.bind_scrollregion()
    """

    def __init__(self, window: tk.Misc) -> None:
        self.window = window
        # Container so the horizontal scrollbar can sit under the canvas while
        # the vertical one sits beside it (corner gap stays empty).
        self.container = ttk.Frame(window)
        self.canvas = tk.Canvas(self.container, highlightthickness=0, bd=0, bg=self._bg(window))
        self.scrollbar = ttk.Scrollbar(self.container, orient="vertical", command=self.canvas.yview)
        self.hscrollbar = ttk.Scrollbar(self.container, orient="horizontal", command=self.canvas.xview)
        self.body = ttk.Frame(self.canvas)
        self.body.bind("<Configure>", lambda _e: self._update_scrollregion())
        self._window_id = self.canvas.create_window(0, 0, window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self._on_scroll, xscrollcommand=self._on_hscroll)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        # One interpreter-wide wheel dispatcher serves every page.
        _install_wheel_bindings(self.canvas)
        _pages.append(self)

    @staticmethod
    def _bg(window: tk.Misc) -> str:
        """The window's background color, so the canvas blends in."""
        try:
            return str(window.cget("bg"))
        except tk.TclError:
            return "SystemButtonFace"

    def pack(self, *args, **kwargs) -> None:
        """Pack the canvas + scrollbars into the window via the container."""
        self.container.pack(fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")
        self.hscrollbar.pack(side="bottom", fill="x")
        self.canvas.pack(side="left", fill="both", expand=True)

    def bind_scrollregion(self) -> None:
        """Call after content is built so the scroll region tracks it."""
        self._update_scrollregion()

    def scroll_wheel(self, event) -> None:
        """Translate any wheel/tick event into a scroll of this page."""
        if getattr(event, "num", None) == 4:  # Button-4 wheel up (X11)
            delta = -1
        elif getattr(event, "num", None) == 5:  # Button-5 wheel down (X11)
            delta = 1
        else:
            # MouseWheel: positive on macOS/Windows (wheel up), negative on
            # Linux X11. Normalize to scroll-up for positive values.
            delta = -1 if event.delta > 0 else 1
        if delta:
            self.canvas.yview_scroll(delta, "units")

    def _on_canvas_configure(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self._window_id, width=event.width)

    def _on_scroll(self, first: float, last: float) -> None:
        self.scrollbar.set(str(first), str(last))

    def _on_hscroll(self, first: float, last: float) -> None:
        self.hscrollbar.set(str(first), str(last))

    def _update_scrollregion(self) -> None:
        # bbox() only covers the visible canvas area, so horizontal overflow
        # would never widen the scroll region. Track the body's requested
        # size explicitly so both scrollbars engage correctly.
        self.canvas.configure(
            scrollregion=(0, 0, self.body.winfo_reqwidth(), self.body.winfo_reqheight())
        )

    def destroy(self) -> None:
        """Destroy this page; the interpreter-wide wheel bindings stay.

        Other pages still route through them, and the dispatcher no-ops
        while no page is live.
        """
        if self in _pages:
            _pages.remove(self)
        with contextlib.suppress(tk.TclError):
            self.container.destroy()
        self.canvas.destroy()
