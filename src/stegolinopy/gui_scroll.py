"""Scrollable page scaffolding for the Tk front ends.
Last updated: 2026-12-20 13:57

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
    analysis). MouseWheel bindings are global (bind_all), so every page
    installs one dispatcher that routes the event to the page under the
    pointer — falling back to the most recently created page.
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


def _dispatch_wheel(event) -> None:
    """Route a wheel event to the page under the pointer."""
    page = _page_under_pointer()
    if page is not None:
        page.scroll_wheel(event)


def _page_under_pointer() -> ScrollablePage | None:
    """The most recently created page whose canvas contains the pointer."""
    if not _pages:
        return None
    try:
        root = _pages[0].window.winfo_toplevel()
        px = root.winfo_pointerx()
        py = root.winfo_pointery()
    except tk.TclError:
        return None
    for page in reversed(_pages):
        try:
            if not page.canvas.winfo_exists():
                continue
            x0, y0 = page.canvas.winfo_rootx(), page.canvas.winfo_rooty()
            x1, y1 = x0 + page.canvas.winfo_width(), y0 + page.canvas.winfo_height()
        except tk.TclError:
            continue
        if x0 <= px <= x1 and y0 <= py <= y1:
            return page
    return _pages[-1] if _pages else None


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
        # Mouse-wheel scrolling (bind_all covers any widget under the pointer).
        self.canvas.bind_all("<MouseWheel>", _dispatch_wheel)
        self.canvas.bind_all("<Button-4>", _dispatch_wheel)
        self.canvas.bind_all("<Button-5>", _dispatch_wheel)
        _pages.append(self)
        # Size the window to the content on first display so the user never
        # has to scroll to see the whole page (scrolling stays as a safety
        # net when the user shrinks the window below the content size).
        with contextlib.suppress(tk.TclError):
            window.after(120, self.fit_window_to_content)

    def fit_window_to_content(self) -> None:
        """Resize the host window to fit the content's natural size.

        The scrollable page makes the body as tall and as wide as its
        content; measuring that bbox and resizing the window to it means the
        user sees the whole page on first display without scrolling. Called
        once, shortly after first display; safe to call again manually.
        """
        try:
            window = self.window
            if not window.winfo_exists():
                return
            bbox = self.canvas.bbox("all")
            if not bbox:
                return
            content_w = self.body.winfo_reqwidth()
            content_h = self.body.winfo_reqheight()
            # Slack for window chrome (title bar is WM-managed, so only the
            # in-window decoration differs between window and canvas).
            geometry = getattr(window, "geometry", None)
            if geometry is not None:
                geometry(f"{content_w + 28}x{content_h + 28}")
        except tk.TclError:
            pass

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
        """Unbind the wheel bindings and destroy the canvas."""
        if self in _pages:
            _pages.remove(self)
        try:
            self.canvas.unbind_all("<MouseWheel>")
            self.canvas.unbind_all("<Button-4>")
            self.canvas.unbind_all("<Button-5>")
        except tk.TclError:
            pass
        with contextlib.suppress(tk.TclError):
            self.container.destroy()
        self.canvas.destroy()
