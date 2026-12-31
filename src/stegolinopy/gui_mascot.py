"""Pixel-art mascot personalities: the brand faces of stegolinopy, drawn in code.
Last updated: 2026-12-31 16:56

What it is for:
    Three retro pixel-art personalities that gallop while a scan runs (the
    scan-activity strip), front the brand bar and the CVE hero banner, and
    supply the window icon: the classic stegosaurus, a fast and feisty tyrannosaurus,
    and a slow, sleepy diplodocus. The sprite data itself lives in mascot.py
    (plain data, no Tk) so it can be rendered without a display; this module
    re-exports it and owns the drawing plus the active-personality state.

Flow:
    _PERSONALITIES[name] is one Personality: its frames are grids of rows,
    each character mapping to a color in _PALETTES ("neon" reads on the
    always-dark activity canvas and the brand-bar mascot, "silhouette"
    on the gradient CVE hero banner).
    A click on the brand-bar mascot cycles through them via set_personality();
    frame_count()/sprite_size()/draw()/photo_image() all follow the current
    personality, so every consumer (activity strip, brand bar, the CVE hero
    banner, the window icon) switches together.

    Behavior lives in the Personality too: tempo_ms is the animation tick,
    notes are the mood glyphs that fly while it gallops, react is the exclaim
    it makes when a high-severity finding lands, and intro_key/label_key are
    the tr() keys for its self-introduction and its name.

Sprite grid legend (every frame of a species is the same height):
    .  transparent        #  body             b  belly (lighter)
    ^  back plates        O  eye              T  thagomizer (tail spikes)
    The four frames form one gallop cycle: the legs alternate between planted
    and gathered, with one flight frame where they tuck, while the tail wags
    raised -> mid -> lowered. Quadrupeds (stego, diplodocus) swap the front
    and hind leg pairs; the biped (trex) strides its two legs instead.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import tkinter as tk

from stegolinopy import mascot
from stegolinopy.mascot import Personality

_STEGO_FRAMES = mascot.STEGO_FRAMES
#: Always the classic stegosaurus — it does not follow the active personality.
_FRAMES = _STEGO_FRAMES
_TREX_FRAMES = mascot.TREX_FRAMES
_DIPLODOCUS_FRAMES = mascot.DIPLODOCUS_FRAMES
_PALETTES = mascot.PALETTES
_PERSONALITIES = mascot.PERSONALITIES

#: PhotoImages kept alive at module level: Tk garbage-collects unreferenced
#: PhotoImages, which would blank the window icon.
_ICONS: list[tk.PhotoImage] = []

#: The active personality's name; set_personality() is the only writer.
_CURRENT = mascot.DEFAULT_PERSONALITY


def set_personality(name: str) -> None:
    """Make `name` the active mascot; an unknown name silently keeps the current one."""
    global _CURRENT
    if name in _PERSONALITIES:
        _CURRENT = name


def personality_names() -> list[str]:
    """The selectable personality names, in cycle order."""
    return mascot.personality_names()


def current() -> Personality:
    """The active Personality (sprite + behavior)."""
    return _PERSONALITIES[_CURRENT]


def current_name() -> str:
    """The active personality's name ("stego", "trex", "diplodocus")."""
    return _CURRENT


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def frame_count() -> int:
    """Number of animation frames in the gallop cycle."""
    return len(current().frames)


def sprite_size() -> tuple[int, int]:
    """The (width, height) of one sprite frame in sprite pixels."""
    rows = current().frames[0]
    return max(len(r) for r in rows), len(rows)


def palette_names() -> list[str]:
    """The available palette names ("neon", "silhouette")."""
    return sorted(_PALETTES)


def draw(canvas: tk.Canvas, x: int, y: int, scale: int, frame: int = 0,
         palette: str = "neon") -> None:
    """Blit one sprite frame onto canvas at (x, y) with the given scale.

    Horizontal runs of the same color become one rectangle, so a frame costs
    a few dozen canvas items instead of one per pixel — the gallop animation
    stays smooth even on small canvases. Unknown/transparent characters are
    skipped; a frame index outside the cycle wraps.
    """
    rows = current().frames[frame % len(current().frames)]
    colors = _PALETTES.get(palette, _PALETTES["neon"])
    if scale < 1:
        scale = 1
    for ry, row in enumerate(rows):
        run_char: str | None = None
        run_start = 0
        # One sentinel past the row end flushes the final run.
        for cx in range(len(row) + 1):
            ch = row[cx] if cx < len(row) else "."
            colored = ch != "." and ch in colors
            if colored and ch == run_char:
                continue
            if run_char is not None:
                canvas.create_rectangle(
                    x + run_start * scale, y + ry * scale,
                    x + cx * scale, y + (ry + 1) * scale,
                    fill=colors[run_char], outline="",
                )
            run_char = ch if colored else None
            run_start = cx


def photo_image(root: tk.Misc, palette: str = "neon", frame: int = 0) -> tk.PhotoImage | None:
    """Render a sprite frame to a tk.PhotoImage (for window icons).

    Returns None when the image cannot be built (e.g. an interpreter without
    image support) — callers must tolerate that. The result is kept alive at
    module level so Tk cannot garbage-collect it out from under iconphoto().
    """
    try:
        rows = current().frames[frame % len(current().frames)]
        colors = _PALETTES.get(palette, _PALETTES["neon"])
        width, height = sprite_size()
        photo = tk.PhotoImage(master=root, width=width, height=height)
        for ry, row in enumerate(rows):
            for cx, ch in enumerate(row):
                if ch != "." and ch in colors:
                    photo.put(colors[ch], to=(cx, ry))
        _ICONS.append(photo)
        return photo
    except tk.TclError:
        return None


def set_window_icon(window: tk.Tk | tk.Toplevel) -> None:
    """Give a window the mascot icon where the platform supports it.

    iconphoto() is a no-op on macOS (the dock icon comes from the app
    bundle) but works on Windows/X11; any TclError is swallowed so the
    mascot can never break window startup.
    """
    photo = photo_image(window, "neon", 0)
    if photo is None:
        return
    with contextlib.suppress(tk.TclError):
        window.iconphoto(True, photo)
