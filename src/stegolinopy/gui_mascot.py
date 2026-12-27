"""Pixel-art stegosaurus mascot: the brand face of stegolinopy, drawn in code.
Last updated: 2026-12-27 17:56

What it is for:
    One retro pixel-art stegosaurus that gallops while a scan runs (the
    scan-activity strip), fronts the gradient hero banner, and supplies the
    window icon. The sprite is plain data (a list of character-grid frames)
    so non-GUI tooling (docs/make_images.py) can render it with Pillow too,
    and the renderer merges horizontal pixel runs into single canvas
    rectangles so the gallop animation stays smooth.

Flow:
    FRAMES[frame] is one grid of rows; each character maps to a color in
    PALETTES ("neon" reads on the always-dark activity canvas, "silhouette"
    on the gradient hero banner). draw() blits a frame onto any tk.Canvas at
    a scale factor; photo_image() converts the grid to a tk.PhotoImage for
    iconphoto(); set_window_icon() wires that up platform-safely.

Sprite grid legend (every frame is the same width, rows top to bottom):
    .  transparent        #  body             b  belly (lighter)
    ^  back plates        O  eye              T  thagomizer (tail spikes)
The four frames form one gallop cycle: the front and hind leg pairs
alternate between planted and gathered, with one flight frame where all
four legs tuck, while the tail wags raised -> mid -> lowered.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import contextlib
import tkinter as tk

# ---------------------------------------------------------------------------
# Sprite data
# ---------------------------------------------------------------------------
# Anatomy (side view, facing left): a small low head with an eye (O) and a
# one-pixel notch separating it from the high arched back; four back plates
# (^) along the back; a lighter belly band (b); four legs (front pair + hind
# pair) whose pose changes per frame; a tapering tail on the right ending in
# the thagomizer spikes (T), wagging between frames.

_FRAMES: list[list[str]] = [
    # frame 0: front legs planted, hind legs gathered, tail raised
    [
        ".........^...^...^...^..........",
        "........^^^.^^^.^^^.^^^.........",
        "......##################......TT",
        ".####.##################...#####",
        "##O############################.",
        "########bbbbbbbbbbbbbb##........",
        ".####.##bbbbbbbbbbbbbb##........",
        "......##################..........",
        ".......##.##......##.##.........",
        ".......##.##......##.##.........",
        ".......##.##......##.##.........",
        ".......##.##.....................",
    ],
    # frame 1: front legs gathered, hind legs planted, tail mid
    [
        ".........^...^...^...^..........",
        "........^^^.^^^.^^^.^^^.........",
        "......##################..........",
        ".####.##################.........",
        "##O#####################.......T",
        "########bbbbbbbbbbbbbb##########",
        ".####.##bbbbbbbbbbbbbb##.......T",
        "......##################..........",
        ".......##.##......##.##.........",
        ".......##.##......##.##.........",
        ".......##.##.....................",
        "..................##.##.........",
    ],
    # frame 2: all four legs gathered (flight phase), tail raised
    [
        ".........^...^...^...^..........",
        "........^^^.^^^.^^^.^^^.........",
        "......##################......TT",
        ".####.##################...#####",
        "##O############################.",
        "########bbbbbbbbbbbbbb##........",
        ".####.##bbbbbbbbbbbbbb##........",
        "......##################..........",
        ".......##.##......##.##.........",
        ".......##.##......##.##.........",
        "................................",
        "................................",
    ],
    # frame 3: front legs reaching, hind legs planted, tail mid
    [
        ".........^...^...^...^..........",
        "........^^^.^^^.^^^.^^^.........",
        "......##################..........",
        ".####.##################.........",
        "##O#####################.......T",
        "########bbbbbbbbbbbbbb##########",
        ".####.##bbbbbbbbbbbbbb##.......T",
        "......##################..........",
        "......##.##.......##.##.........",
        "......##.##.......##.##.........",
        "......##.##.......##.##.........",
        "......##.##.....................",
    ],
]

# Two color mappers for the same grid: "neon" glows on the always-dark
# activity canvas; "silhouette" is a dark cut-out that reads on the bright
# gradient hero banner.
_PALETTES: dict[str, dict[str, str]] = {
    "neon": {
        "#": "#818cf8",  # indigo-400 body
        "b": "#c7d2fe",  # indigo-200 belly
        "^": "#22d3ee",  # cyan-400 back plates
        "O": "#1e1b4b",  # indigo-950 eye
        "T": "#22d3ee",  # cyan-400 tail spikes
    },
    "silhouette": {
        "#": "#1e1b4b",  # deep indigo body
        "b": "#312e81",  # indigo-900 belly
        "^": "#e0e7ff",  # indigo-100 plates pop on the gradient
        "O": "#f8fafc",  # near-white eye
        "T": "#e0e7ff",  # indigo-100 tail spikes
    },
}

#: PhotoImages kept alive at module level: Tk garbage-collects unreferenced
#: PhotoImages, which would blank the window icon.
_ICONS: list[tk.PhotoImage] = []

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def frame_count() -> int:
    """Number of animation frames in the gallop cycle."""
    return len(_FRAMES)


def sprite_size() -> tuple[int, int]:
    """The (width, height) of one sprite frame in sprite pixels."""
    rows = _FRAMES[0]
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
    rows = _FRAMES[frame % len(_FRAMES)]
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
        rows = _FRAMES[frame % len(_FRAMES)]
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
