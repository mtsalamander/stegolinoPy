"""Pixel-art mascot personalities: the brand faces of stegolinopy, drawn in code.
Last updated: 2026-12-28 08:05

What it is for:
    Three retro pixel-art personalities that gallop while a scan runs (the
    scan-activity strip), front the gradient hero banners, and supply the
    window icon: the classic stegosaurus, a fast and feisty tyrannosaurus,
    and a slow, sleepy diplodocus. Each personality is plain data (a list of
    character-grid frames plus behavior parameters), so non-GUI tooling
    (docs/make_images.py) can render it with Pillow too, and the renderer
    merges horizontal pixel runs into single canvas rectangles so the gallop
    animation stays smooth.

Flow:
    PERSONALITIES[name] is one Personality: its frames are grids of rows,
    each character mapping to a color in PALETTES ("neon" reads on the
    always-dark activity canvas, "silhouette" on the gradient hero banners).
    The Tools-tab mascot button cycles through them via set_personality();
    frame_count()/sprite_size()/draw()/photo_image() all follow the current
    personality, so every consumer (activity strip, both hero banners, the
    window icon) switches together.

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
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Sprite data
# ---------------------------------------------------------------------------
# Anatomy (side view, facing left): a small low head with an eye (O) and a
# one-pixel notch separating it from the high arched back; four back plates
# (^) along the back; a lighter belly band (b); four legs (front pair + hind
# pair) whose pose changes per frame; a tapering tail on the right ending in
# the thagomizer spikes (T), wagging between frames.

_STEGO_FRAMES: list[list[str]] = [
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

# T-Rex: a big low-slung head with an open mouth (the notched jaw row reads as
# teeth), a tiny arm stub dangling off the chest, two striding legs and a
# thick wagging tail. The gallop cycle alternates the stride: near leg
# forward -> gathered -> flight (legs tucked) -> mid-stride.
_TREX_FRAMES: list[list[str]] = [
    # frame 0: near leg forward, far leg gathered, tail raised
    [
        "..................................",
        "..................................",
        "....######........................",
        "..############....................",
        ".##O###########...................",
        ".################.................",
        ".##.##.##.##.##..............#####",
        "..##################....#########.",
        "...##########################.....",
        "...###bbbbbbbb#####...............",
        "....##..##.##.....................",
        "........##.##.....................",
    ],
    # frame 1: legs gathered under the body, tail mid
    [
        "..................................",
        "..................................",
        "....######........................",
        "..############....................",
        ".##O###########...................",
        ".################.................",
        ".##.##.##.##.##...................",
        "..##################..........####",
        "...#############################..",
        "...###bbbbbbbb#####...............",
        "....##......##.##.................",
        "............##.##.................",
    ],
    # frame 2: flight phase, legs tucked, tail raised
    [
        "..................................",
        "..................................",
        "....######........................",
        "..############....................",
        ".##O###########...................",
        ".################.................",
        ".##.##.##.##.##..............#####",
        "..##################....#########.",
        "...##########################.....",
        "...###bbbbbbbb#####...............",
        "....##............................",
        "..................................",
    ],
    # frame 3: far leg forward, near leg gathered, tail mid
    [
        "..................................",
        "..................................",
        "....######........................",
        "..############....................",
        ".##O###########...................",
        ".################.................",
        ".##.##.##.##.##...................",
        "..##################..........####",
        "...#############################..",
        "...###bbbbbbbb#####...............",
        "....##....##.##...................",
        "..........##.##...................",
    ],
]

# Diplodocus: a small head on a long diagonal neck, a columnar body, four
# pillar legs and a tapering wagging tail. Same gallop rhythm as the stego.
_DIPLODOCUS_FRAMES: list[list[str]] = [
    # frame 0: front legs planted, hind legs gathered, tail raised
    [
        "####..............................",
        "##O#..............................",
        ".##...............................",
        "..##..............................",
        "...##.............................",
        "....################..........####",
        "....####bbbbbbbbb################.",
        ".....###############..............",
        ".......##.##...##.##..............",
        ".......##.##...##.##..............",
        ".......##.##...##.##..............",
        ".......##.##......................",
    ],
    # frame 1: front legs gathered, hind legs planted, tail mid
    [
        "####..............................",
        "##O#..............................",
        ".##...............................",
        "..##..............................",
        "...##.............................",
        "....################..............",
        "....####bbbbbbbbb#################",
        ".....###############..............",
        ".......##.##...##.##..............",
        ".......##.##...##.##..............",
        ".......##.##......................",
        "...............##.##..............",
    ],
    # frame 2: all four legs gathered (flight phase), tail raised
    [
        "####..............................",
        "##O#..............................",
        ".##...............................",
        "..##..............................",
        "...##.............................",
        "....################..........####",
        "....####bbbbbbbbb################.",
        ".....###############..............",
        ".......##.##...##.##..............",
        ".......##.##...##.##..............",
        "................................",
        "................................",
    ],
    # frame 3: front legs reaching, hind legs planted, tail mid
    [
        "####..............................",
        "##O#..............................",
        ".##...............................",
        "..##..............................",
        "...##.............................",
        "....################..............",
        "....####bbbbbbbbb#################",
        ".....###############..............",
        "......##.##...##.##...............",
        "......##.##...##.##...............",
        "......##.##...##.##...............",
        "......##.##.......................",
    ],
]

#: Back-compat alias: docs/make_images.py and the tests read _FRAMES directly;
#: it stays the classic stegosaurus regardless of the active personality.
_FRAMES = _STEGO_FRAMES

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
# Personalities
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Personality:
    """One selectable mascot: its sprite frames plus its behavior.

    frames is the 4-frame gallop cycle (12 rows each); tempo_ms is the
    animation tick while it gallops; notes are the mood glyphs that fly off
    while it gallops; react is the exclaim that pops above it when a
    high-severity finding lands; intro_key/label_key are the tr() keys for
    its self-introduction poem and its display name.
    """

    name: str
    frames: list[list[str]]
    tempo_ms: int
    notes: tuple[str, ...]
    react: str
    intro_key: str
    label_key: str


#: The selectable personalities, in cycle order.
_PERSONALITIES: dict[str, Personality] = {
    "stego": Personality(
        name="stego",
        frames=_FRAMES,
        tempo_ms=140,
        notes=("~", "*", "~"),
        react="!!",
        intro_key="stego_intro",
        label_key="personality.stego",
    ),
    "trex": Personality(
        name="trex",
        frames=_TREX_FRAMES,
        tempo_ms=90,
        notes=("!", "*", "!"),
        react="RAWRR!",
        intro_key="trex_intro",
        label_key="personality.trex",
    ),
    "diplodocus": Personality(
        name="diplodocus",
        frames=_DIPLODOCUS_FRAMES,
        tempo_ms=220,
        notes=("z", "Z", "z"),
        react="zZ\u2026",
        intro_key="diplodocus_intro",
        label_key="personality.diplodocus",
    ),
}

#: The active personality's name; set_personality() is the only writer.
_CURRENT = "stego"


def set_personality(name: str) -> None:
    """Make `name` the active mascot; an unknown name silently keeps the current one."""
    global _CURRENT
    if name in _PERSONALITIES:
        _CURRENT = name


def personality_names() -> list[str]:
    """The selectable personality names, in cycle order."""
    return [p.name for p in _PERSONALITIES.values()]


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
