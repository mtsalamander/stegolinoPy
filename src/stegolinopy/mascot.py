"""Pixel-art mascot personalities: the brand faces of stegolinopy, drawn in code.
Last updated: 2026-12-30 11:47

What it is for:
    The Tk-free sprite data behind the brand faces: three retro pixel-art
    personalities that gallop while a scan runs (the scan-activity strip),
    front the gradient hero banners, and supply the window icon — the
    classic stegosaurus, a fast and feisty tyrannosaurus, and a slow, sleepy
    diplodocus. Each personality is plain data (a list of character-grid
    frames plus behavior parameters), so non-GUI tooling (docs/make_images.py,
    the web backend's mascot payload) can render it too.

Flow:
    PERSONALITIES[name] is one Personality: its frames are grids of rows,
    each character mapping to a color in PALETTES ("neon" reads on the
    always-dark activity canvas, "silhouette" on the gradient hero banners).
    gui_mascot.py re-exports the same objects (the `is` identity matters) and
    keeps the stateful/drawing half — set_personality(), draw(),
    photo_image(), set_window_icon() — around them.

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

from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Sprite data
# ---------------------------------------------------------------------------
# Anatomy (side view, facing left): a small low head with an eye (O) and a
# one-pixel notch separating it from the high arched back; four back plates
# (^) along the back; a lighter belly band (b); four legs (front pair + hind
# pair) whose pose changes per frame; a tapering tail on the right ending in
# the thagomizer spikes (T), wagging between frames.

STEGO_FRAMES: list[list[str]] = [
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
TREX_FRAMES: list[list[str]] = [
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
DIPLODOCUS_FRAMES: list[list[str]] = [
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

# Two color mappers for the same grid: "neon" glows on the always-dark
# activity canvas; "silhouette" is a dark cut-out that reads on the bright
# gradient hero banner.
PALETTES: dict[str, dict[str, str]] = {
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
PERSONALITIES: dict[str, Personality] = {
    "stego": Personality(
        name="stego",
        frames=STEGO_FRAMES,
        tempo_ms=140,
        notes=("~", "*", "~"),
        react="!!",
        intro_key="stego_intro",
        label_key="personality.stego",
    ),
    "trex": Personality(
        name="trex",
        frames=TREX_FRAMES,
        tempo_ms=90,
        notes=("!", "*", "!"),
        react="RAWRR!",
        intro_key="trex_intro",
        label_key="personality.trex",
    ),
    "diplodocus": Personality(
        name="diplodocus",
        frames=DIPLODOCUS_FRAMES,
        tempo_ms=220,
        notes=("z", "Z", "z"),
        react="zZ\u2026",
        intro_key="diplodocus_intro",
        label_key="personality.diplodocus",
    ),
}

#: The personality active until set_personality() switches it.
DEFAULT_PERSONALITY = "stego"


def personality_names() -> list[str]:
    """The selectable personality names, in cycle order."""
    return [p.name for p in PERSONALITIES.values()]
