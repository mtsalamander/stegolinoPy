"""Generate the architecture diagram for the stegolinopy docs (Pillow).
Last updated: 2026-12-29

What it is for:
    Renders docs/img/architecture.png — the ONE tutorial picture that is a
    diagram rather than an app screen. The other three tutorial pictures
    (gui.png, flow.png, analysis.png) are REAL screenshots captured from
    the shipped app by scripts/capture_tutorial_screenshots.py; do not
    overwrite them with mockups. Every color comes from the real runtime
    palette (stegolinopy.gui_theme), so the diagram tracks the shipped GUI
    instead of drifting from it. Pillow is a docs-only tool dependency —
    the package itself stays zero-dependency.

Flow:
    draw_architecture() returns a PIL Image; main() saves it as PNG into
    docs/img/. Run: .venv/bin/python docs/make_images.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from PIL import Image, ImageDraw, ImageFont

from stegolinopy import gui_theme

MENLO = "/System/Library/Fonts/Menlo.ttc"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    try:
        # Menlo.ttc is a collection: face 0 is Regular, face 1 is Bold.
        return ImageFont.truetype(MENLO, size, index=1 if bold else 0)
    except OSError:
        return ImageFont.load_default()


def draw_architecture() -> Image.Image:
    """Architecture diagram: layers and data flow."""
    w, h = 900, 560
    img = Image.new("RGB", (w, h), gui_theme.BG)
    d = ImageDraw.Draw(img)

    boxes = [
        (60, 40, 380, 110, "core/", "models + module contract", gui_theme.ACCENT),
        (60, 150, 380, 220, "engine/", "target parsing + runner", gui_theme.SEVERITY_COLORS["info"]),
        (60, 260, 380, 330, "modules/", "24 modules: portscan tlsprobe wol ...",
         gui_theme.SEVERITY_COLORS["medium"]),
        (60, 370, 380, 440, "analysis/", "WireCapture tee proxy -> parser -> views",
         gui_theme.LANE_COLORS["DNS"]),
        (520, 150, 840, 220, "output/", "text / JSON / HTML reporters", gui_theme.TEXT_MUTED),
        (520, 260, 840, 330, "gui.py + gui_theme + gui_mascot", "five-tab Tk window, dark palette, dino",
         gui_theme.ACCENT_2),
        (520, 370, 840, 440, "cli.py / gui_flow.py", "entry points", gui_theme.LANE_COLORS["APP"]),
    ]
    for x0, y0, x1, y1, title, sub, color in boxes:
        d.rounded_rectangle([x0, y0, x1, y1], radius=8, outline=color, width=2)
        d.text((x0 + 14, y0 + 10), title, font=font(15, bold=True), fill=color)
        d.text((x0 + 14, y0 + 34), sub, font=font(12), fill=gui_theme.TEXT)

    arrows = [
        (380, 75, 520, 185),
        (380, 185, 520, 295),
        (380, 295, 520, 405),
        (380, 405, 520, 185),
    ]
    for x0, y0, x1, y1 in arrows:
        d.line([x0, y0, x1 - 12, y1], fill=gui_theme.BORDER, width=2)
        d.polygon([(x1 - 12, y1 - 5), (x1 - 12, y1 + 5), (x1, y1)], fill=gui_theme.BORDER)

    d.text((60, 480), "Data flow: parse_targets -> ScanRunner -> modules -> Finding(+capture) -> reporters/GUI",
           font=font(13), fill=gui_theme.TEXT)
    d.text((60, 505), "Extensibility: new scan type = one file in modules/ + one line in default_registry()",
           font=font(13), fill=gui_theme.TEXT)
    return img


def main() -> None:
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "img")
    os.makedirs(out, exist_ok=True)
    img = draw_architecture()
    img.save(os.path.join(out, "architecture.png"))
    print("wrote", os.path.join(out, "architecture.png"), img.size)


if __name__ == "__main__":
    main()
