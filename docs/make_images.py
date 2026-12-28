"""Generate tutorial images for the stegolinopy docs (Pillow).
Last updated: 2026-12-27 18:51

What it is for:
    Renders the illustrative pictures used by docs/tutorial.md: the main
    window (gradient hero banner, five-tab notebook), the protocol dataflow
    animation, the hexdump/layer-tree analysis pane, and the architecture
    diagram. Every color comes from the real runtime palette
    (stegolinopy.gui_theme) and the mascot sprite from stegolinopy.gui_mascot,
    so the mockups track the shipped GUI instead of drifting from it. Pillow
    is a docs-only tool dependency — the package itself stays zero-dependency.

Flow:
    Each draw_* function returns a PIL Image; main() saves them as PNGs into
    docs/img/. Run: .venv/bin/python docs/make_images.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from PIL import Image, ImageDraw, ImageFont

from stegolinopy import __version__, gui, gui_mascot, gui_theme
from stegolinopy.translations_en import TABLE as EN

MENLO = "/System/Library/Fonts/Menlo.ttc"
EMOJI = "/System/Library/Fonts/Apple Color Emoji.ttc"
#: Apple Color Emoji is a bitmap-strike font: only fixed sizes load.
EMOJI_SIZES = (20, 32, 64, 160)


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    try:
        # Menlo.ttc is a collection: face 0 is Regular, face 1 is Bold.
        return ImageFont.truetype(MENLO, size, index=1 if bold else 0)
    except OSError:
        return ImageFont.load_default()


def emoji_font(size: int = 20) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(EMOJI, size)
    except OSError:
        return font(size)


def rgb(color: str) -> tuple[int, int, int]:
    """A '#rrggbb' string as an RGB tuple (Pillow also takes str, but tuples
    keep the arithmetic in draw_dino explicit)."""
    color = color.lstrip("#")
    return tuple(int(color[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]


def draw_dino(d: ImageDraw.ImageDraw, x: int, y: int, scale: int,
              frame: int = 0, palette: str = "neon") -> None:
    """Blit one mascot frame as scale-sized rectangles (the sprite data is
    private in gui_mascot on purpose; the docs tool reads it directly)."""
    pal = gui_mascot._PALETTES[palette]
    for row_i, row in enumerate(gui_mascot._FRAMES[frame]):
        for col_i, ch in enumerate(row):
            color = pal.get(ch)
            if color:
                d.rectangle(
                    [x + col_i * scale, y + row_i * scale,
                     x + (col_i + 1) * scale - 1, y + (row_i + 1) * scale - 1],
                    fill=color,
                )


def draw_prefix(d: ImageDraw.ImageDraw, x: int, y: int, prefix: str, text: str,
                font_obj: ImageFont.FreeTypeFont, emoji: ImageFont.FreeTypeFont,
                fill: str) -> int:
    """Draw 'glyph text' with two fonts; returns the x after the text."""
    if prefix:
        d.text((x, y - 4), prefix, font=emoji, embedded_color=True)
        x += 26
    d.text((x, y), text, font=font_obj, fill=fill)
    return x + d.textlength(text, font=font_obj)


def card(d: ImageDraw.ImageDraw, box: list[int], title: str,
         title_fill: str) -> None:
    """A LabelFrame-style card: hairline border + muted title."""
    d.rounded_rectangle(box, radius=8, outline=gui_theme.BORDER, width=1)
    d.text((box[0] + 12, box[1] - 8), title, font=font(13, bold=True), fill=title_fill)


def draw_gui() -> Image.Image:
    """Mockup of the stegolinopy main window: hero banner + five tabs."""
    w, h = 1080, 760
    img = Image.new("RGB", (w, h), gui_theme.BG)
    d = ImageDraw.Draw(img)

    # ---- hero banner: gradient strip, brand, tagline, chip, mascot --------
    banner_h = 76
    step = 8
    accent = rgb(gui_theme.ACCENT)
    accent2 = rgb(gui_theme.ACCENT_2)
    for i in range((w + step - 1) // step):
        t = i / max(1, (w + step - 1) // step - 1)
        mix = tuple(int(a + (b - a) * t) for a, b in zip(accent, accent2, strict=True))
        d.rectangle([i * step, 0, min(i * step + step, w), banner_h], fill=mix)
    shadow = tuple(int(c * 0.6) for c in rgb(gui_theme.ACCENT_DARK))
    d.text((18, 15), EN["app_title"], font=font(20, bold=True), fill=shadow)
    d.text((16, 13), EN["app_title"], font=font(20, bold=True), fill="#ffffff")
    d.text((17, 48), EN["tagline"], font=font(13), fill="#e0e7ff")
    # silhouette mascot on the right + version chip to its left
    dino_w = gui_mascot.sprite_size()[0]
    dino_x = w - dino_w * 3 - 16
    draw_dino(d, dino_x, (banner_h - 36) // 2, 3, palette="silhouette")
    chip_cx = dino_x - 46
    d.rounded_rectangle([chip_cx - 34, banner_h // 2 - 12, chip_cx + 34, banner_h // 2 + 12],
                        radius=10, fill="#ffffff")
    tw = d.textlength(f"v{__version__}", font=font(13, bold=True))
    d.text((chip_cx - tw / 2, banner_h // 2 - 8), f"v{__version__}",
           font=font(13, bold=True), fill=gui_theme.ACCENT)

    # ---- top bar: language + theme toggle, right-aligned ------------------
    d.rounded_rectangle([w - 210, banner_h + 8, w - 110, banner_h + 36], radius=6,
                        outline=gui_theme.BORDER, width=1)
    d.text((w - 200, banner_h + 13), "English  ▾", font=font(13), fill=gui_theme.TEXT)
    d.rounded_rectangle([w - 96, banner_h + 8, w - 16, banner_h + 36], radius=6,
                        outline=gui_theme.BORDER, width=1)
    draw_prefix(d, w - 88, banner_h + 11, gui._TOOL_ICON["theme"], "Theme",
                font(13), emoji_font(), gui_theme.TEXT)

    # ---- notebook tabs (emoji prefixes, active tab tinted) ----------------
    tabs = [("tab_scan", True), ("tab_analysis", False), ("tab_cve", False),
            ("tab_devices", False), ("tab_tools", False)]
    tab_x = 12
    for key, active in tabs:
        label = f"{gui._TAB_ICON[key]} {EN[key]}"
        tw = d.textlength(EN[key], font=font(14, bold=active))
        d.rounded_rectangle([tab_x, banner_h + 46, tab_x + tw + 58, banner_h + 76],
                            radius=6,
                            fill=gui_theme.CARD if active else gui_theme.BG,
                            outline=gui_theme.BORDER if not active else gui_theme.ACCENT)
        d.text((tab_x + 10, banner_h + 52), gui._TAB_ICON[key], font=emoji_font(),
               embedded_color=True)
        d.text((tab_x + 38, banner_h + 53), EN[key], font=font(14, bold=active),
               fill=gui_theme.TEXT if active else gui_theme.TEXT_MUTED)
        tab_x += tw + 68
    body_y = banner_h + 88

    # ---- connection card ------------------------------------------------
    conn = [14, body_y + 12, w - 14, body_y + 108]
    card(d, conn, EN["connection_frame"], gui_theme.ACCENT_DARK)
    fields = [("Targets:", "127.0.0.1"), ("Ports:", "22,80,443"),
              ("Timeout (s):", "2.0"), ("Concurrency:", "64")]
    x = 28
    for label, value in fields:
        d.text((x, body_y + 40), label, font=font(13), fill=gui_theme.TEXT_MUTED)
        lw = d.textlength(label, font=font(13))
        d.rectangle([x + lw + 8, body_y + 36, x + lw + 8 + 170, body_y + 62],
                    outline=gui_theme.BORDER, width=1, fill=gui_theme.CARD)
        d.text((x + lw + 16, body_y + 40), value, font=font(13),
               fill=gui_theme.SEVERITY_COLORS["info"])
        x += lw + 8 + 170 + 24

    # ---- modules + buttons ------------------------------------------------
    my = body_y + 128
    d.text((16, my), EN["modules_frame"], font=font(13, bold=True), fill=gui_theme.ACCENT_DARK)
    x = 16 + d.textlength(EN["modules_frame"], font=font(13, bold=True)) + 24
    mods = ["banner", "httpprobe", "tlsprobe", "portscan", "icmp", "snmp", "cve",
            "mqttprobe", "wol"]
    for m in mods:
        d.rectangle([x, my + 2, x + 14, my + 16], outline=gui_theme.ACCENT, width=2)
        d.text((x + 20, my), m, font=font(13), fill=gui_theme.TEXT)
        x += d.textlength(m, font=font(13)) + 24

    by = my + 34
    x = 16
    for key in ("start_scan", "stop", "self_test", "run_tests", "flow", "analyze",
                "export_json", "history"):
        label = f"{gui._TOOL_ICON.get(key, '')} {EN[key]}".strip()
        tw = d.textlength(EN[key], font=font(13))
        d.rounded_rectangle([x, by, x + tw + 56, by + 30], radius=6,
                            outline=gui_theme.ACCENT, width=2)
        d.text((x + 10, by + 5), gui._TOOL_ICON.get(key, ""), font=emoji_font(20),
               embedded_color=True)
        d.text((x + 36, by + 7), EN[key], font=font(13), fill=gui_theme.TEXT)
        x += tw + 66

    # ---- filter bar with severity chips -------------------------------------
    fy = by + 46
    d.text((16, fy + 4), EN["filter_label"], font=font(13), fill=gui_theme.TEXT_MUTED)
    d.rectangle([110, fy, 420, fy + 26], outline=gui_theme.BORDER, width=1, fill=gui_theme.CARD)
    counts = {"info": 12, "low": 3, "medium": 1, "high": 2}
    x = 440
    for sev, count in counts.items():
        label = f"{sev} {count}"
        tw = d.textlength(label, font=font(13, bold=True))
        d.rounded_rectangle([x, fy, x + tw + 28, fy + 26], radius=13,
                            fill=gui_theme.SEVERITY_TINTS[sev],
                            outline=gui_theme.SEVERITY_COLORS[sev])
        d.text((x + 14, fy + 4), label, font=font(13, bold=True),
               fill=gui_theme.SEVERITY_COLORS[sev])
        x += tw + 38

    # ---- findings table ------------------------------------------------------
    ty = fy + 40
    headers = ["Severity", "Module", "OSI", "Target", "Capture", "Frames", "Summary"]
    widths = [90, 100, 60, 200, 80, 70, 330]
    d.rectangle([14, ty, w - 14, ty + 30], fill=gui_theme.CARD)
    x = 22
    for header, col_w in zip(headers, widths, strict=True):
        d.text((x, ty + 7), header, font=font(13, bold=True), fill=gui_theme.TEXT_MUTED)
        x += col_w + 12
    rows = [
        ("info", "banner", "L7", "127.0.0.1:22", "20 B", "2", "banner: SSH-2.0-OpenSSH_10.3"),
        ("info", "portscan", "L4", "127.0.0.1:22", "-", "-", "port 22 is open"),
        ("high", "cve", "L7", "example.com:443", "-", "-", "CVE-2026-0001: critical TLS flaw"),
        ("low", "tlsprobe", "L7", "example.com:443", "2492 B", "6", "TLS cert expires in 30 days"),
        ("info", "dnsprobe", "L7", "example.com:53", "48 B", "1", "A record: 93.184.216.34"),
    ]
    ry = ty + 30
    for i, row in enumerate(rows):
        d.rectangle([14, ry, w - 14, ry + 26],
                    fill=gui_theme.BG if i % 2 == 0 else gui_theme.ROW_ZEBRA)
        x = 22
        for j, (cell, col_w) in enumerate(zip(row, widths, strict=True)):
            color = gui_theme.SEVERITY_COLORS[row[0]] if j == 0 else gui_theme.TEXT
            d.text((x, ry + 5), cell, font=font(12), fill=color)
            x += col_w + 12
        ry += 26

    # ---- activity canvas: neon dino + sparkline + progress bar -------------------
    ay = ry + 14
    d.rectangle([14, ay, w - 14, h - 14], fill=gui_theme.CANVAS_BG)
    draw_dino(d, 30, ay + 14, 3, palette="neon")
    d.text((30 + dino_w * 3 + 16, ay + 20), EN["stego_intro"], font=font(12), fill="#eceff1")
    # sparkline riding above the progress bar
    samples = [0, 2, 5, 9, 12, 14, 16, 16, 18]
    x0, x1 = w - 320, w - 30
    base = ay + 78
    points = []
    for i, value in enumerate(samples):
        points.append((x0 + int((x1 - x0) * i / (len(samples) - 1)),
                       base - int(22 * value / max(samples))))
    d.line(points, fill="#4fc3f7", width=2)
    d.rectangle([x0, base + 4, x1, base + 18], outline="#546e7a", fill="#37474f")
    d.rectangle([x0, base + 4, x0 + int((x1 - x0) * 0.7), base + 18], fill="#66bb6a")
    d.text(((x0 + x1) // 2 - 60, base + 22), EN["stego_findings"].format(count=18),
           font=font(12, bold=True), fill="#eceff1")
    return img


def draw_flow() -> Image.Image:
    """Mockup of the protocol dataflow animation window."""
    w, h = 980, 620
    img = Image.new("RGB", (w, h), gui_theme.BG)
    d = ImageDraw.Draw(img)

    d.rectangle([0, 0, w, 40], fill=gui_theme.CARD)
    d.text((14, 10), "stegolinopy - protocol dataflow", font=font(16, bold=True),
           fill=gui_theme.TEXT)

    lanes = [("Client", gui_theme.ACCENT_DARK), ("Server", gui_theme.SEVERITY_COLORS["info"])]
    lane_y = {"Client": 120, "Server": 320}
    for name, color in lanes:
        y = lane_y[name]
        d.text((30, y - 30), name, font=font(16, bold=True), fill=color)
        d.line([30, y + 20, w - 30, y + 20], fill=color, width=2)

    steps = [
        ("DNS", 160), ("TCP", 300), ("TCP", 440),
        ("TLS", 560), ("TLS", 680), ("TLS", 780),
    ]
    for lane, x in steps:
        color = gui_theme.LANE_COLORS[lane]
        y_top, y_bot = lane_y["Client"] + 20, lane_y["Server"] + 20
        d.line([x, y_top, x, y_bot], fill=color, width=2)
        d.polygon([(x - 5, y_bot - 10), (x + 5, y_bot - 10), (x, y_bot)], fill=color)
        d.text((x + 8, (y_top + y_bot) // 2 - 8), lane, font=font(11), fill=color)

    d.rectangle([30, h - 60, 560, h - 24], outline=gui_theme.BORDER, width=1, fill=gui_theme.CARD)
    for i, lbl in enumerate(["Play", "Pause", "Step", "Reset", "Speed: 1.0x"]):
        d.text((46 + i * 100, h - 50), lbl, font=font(13), fill=gui_theme.TEXT)
    return img


def draw_analysis() -> Image.Image:
    """Mockup of the byte-level analysis pane (hexdump + layer tree)."""
    w, h = 900, 520
    img = Image.new("RGB", (w, h), gui_theme.BG)
    d = ImageDraw.Draw(img)

    d.rectangle([0, 0, w, 36], fill=gui_theme.CARD)
    d.text((14, 8), "Protocol analysis - TLS capture", font=font(15, bold=True),
           fill=gui_theme.TEXT)

    d.rectangle([20, 50, 430, h - 20], outline=gui_theme.BORDER, width=1, fill=gui_theme.CARD)
    d.text((30, 58), "Hexdump", font=font(13, bold=True), fill=gui_theme.ACCENT_DARK)
    lines = [
        "00000000  16 03 03 00 2c 03 03 00  01 00 00 00 28 03 03",
        "00000010  00 01 03 03 00 00 1e 13  01 00 00 9a 03 03",
    ]
    y = 84
    for ln in lines:
        d.text((30, y), ln, font=font(12), fill=gui_theme.SEVERITY_COLORS["info"])
        y += 18

    d.rectangle([440, 50, w - 20, h - 20], outline=gui_theme.BORDER, width=1, fill=gui_theme.CARD)
    d.text((450, 58), "Layer tree", font=font(13, bold=True), fill=gui_theme.ACCENT_DARK)
    tree = [
        (0, "[TLS Stream]"),
        (1, "Record (Handshake)"),
        (2, "Handshake (ClientHello)"),
        (3, "Version = TLS 1.2"),
        (3, "Random = 0000..."),
        (3, "Extension: server_name = example.com"),
        (2, "Handshake (ServerHello)"),
        (1, "Record (ChangeCipherSpec)"),
    ]
    y = 84
    for indent, text in tree:
        if text.startswith("["):
            color = gui_theme.SEVERITY_COLORS["medium"]
        elif text.startswith(("Record", "Handshake")):
            color = gui_theme.TEXT
        else:
            color = gui_theme.TEXT_MUTED
        d.text((454 + indent * 18, y), text, font=font(12), fill=color)
        y += 22
    return img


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
    for name, fn in [
        ("gui.png", draw_gui),
        ("flow.png", draw_flow),
        ("analysis.png", draw_analysis),
        ("architecture.png", draw_architecture),
    ]:
        img = fn()
        img.save(os.path.join(out, name))
        print("wrote", os.path.join(out, name), img.size)


if __name__ == "__main__":
    main()
