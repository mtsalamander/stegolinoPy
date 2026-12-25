"""Generate tutorial images for the stegolinopy docs (Pillow).
Last updated: 2026-12-25 00:53

What it is for:
    Renders the illustrative pictures used by docs/tutorial.md: the GUI
    layout, the dataflow animation, the hexdump/layer-tree analysis pane,
    and the architecture diagram. Pure-PIL drawing, no external assets.

Flow:
    Each draw_* function returns a PIL Image; main() saves them as PNGs
    into docs/img/. Run: python docs/make_images.py
"""

from PIL import Image, ImageDraw, ImageFont

MENLO = "/System/Library/Fonts/Menlo.ttc"
BG = "#1e1e2e"
FG = "#cdd6f4"
ACCENT = "#89b4fa"
GREEN = "#a6e3a1"
ORANGE = "#fab387"
GRAY = "#585b70"
PANEL = "#313244"


def font(size, bold=False):
    path = MENLO
    try:
        # Menlo.ttc is a collection: face 0 is Regular, face 1 is Bold.
        return ImageFont.truetype(path, size, index=1 if bold else 0)
    except OSError:
        return ImageFont.load_default()


def draw_gui():
    """Mockup of the stegolinopy GUI window."""
    W, H = 1000, 660
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.rectangle([0, 0, W, 46], fill=PANEL)
    d.text((14, 12), "stegolinopy - network scanner", font=font(16, bold=True), fill=FG)

    # Inputs row
    y = 60
    fields = [("Targets:", "127.0.0.1"), ("Ports:", "22,80,443,11434"),
              ("Timeout (s):", "2.0"), ("Concurrency:", "64")]
    x = 14
    for label, value in fields:
        d.text((x, y + 6), label, font=font(14), fill=FG)
        lw = d.textlength(label, font=font(14))
        d.rectangle([x + lw + 8, y, x + lw + 8 + 200, y + 28], outline=GRAY, width=1)
        d.text((x + lw + 16, y + 5), value, font=font(13), fill=GREEN)
        x += lw + 8 + 200 + 20

    # Module checkboxes
    d.text((14, y + 44), "Modules:", font=font(14), fill=FG)
    mods = ["banner", "httpprobe", "icmp", "portscan", "tlsprobe", "snmp", "arpscan", "cve"]
    x = 100
    for m in mods:
        d.rectangle([x, y + 42, x + 14, y + 56], outline=ACCENT, width=2)
        d.line([x + 3, y + 49, x + 11, y + 49], fill=ACCENT, width=2)
        d.text((x + 20, y + 42), m, font=font(13), fill=FG)
        x += d.textlength(m, font=font(13)) + 46

    # Buttons
    by = y + 76
    labels = ["Start Scan", "Stop", "Self-Test", "Run Tests", "Flow", "Analyze", "Clear", "Export JSON"]
    x = 14
    for lbl in labels:
        w = d.textlength(lbl, font=font(13)) + 24
        d.rounded_rectangle([x, by, x + w, by + 30], radius=6, outline=ACCENT, width=2)
        d.text((x + 12, by + 7), lbl, font=font(13), fill=FG)
        x += w + 10

    # Results table
    ty = by + 48
    headers = ["Severity", "Module", "Target", "Capture", "Frames", "Summary"]
    widths = [90, 110, 220, 80, 80, 380]
    d.rectangle([14, ty, W - 14, ty + 30], fill=PANEL)
    x = 20
    for h, w in zip(headers, widths, strict=True):
        d.text((x, ty + 7), h, font=font(13, bold=True), fill=FG)
        x += w + 10
    rows = [
        ("info", "banner", "127.0.0.1:22", "20 B", "2", "banner: SSH-2.0-OpenSSH_10.3"),
        ("info", "portscan", "127.0.0.1:22", "-", "-", "port 22 is open (127.0.0.1:22)"),
        ("info", "tlsprobe", "example.com:443", "2492 B", "6", "TLS cert for example.com issued by ..."),
    ]
    ry = ty + 30
    for i, row in enumerate(rows):
        fill = BG if i % 2 == 0 else "#181825"
        d.rectangle([14, ry, W - 14, ry + 26], fill=fill)
        x = 20
        for j, (cell, w) in enumerate(zip(row, widths, strict=True)):
            color = GREEN if j == 0 else FG
            d.text((x, ry + 5), cell, font=font(12), fill=color)
            x += w + 10
        ry += 26

    # Detail pane
    dy = ry + 14
    d.text((14, dy), "Details (double-click a row)", font=font(13, bold=True), fill=ACCENT)
    d.rectangle([14, dy + 22, W - 14, dy + 92], outline=GRAY, width=1)
    d.text((22, dy + 30), '{\n  "module": "tlsprobe",\n  "severity": "info",\n  "capture": "160303...",', font=font(12), fill=GRAY)

    # Analysis pane
    ay = dy + 104
    d.text((14, ay), "Protocol analysis (double-click a row with capture)", font=font(13, bold=True), fill=ACCENT)
    d.rectangle([14, ay + 22, 490, H - 40], outline=GRAY, width=1)
    d.rectangle([500, ay + 22, W - 14, H - 40], outline=GRAY, width=1)
    d.text((22, ay + 30), "00000000  16 03 03 00 01 00 00 00", font=font(12), fill=GREEN)
    d.text((22, ay + 48), "00000008  00 01 03 03 ...", font=font(12), fill=GREEN)
    d.text((508, ay + 30), "[TLS Stream]", font=font(12, bold=True), fill=ORANGE)
    d.text((520, ay + 48), "Record (Handshake)", font=font(12), fill=FG)
    d.text((532, ay + 66), "Handshake (ClientHello)", font=font(12), fill=FG)
    d.text((544, ay + 84), "Version = TLS 1.2", font=font(12), fill=GRAY)

    d.text((14, H - 28), "Ready", font=font(12), fill=GREEN)
    return img


def draw_flow():
    """Mockup of the protocol dataflow animation window."""
    W, H = 980, 620
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.rectangle([0, 0, W, 40], fill=PANEL)
    d.text((14, 10), "stegolinopy - protocol dataflow", font=font(16, bold=True), fill=FG)

    # Lanes
    lanes = [("Client", "#89b4fa"), ("Server", "#a6e3a1")]
    lane_y = {"Client": 120, "Server": 320}
    for name, color in lanes:
        y = lane_y[name]
        d.text((30, y - 30), name, font=font(16, bold=True), fill=color)
        d.line([30, y + 20, W - 30, y + 20], fill=color, width=2)

    # Steps
    steps = [
        ("TCP", "client->server", "SYN", 160),
        ("TCP", "server->client", "SYN-ACK", 300),
        ("TCP", "client->server", "ACK", 440),
        ("TLS", "client->server", "ClientHello", 560),
        ("TLS", "server->client", "ServerHello", 680),
        ("TLS", "server->client", "Certificate", 780),
    ]
    colors = {"TCP": "#a6e3a1", "TLS": "#fab387"}
    for lane, direction, label, x in steps:
        y0, y1 = lane_y["Client"] + 20, lane_y["Server"] + 20
        if direction == "client->server":
            y_top, y_bot = y0, y1
        else:
            y_top, y_bot = y1, y0
        d.line([x, y_top, x, y_bot], fill=colors[lane], width=2)
        if direction == "client->server":
            d.polygon([(x - 5, y_bot - 10), (x + 5, y_bot - 10), (x, y_bot)], fill=colors[lane])
        else:
            d.polygon([(x - 5, y_top + 10), (x + 5, y_top + 10), (x, y_top)], fill=colors[lane])
        d.text((x + 8, (y_top + y_bot) // 2 - 8), label, font=font(11), fill=colors[lane])

    # Controls
    d.rectangle([30, H - 60, 560, H - 24], outline=GRAY, width=1)
    for i, lbl in enumerate(["Play", "Pause", "Step", "Reset", "Speed: 1.0x"]):
        d.text((46 + i * 100, H - 50), lbl, font=font(13), fill=FG)
    return img


def draw_analysis():
    """Mockup of the byte-level analysis pane (hexdump + layer tree)."""
    W, H = 900, 520
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.rectangle([0, 0, W, 36], fill=PANEL)
    d.text((14, 8), "Protocol analysis - TLS capture", font=font(15, bold=True), fill=FG)

    # Hexdump side
    d.rectangle([20, 50, 430, H - 20], outline=GRAY, width=1)
    d.text((30, 58), "Hexdump", font=font(13, bold=True), fill=ACCENT)
    lines = [
        "00000000  16 03 03 00 2c 03 03 00  01 00 00 00 28 03 03",
        "00000010  ...",
    ]
    y = 84
    for ln in lines:
        d.text((30, y), ln, font=font(12), fill=GREEN)
        y += 18

    # Layer tree side
    d.rectangle([440, 50, W - 20, H - 20], outline=GRAY, width=1)
    d.text((450, 58), "Layer tree", font=font(13, bold=True), fill=ACCENT)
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
        color = ORANGE if text.startswith("[") else (FG if text.startswith("Record") or text.startswith("Handshake") else GRAY)
        d.text((454 + indent * 18, y), text, font=font(12), fill=color)
        y += 22
    return img


def draw_architecture():
    """Architecture diagram: layers and data flow."""
    W, H = 900, 560
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    boxes = [
        (60, 40, 380, 110, "core/", "models + module contract", ACCENT),
        (60, 150, 380, 220, "engine/", "target parsing + runner", GREEN),
        (60, 260, 380, 330, "modules/", "portscan banner httpprobe tlsprobe icmp snmp arpscan cve", ORANGE),
        (60, 370, 380, 440, "analysis/", "WireCapture tee proxy -> parser -> views", "#f9e2af"),
        (520, 150, 840, 220, "output/", "text / JSON reporters", GRAY),
        (520, 260, 840, 330, "gui.py", "Tkinter window", "#cba6f7"),
        (520, 370, 840, 440, "cli.py / gui_flow.py", "entry points", "#94e2d5"),
    ]
    for x0, y0, x1, y1, title, sub, color in boxes:
        d.rounded_rectangle([x0, y0, x1, y1], radius=8, outline=color, width=2)
        d.text((x0 + 14, y0 + 10), title, font=font(15, bold=True), fill=color)
        d.text((x0 + 14, y0 + 34), sub, font=font(12), fill=FG)

    arrows = [
        (380, 75, 520, 185),
        (380, 185, 520, 295),
        (380, 295, 520, 405),
        (380, 405, 520, 185),
    ]
    for x0, y0, x1, y1 in arrows:
        d.line([x0, y0, x1 - 12, y1], fill=GRAY, width=2)
        d.polygon([(x1 - 12, y1 - 5), (x1 - 12, y1 + 5), (x1, y1)], fill=GRAY)

    d.text((60, 480), "Data flow: parse_targets -> ScanRunner -> modules -> Finding(+capture) -> reporters/GUI", font=font(13), fill=FG)
    d.text((60, 505), "Extensibility: new scan type = one file in modules/ + one line in default_registry()", font=font(13), fill=FG)
    return img


def main():
    import os
    out = os.path.dirname(os.path.abspath(__file__)) + "/img"
    os.makedirs(out, exist_ok=True)
    for name, fn in [
        ("gui.png", draw_gui),
        ("flow.png", draw_flow),
        ("analysis.png", draw_analysis),
        ("architecture.png", draw_architecture),
    ]:
        img = fn()
        img.save(f"{out}/{name}")
        print("wrote", f"{out}/{name}", img.size)


if __name__ == "__main__":
    main()
