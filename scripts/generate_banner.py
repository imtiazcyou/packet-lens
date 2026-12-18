#!/usr/bin/env python3
"""
Generate PacketLens 1280x640 professional GitHub & OG banner.
Palette: Deep Carbon (#0E1211), Warm Slate (#151B1A), Teal (#14B8A6 / #0F766E),
Warm Amber (#D97706), Crimson (#DC2626), Brass Gold (#C5A059). ZERO PURPLE.
"""
import math
import os
import shutil
from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 640
BG = (14, 18, 17)
CARD = (21, 27, 26)
CARD_ALT = (26, 34, 32)
BORDER = (38, 50, 47)
INK = (242, 244, 242)
MUTED = (140, 154, 150)
TEAL = (20, 184, 166)
TEAL_DEEP = (15, 118, 110)
AMBER = (217, 119, 6)
CRIMSON = (220, 38, 38)
GOLD = (197, 160, 89)
GRID = (24, 32, 30)

def find_font(candidates, size):
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()

SANS_BOLD = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf",
]
SANS_REG = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
]
MONO_BOLD = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
]
MONO_REG = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
]

img = Image.new("RGB", (W, H), BG)
draw = ImageDraw.Draw(img)

# Subtle editorial telemetry grid
for x in range(0, W, 40):
    draw.line([(x, 0), (x, H)], fill=GRID, width=1)
for y in range(0, H, 40):
    draw.line([(0, y), (W, y)], fill=GRID, width=1)

# Subtle top-right and bottom-left warm/teal radial glow (no purple!)
overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
od = ImageDraw.Draw(overlay)
for r in range(360, 0, -12):
    alpha = int(14 * (1 - r / 360) ** 2)
    od.ellipse([960 - r, 110 - r, 960 + r, 110 + r], fill=(20, 184, 166, alpha))
for r in range(280, 0, -12):
    alpha = int(10 * (1 - r / 280) ** 2)
    od.ellipse([140 - r, 580 - r, 140 + r, 580 + r], fill=(197, 160, 89, alpha))
img = Image.alpha_composite(img.convert("RGBA"), overlay).convert("RGB")
draw = ImageDraw.Draw(img)

# Top accent hairline
draw.rectangle([0, 0, W, 4], fill=TEAL)

# Fonts
f_eyebrow = find_font(MONO_BOLD, 16)
f_title = find_font(SANS_BOLD, 66)
f_sub = find_font(SANS_REG, 22)
f_pill = find_font(MONO_BOLD, 15)
f_card_lbl = find_font(MONO_REG, 13)
f_card_val = find_font(SANS_BOLD, 20)
f_mono_sm = find_font(MONO_REG, 14)
f_mono_b = find_font(MONO_BOLD, 14)
f_footer = find_font(MONO_REG, 15)

# Left column: Brand & Title
lx = 68

# Eyebrow badge
eb_text = "100% CLIENT-SIDE  ·  ZERO INSTALL"
eb_bbox = draw.textbbox((0, 0), eb_text, font=f_eyebrow)
eb_w = (eb_bbox[2] - eb_bbox[0]) + 52
draw.rounded_rectangle([lx, 62, lx + eb_w, 94], radius=6, fill=(18, 42, 39), outline=TEAL_DEEP, width=1)
draw.ellipse([lx + 14, 73, lx + 24, 83], fill=TEAL)
draw.text((lx + 34, 69), eb_text, font=f_eyebrow, fill=TEAL)

# Main Title
draw.text((lx, 118), "PacketLens", font=f_title, fill=INK)

# Subtitle
draw.text((lx, 206), "Browser PCAP, PCAPNG & HAR", font=f_sub, fill=(215, 224, 220))
draw.text((lx, 238), "Network Traffic & Security Analyzer", font=f_sub, fill=MUTED)

# Feature pills (2 rows)
pills = [
    ("PCAP / PCAPNG", TEAL, (18, 40, 38)),
    ("HAR 1.2", GOLD, (40, 34, 22)),
    ("DNS & TLS SNI", TEAL, (18, 40, 38)),
    ("BEACON & ANOMALY ALERTS", AMBER, (44, 30, 14)),
]
px, py = lx, 296
for label, fg, bg in pills:
    bbox = draw.textbbox((0, 0), label, font=f_pill)
    pw = (bbox[2] - bbox[0]) + 28
    if px + pw > 620:
        px = lx
        py += 42
    draw.rounded_rectangle([px, py, px + pw, py + 32], radius=6, fill=bg, outline=fg, width=1)
    draw.text((px + 14, py + 7), label, font=f_pill, fill=fg)
    px += pw + 12

# Bottom left metrics strip
stat_y = 415
stats = [
    ("PARSERS", "L2-L7 Binary", TEAL),
    ("PRIVACY", "Local Only", GOLD),
    ("EXPORTS", "JSON + CSV", INK),
]
sx = lx
for lbl, val, col in stats:
    draw.rounded_rectangle([sx, stat_y, sx + 174, stat_y + 78], radius=8, fill=CARD, outline=BORDER, width=1)
    draw.text((sx + 16, stat_y + 15), lbl, font=f_card_lbl, fill=MUTED)
    draw.text((sx + 16, stat_y + 40), val, font=f_card_val, fill=col)
    sx += 188

# Right column: Telemetry Dashboard Mockup Card
rx, ry, rw, rh = 660, 56, 556, 488
draw.rounded_rectangle([rx, ry, rx + rw, ry + rh], radius=14, fill=CARD, outline=BORDER, width=2)

# Card header bar
draw.rounded_rectangle([rx + 1, ry + 1, rx + rw - 1, ry + 48], radius=12, fill=CARD_ALT)
draw.line([(rx, ry + 48), (rx + rw, ry + 48)], fill=BORDER, width=1)
draw.ellipse([rx + 18, ry + 18, rx + 29, ry + 29], fill=CRIMSON)
draw.ellipse([rx + 36, ry + 18, rx + 47, ry + 29], fill=AMBER)
draw.ellipse([rx + 54, ry + 18, rx + 65, ry + 29], fill=TEAL)
draw.text((rx + 82, ry + 16), "suspicious-c2-beacon.pcap  ·  LIVE TELEMETRY", font=f_mono_b, fill=MUTED)

# Waveform / Traffic Timeline box
tx, ty, tw, th = rx + 22, ry + 68, rw - 44, 150
draw.rounded_rectangle([tx, ty, tx + tw, ty + th], radius=8, fill=(13, 17, 16), outline=BORDER, width=1)
draw.text((tx + 14, ty + 10), "TRAFFIC TIMELINE (PKTS / SEC)", font=f_card_lbl, fill=MUTED)
draw.text((tx + tw - 115, ty + 10), "PEAK 48 p/s", font=f_card_lbl, fill=TEAL)

# Gridlines inside chart
for gy in range(ty + 42, ty + th - 14, 28):
    draw.line([(tx + 14, gy), (tx + tw - 14, gy)], fill=(25, 34, 32), width=1)

# Bars + Sparkline
bars = [12, 18, 10, 42, 14, 11, 39, 13, 15, 45, 16, 12, 41, 14, 11, 44, 15, 10, 40, 18, 12, 43, 16, 14]
bw = (tw - 36) / len(bars)
pts = []
for i, val in enumerate(bars):
    bx0 = tx + 18 + i * bw + 2
    bx1 = bx0 + bw - 5
    bh = int((val / 50.0) * 84)
    by1 = ty + th - 14
    by0 = by1 - bh
    bar_col = AMBER if val >= 38 else TEAL_DEEP
    draw.rounded_rectangle([bx0, by0, bx1, by1], radius=2, fill=bar_col)
    pts.append(((bx0 + bx1) / 2, by0))

for i in range(len(pts) - 1):
    draw.line([pts[i], pts[i + 1]], fill=TEAL, width=2)
for px_pt, py_pt in pts:
    if py_pt < ty + 70:
        draw.ellipse([px_pt - 3.5, py_pt - 3.5, px_pt + 3.5, py_pt + 3.5], fill=AMBER)

# Protocol Breakdown strip
pb_y = ty + th + 18
draw.text((tx, pb_y), "PROTOCOL BREAKDOWN", font=f_card_lbl, fill=MUTED)
bar_y = pb_y + 22
bar_h = 14
segments = [
    ("TLS 46%", 0.46, TEAL),
    ("DNS 24%", 0.24, GOLD),
    ("TCP 18%", 0.18, AMBER),
    ("HTTP 12%", 0.12, CRIMSON),
]
cur_x = tx
for _, frac, col in segments:
    seg_w = int(tw * frac)
    draw.rectangle([cur_x, bar_y, cur_x + seg_w - 2, bar_y + bar_h], fill=col)
    cur_x += seg_w

leg_x = tx
leg_y = bar_y + 22
for lbl, _, col in segments:
    draw.rectangle([leg_x, leg_y + 3, leg_x + 10, leg_y + 13], fill=col)
    draw.text((leg_x + 16, leg_y), lbl, font=f_mono_sm, fill=(200, 210, 206))
    leg_x += 128

# Defensive Alerts panel inside card
al_y = leg_y + 34
draw.text((tx, al_y), "DEFENSIVE SECURITY ALERTS", font=f_card_lbl, fill=MUTED)
alerts = [
    ("HIGH", CRIMSON, (48, 18, 18), "Periodic Beaconing -> 198.51.100.77:4444 (5.0s)"),
    ("HIGH", CRIMSON, (48, 18, 18), "High-Entropy DNS TXT Query (H=3.94, len=32)"),
    ("MED ", AMBER, (46, 30, 14), "Cleartext HTTP Basic Auth -> legacy-portal.example"),
]
ay = al_y + 22
for sev, col, bg, msg in alerts:
    draw.rounded_rectangle([tx, ay, tx + tw, ay + 40], radius=6, fill=CARD_ALT, outline=BORDER, width=1)
    draw.rounded_rectangle([tx + 10, ay + 8, tx + 64, ay + 32], radius=4, fill=bg, outline=col, width=1)
    draw.text((tx + 18, ay + 12), sev, font=f_mono_b, fill=col)
    draw.text((tx + 76, ay + 12), msg, font=f_mono_sm, fill=INK)
    ay += 48

# Footer brand bar
draw.line([(lx, H - 64), (W - lx, H - 64)], fill=BORDER, width=1)
draw.text((lx, H - 44), "MD IMTIAZ  ·  Build Smart. Stay Secure. Think Ahead. Keep Innovating.", font=f_footer, fill=GOLD)
gh_text = "github.com/imtiazcyou/packet-lens"
gh_bbox = draw.textbbox((0, 0), gh_text, font=f_footer)
gh_w = gh_bbox[2] - gh_bbox[0]
draw.text((W - lx - gh_w, H - 44), gh_text, font=f_footer, fill=MUTED)

out1 = "/workspace/packet-lens/assets/banner.png"
out2 = "/workspace/packet-lens/docs/assets/banner.png"
os.makedirs(os.path.dirname(out1), exist_ok=True)
os.makedirs(os.path.dirname(out2), exist_ok=True)
img.save(out1, "PNG", optimize=True)
shutil.copyfile(out1, out2)
print(f"Saved banner {W}x{H} to {out1} and {out2}")
