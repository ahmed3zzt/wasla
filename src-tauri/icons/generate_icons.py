#!/usr/bin/env python3
"""Generate Wasla icons: flat amber W on graphite, no gradients.
Run: python3 generate_icons.py  (needs Pillow)"""
from PIL import Image, ImageDraw, ImageFont
import os

HERE = os.path.dirname(os.path.abspath(__file__))
BG = (30, 32, 38, 255)       # #1e2026 graphite panel
FG = (232, 179, 75, 255)     # #e8b34b amber

def font(size):
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                 "C:/Windows/Fonts/segoeuib.ttf"):
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()

def draw(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = int(size * 0.22)
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=r, fill=BG)
    f = font(int(size * 0.62))
    d.text((size / 2, size / 2), "W", font=f, fill=FG, anchor="mm")
    return img

for name, size in [("32x32.png", 32), ("128x128.png", 128),
                   ("128x128@2x.png", 256), ("icon.png", 512)]:
    draw(size).save(os.path.join(HERE, name))
draw(256).save(os.path.join(HERE, "icon.ico"),
               sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64),
                      (128, 128), (256, 256)])
print("icons written to", HERE)
