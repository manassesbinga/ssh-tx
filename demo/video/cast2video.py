#!/usr/bin/env python3
"""Render an asciinema v2 .cast to MP4 and GIF (needs: python3-pyte, python3-pil, ffmpeg).

    cast2video.py in.cast out_basename [--fps 12] [--font-size 18] [--idle 2.5]

Produces out_basename.mp4 and out_basename.gif.
"""
import argparse
import json
import subprocess

import pyte
from PIL import Image, ImageDraw, ImageFont

MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FALLBACK_CHARS = set("⏳")

BG = (24, 26, 33)
FG = (220, 223, 228)
PALETTE = {
    "black": (40, 42, 54), "red": (230, 80, 80), "green": (80, 200, 110),
    "brown": (230, 190, 80), "yellow": (230, 190, 80), "blue": (90, 140, 240),
    "magenta": (200, 110, 220), "cyan": (80, 200, 210), "white": (220, 223, 228),
}
BRIGHT = {
    "black": (110, 115, 130), "red": (255, 110, 110), "green": (110, 235, 140),
    "brown": (255, 220, 110), "yellow": (255, 220, 110), "blue": (130, 170, 255),
    "magenta": (235, 140, 255), "cyan": (120, 235, 245), "white": (255, 255, 255),
}


def color(name, default, bold):
    if name == "default":
        return default
    if name.startswith("bright"):
        return BRIGHT.get(name[6:], default)
    if len(name) == 6:
        try:
            return tuple(int(name[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            return default
    return (BRIGHT if bold else PALETTE).get(name, default)


def load_events(path, idle):
    with open(path, encoding="utf-8") as fh:
        header = json.loads(fh.readline())
        events, last, shift = [], 0.0, 0.0
        for line in fh:
            line = line.strip()
            if not line:
                continue
            t, kind, data = json.loads(line)
            if kind != "o":
                continue
            gap = t - last
            if gap > idle:
                shift += gap - idle
            last = t
            events.append((t - shift, data))
    return header["width"], header["height"], events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cast")
    ap.add_argument("out")
    ap.add_argument("--fps", type=int, default=12)
    ap.add_argument("--font-size", type=int, default=18)
    ap.add_argument("--idle", type=float, default=2.5)
    ap.add_argument("--tail", type=float, default=4.0)
    args = ap.parse_args()

    cols, rows, events = load_events(args.cast, args.idle)
    screen = pyte.Screen(cols, rows)
    stream = pyte.ByteStream(screen)

    font = ImageFont.truetype(MONO, args.font_size)
    bold = ImageFont.truetype(MONO_BOLD, args.font_size)
    sans = ImageFont.truetype(SANS, args.font_size)
    cw = round(font.getlength("M"))
    ch = round(args.font_size * 1.3)
    pad = 20
    width = (cols * cw + 2 * pad + 1) // 2 * 2
    height = (rows * ch + 2 * pad + 1) // 2 * 2

    ffmpeg = subprocess.Popen(
        ["ffmpeg", "-loglevel", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
         "-s", f"{width}x{height}", "-r", str(args.fps), "-i", "-",
         "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-pix_fmt", "yuv420p",
         "-movflags", "+faststart", f"{args.out}.mp4"],
        stdin=subprocess.PIPE,
    )

    def render():
        img = Image.new("RGB", (width, height), BG)
        draw = ImageDraw.Draw(img)
        for y in range(rows):
            line = screen.buffer[y]
            for x in range(cols):
                c = line[x]
                if not c.data or c.data == " " and c.bg == "default" and not c.reverse:
                    continue
                fg = color(c.fg, FG, c.bold)
                bg = color(c.bg, BG, False)
                if c.reverse:
                    fg, bg = bg, fg
                px, py = pad + x * cw, pad + y * ch
                if bg != BG:
                    draw.rectangle([px, py, px + cw - 1, py + ch - 1], fill=bg)
                if c.data.strip():
                    f = sans if c.data in FALLBACK_CHARS else (bold if c.bold else font)
                    draw.text((px, py + 2), c.data, font=f, fill=fg)
        return img.tobytes()

    frame_dt = 1.0 / args.fps
    end = (events[-1][0] if events else 0) + args.tail
    i, t, frame = 0, 0.0, render()
    while t <= end:
        dirty = False
        while i < len(events) and events[i][0] <= t:
            stream.feed(events[i][1].encode("utf-8"))
            i += 1
            dirty = True
        if dirty:
            frame = render()
        ffmpeg.stdin.write(frame)
        t += frame_dt
    ffmpeg.stdin.close()
    if ffmpeg.wait() != 0:
        raise SystemExit("ffmpeg failed")

    subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-y", "-i", f"{args.out}.mp4", "-vf",
         "fps=8,scale=900:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64[p];"
         "[b][p]paletteuse=dither=none", f"{args.out}.gif"],
        check=True,
    )


if __name__ == "__main__":
    main()
