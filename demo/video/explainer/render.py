#!/usr/bin/env python3
"""Builds the narrated explainer video from narration.json + audio/ (ElevenLabs output).

Animated scenes are drawn frame by frame with Pillow and synced to word timestamps; demo
scenes reuse the real terminal recordings in docs/videos/. Captions come from the TTS
character alignment. Needs: python3-pil, fonts-dejavu-core, ffmpeg.

    python3 demo/video/explainer/render.py [--out docs/videos/ssh-tx-explainer-en.mp4]
"""
import argparse
import json
import math
import os
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
W, H, FPS = 1920, 1080, 30
LEAD = 0.45  # silence before each scene's narration
TAIL = 0.9   # silence after it

FONT_DIR = "/usr/share/fonts/truetype/dejavu/"
_fonts = {}


def font(kind, size):
    key = (kind, size)
    if key not in _fonts:
        name = {"sans": "DejaVuSans.ttf", "bold": "DejaVuSans-Bold.ttf",
                "mono": "DejaVuSansMono.ttf", "monob": "DejaVuSansMono-Bold.ttf"}[kind]
        _fonts[key] = ImageFont.truetype(FONT_DIR + name, size)
    return _fonts[key]


BG = (13, 17, 23)
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
FG = (230, 237, 243)
DIM = (139, 148, 158)
CYAN = (88, 166, 255)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (227, 179, 65)
PURPLE = (188, 140, 255)


def clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


def ease(x):
    x = clamp(x)
    return x * x * (3 - 2 * x)


def prog(t, start, dur=0.5):
    return ease((t - start) / dur) if dur > 0 else float(t >= start)


def mix(c1, c2, a):
    return tuple(int(c1[i] + (c2[i] - c1[i]) * a) for i in range(3))


# --------------------------------------------------------------------------- timing


class Timing:
    def __init__(self, path):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        al = data["alignment"]
        self.chars = al["characters"]
        self.starts = al["character_start_times_seconds"]
        self.ends = al["character_end_times_seconds"]
        self.text = "".join(self.chars)
        self.lower = self.text.lower()

    def at(self, phrase, default=0.0):
        i = self.lower.find(phrase.lower())
        return (self.starts[i] + LEAD) if i >= 0 else default

    def words(self):
        out, cur, st = [], "", None
        for ch, s, e in zip(self.chars, self.starts, self.ends):
            if ch.isspace():
                if cur:
                    out.append((cur, st + LEAD, last + LEAD))
                cur, st = "", None
                continue
            if st is None:
                st = s
            cur += ch
            last = e
        if cur:
            out.append((cur, st + LEAD, last + LEAD))
        return out

    def captions(self, max_chars=46):
        chunks, cur = [], []
        for w in self.words():
            cur.append(w)
            text = " ".join(x[0] for x in cur)
            if len(text) >= max_chars or w[0][-1] in ".?!:" and len(text) > 18:
                chunks.append((text, cur[0][1], cur[-1][2]))
                cur = []
        if cur:
            chunks.append((" ".join(x[0] for x in cur), cur[0][1], cur[-1][2]))
        return chunks


# --------------------------------------------------------------------------- drawing helpers


def text_c(d, xy, s, f, fill, anchor="mm"):
    d.text(xy, s, font=f, fill=fill, anchor=anchor)


def box(d, x, y, w, h, title, sub, color, a=1.0, glow=0.0):
    if a <= 0:
        return
    border = mix(BORDER, color, 0.55 + 0.45 * glow)
    fill = mix(BG, PANEL, a)
    d.rounded_rectangle([x, y, x + w, y + h], radius=18, fill=fill, outline=mix(BG, border, a), width=3)
    text_c(d, (x + w / 2, y + h / 2 - (14 if sub else 0)), title, font("bold", 30), mix(BG, FG, a))
    if sub:
        text_c(d, (x + w / 2, y + h / 2 + 24), sub, font("sans", 21), mix(BG, DIM, a))


def arrow(d, p0, p1, color, p=1.0, width=5, dashed=False, head=True):
    if p <= 0:
        return
    x0, y0 = p0
    x1 = x0 + (p1[0] - x0) * p
    y1 = y0 + (p1[1] - y0) * p
    if dashed:
        n = max(1, int(math.hypot(x1 - x0, y1 - y0) / 22))
        for i in range(n):
            if i % 2 == 0:
                a0, a1 = i / n, (i + 1) / n
                d.line([(x0 + (x1 - x0) * a0, y0 + (y1 - y0) * a0), (x0 + (x1 - x0) * a1, y0 + (y1 - y0) * a1)], fill=color, width=width)
    else:
        d.line([(x0, y0), (x1, y1)], fill=color, width=width)
    if head and p > 0.97:
        ang = math.atan2(p1[1] - y0, p1[0] - x0)
        s = 18
        pts = [(x1, y1), (x1 - s * math.cos(ang - 0.45), y1 - s * math.sin(ang - 0.45)),
               (x1 - s * math.cos(ang + 0.45), y1 - s * math.sin(ang + 0.45))]
        d.polygon(pts, fill=color)


def check(d, cx, cy, r, color, a=1.0):
    if a <= 0:
        return
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=mix(BG, color, a))
    d.line([(cx - r * 0.45, cy), (cx - r * 0.1, cy + r * 0.38), (cx + r * 0.5, cy - r * 0.38)], fill=mix(BG, BG, 1), width=max(3, int(r / 5)))


def cross(d, cx, cy, r, color, a=1.0):
    if a <= 0:
        return
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=mix(BG, color, a))
    k = r * 0.42
    d.line([(cx - k, cy - k), (cx + k, cy + k)], fill=BG, width=max(3, int(r / 5)))
    d.line([(cx - k, cy + k), (cx + k, cy - k)], fill=BG, width=max(3, int(r / 5)))


def timer(d, cx, cy, r, frac, label, color):
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=BORDER, width=8)
    if frac > 0:
        d.arc([cx - r, cy - r, cx + r, cy + r], start=-90, end=-90 + 360 * frac, fill=color, width=8)
    text_c(d, (cx, cy), label, font("monob", int(r * 0.55)), FG)


def padlock(d, cx, cy, s, color, a=1.0):
    if a <= 0:
        return
    c = mix(BG, color, a)
    d.arc([cx - s * 0.55, cy - s * 1.25, cx + s * 0.55, cy - s * 0.15], start=180, end=360, fill=c, width=int(s * 0.18))
    d.line([(cx - s * 0.55, cy - s * 0.7), (cx - s * 0.55, cy - s * 0.2)], fill=c, width=int(s * 0.18))
    d.line([(cx + s * 0.55, cy - s * 0.7), (cx + s * 0.55, cy - s * 0.2)], fill=c, width=int(s * 0.18))
    d.rounded_rectangle([cx - s * 0.85, cy - s * 0.3, cx + s * 0.85, cy + s * 0.9], radius=int(s * 0.15), fill=c)
    d.ellipse([cx - s * 0.13, cy + s * 0.12, cx + s * 0.13, cy + s * 0.38], fill=BG)


def terminal(d, x, y, w, h, title="ops@laptop: ~"):
    d.rounded_rectangle([x, y, x + w, y + h], radius=16, fill=(18, 22, 28), outline=BORDER, width=2)
    d.rounded_rectangle([x, y, x + w, y + 48], radius=16, fill=PANEL)
    d.rectangle([x, y + 30, x + w, y + 48], fill=PANEL)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([x + 22 + i * 30, y + 16, x + 38 + i * 30, y + 32], fill=c)
    text_c(d, (x + w / 2, y + 24), title, font("sans", 20), DIM)


def typed(s, t, start, cps=28):
    n = int(clamp((t - start) * cps, 0, len(s)))
    return s[:n]


def caption(d, chunks, t):
    active = None
    for i, (txt, st, en) in enumerate(chunks):
        nxt = chunks[i + 1][1] if i + 1 < len(chunks) else en + 0.6
        if st - 0.05 <= t < max(nxt, en + 0.3):
            active = txt
    if not active:
        return
    f = font("bold", 40)
    bb = d.textbbox((W / 2, 0), active, font=f, anchor="mt")
    tw = bb[2] - bb[0]
    y = H - 118
    d.rounded_rectangle([W / 2 - tw / 2 - 26, y - 14, W / 2 + tw / 2 + 26, y + 60], radius=14, fill=(0, 0, 0))
    d.text((W / 2, y), active, font=f, fill=(255, 255, 255), anchor="mt")


def brand(d):
    d.text((48, 40), "ssh-tx", font=font("monob", 30), fill=CYAN)


# --------------------------------------------------------------------------- scenes


def scene_hook(d, t, tm, dur):
    brand(d)
    tx, ty, tw, th = 260, 170, 1400, 560
    terminal(d, tx, ty, tw, th)
    mono = font("mono", 34)
    lines = []
    cmd1 = "sudo vim /etc/nftables.conf"
    cmd2 = "sudo nft -f /etc/nftables.conf"
    t_change = tm.at("change one line", 0.5)
    t_enter = tm.at("press enter", 3.0)
    t_freeze = tm.at("freezes", 4.5)
    lines.append(("$ " + typed(cmd1, t, t_change - 0.4), FG))
    if t > t_change + 1.2:
        lines.append(("$ " + typed(cmd2, t, t_change + 1.2), FG))
    if t > t_freeze:
        lines.append(("", FG))
    y = ty + 80
    for s, c in lines:
        d.text((tx + 40, y), s, font=mono, fill=c)
        y += 52
    # cursor: blinks until the freeze, then stays solid (no prompt ever comes back)
    blink = (t < t_freeze and int(t * 2) % 2 == 0) or t >= t_freeze
    if blink:
        last = lines[-1][0]
        cw = font("mono", 34).getlength(last)
        d.rectangle([tx + 40 + cw + 4, y - 52 + 6, tx + 40 + cw + 24, y - 52 + 44], fill=DIM if t >= t_freeze else FG)
    t_silence = tm.at("silence", 7.0)
    if t > t_silence - 0.6:
        a = prog(t, t_silence - 0.6, 0.6)
        d.text((tx + 40, ty + th - 80), "client_loop: send disconnect: Broken pipe", font=mono, fill=mix(BG, RED, a))
    t_reach = tm.at("no longer reach", 8.5)
    a = prog(t, t_reach - 0.3, 0.5)
    if a > 0:
        padlock(d, W / 2 - 230, 815, 46, RED, a)
        text_c(d, (W / 2 + 60, 820), "Locked out.", font("bold", 64), mix(BG, RED, a))


def card(d, x, y, w, h, a, code, note, color):
    if a <= 0:
        return
    yy = y + (1 - a) * 40
    d.rounded_rectangle([x, yy, x + w, yy + h], radius=18, fill=mix(BG, PANEL, a), outline=mix(BG, color, a), width=3)
    d.text((x + 34, yy + 30), code, font=font("monob", 34), fill=mix(BG, FG, a))
    d.text((x + 34, yy + 88), note, font=font("sans", 28), fill=mix(BG, color, a))


def scene_problem(d, t, tm, dur):
    brand(d)
    text_c(d, (W / 2, 140), "Every lockout starts with a normal-looking change", font("bold", 46), FG)
    x, w, h = 330, 1260, 150
    card(d, x, 230, w, h, prog(t, tm.at("twenty-two", 1.0) - 0.3), "tcp dport 22 drop", "meant to block telnet: port 23", RED)
    card(d, x, 420, w, h, prog(t, tm.at("hardening", 4.0) - 0.3), "PubkeyAuthentication no", "copied from a hardening guide; sshd -t still says OK", YELLOW)
    card(d, x, 610, w, h, prog(t, tm.at("AI agent", 7.0) - 0.3), 'agent> "Applying the firewall fix now."', "an AI agent with root, and no fear of pressing enter", PURPLE)


# layout shared by the "how" and "rollback" diagrams
CL = (110, 330, 330, 170)    # client
SS = (640, 330, 280, 170)    # sshd
BR = (1000, 330, 300, 170)   # bridge
GU = (1400, 330, 400, 170)   # guardian


def mid_r(b):
    return (b[0] + b[2], b[1] + b[3] / 2)


def mid_l(b):
    return (b[0], b[1] + b[3] / 2)


def diagram(d, t, a=1.0):
    box(d, *CL, "ssh-tx client", "you, a script, or an AI agent", CYAN, a)
    box(d, *SS, "sshd", "", FG, a)
    box(d, *BR, "bridge", "unprivileged user", FG, a)
    box(d, *GU, "guardian", "root daemon on the server", GREEN, a)
    if a > 0.5:
        arrow(d, (mid_r(CL)[0] + 8, mid_r(CL)[1] - 30), (mid_l(SS)[0] - 8, mid_l(SS)[1] - 30), CYAN, 1)
        text_c(d, ((CL[0] + CL[2] + SS[0]) / 2, CL[1] + 40), "SSH", font("sans", 22), DIM)
        arrow(d, (mid_r(SS)[0] + 8, mid_r(SS)[1]), (mid_l(BR)[0] - 8, mid_l(BR)[1]), DIM, 1, width=4)
        arrow(d, (mid_r(BR)[0] + 8, mid_r(BR)[1]), (mid_l(GU)[0] - 8, mid_l(GU)[1]), DIM, 1, width=4)


def step_pill(d, x, y, n, label, a, color):
    if a <= 0:
        return
    d.rounded_rectangle([x, y, x + 420, y + 64], radius=32, fill=mix(BG, PANEL, a), outline=mix(BG, color, a), width=3)
    d.ellipse([x + 10, y + 10, x + 54, y + 54], fill=mix(BG, color, a))
    text_c(d, (x + 32, y + 32), str(n), font("bold", 26), BG)
    d.text((x + 70, y + 32), label, font=font("bold", 27), fill=mix(BG, FG, a), anchor="lm")


def scene_how(d, t, tm, dur):
    brand(d)
    text_c(d, (W / 2, 140), "Every change is a transaction", font("bold", 50), FG)
    diagram(d, t, prog(t, 0.2, 0.8))
    t_snap = tm.at("snapshot", 3.0)
    t_apply = tm.at("applies", 8.0)
    t_watch = tm.at("watchdog", 10.0)
    t_canary = tm.at("canary", 16.0)
    t_commit = tm.at("commit", 20.0)
    gx = GU[0] + GU[2] / 2
    # snapshot disk under the guardian
    a = prog(t, t_snap - 0.2)
    if a > 0:
        d.rounded_rectangle([gx - 170, 560, gx + 170, 640], radius=14, fill=mix(BG, PANEL, a), outline=mix(BG, YELLOW, a), width=3)
        text_c(d, (gx, 600), "snapshot: files + live rules", font("bold", 22), mix(BG, YELLOW, a))
    a = prog(t, t_apply - 0.2)
    if a > 0:
        text_c(d, (gx, 300), "apply + validate  (sshd -t / nft -c)", font("bold", 22), mix(BG, GREEN, a))
    a = prog(t, t_watch - 0.2)
    if a > 0:
        remain = 45 - max(0.0, t - t_watch) * 1.0
        timer(d, gx, 760, 70, clamp(remain / 45) * a, f"{int(max(0, remain))}s", YELLOW)
        text_c(d, (gx, 860), "watchdog (on the server)", font("sans", 24), mix(BG, DIM, a))
    # canary: a second, fresh SSH connection
    p = prog(t, t_canary - 0.2, 1.4)
    if p > 0:
        y = CL[1] + CL[3] + 70
        arrow(d, (CL[0] + CL[2] / 2, CL[1] + CL[3] + 10), (CL[0] + CL[2] / 2, y), GREEN, min(1, p * 3), dashed=True, head=False)
        arrow(d, (CL[0] + CL[2] / 2, y), (SS[0] + SS[2] / 2, y), GREEN, clamp(p * 1.5 - 0.3), dashed=True, head=False)
        arrow(d, (SS[0] + SS[2] / 2, y), (SS[0] + SS[2] / 2, SS[1] + SS[3] + 10), GREEN, clamp(p * 2 - 1))
        text_c(d, ((CL[0] + SS[0] + SS[2]) / 2, y + 34), "canary: brand-new SSH login", font("bold", 26), mix(BG, GREEN, min(1, p * 2)))
    a = prog(t, t_commit - 0.1, 0.4)
    if a > 0:
        check(d, SS[0] + SS[2] / 2, CL[1] + CL[3] + 70 + 100, 34, GREEN, a)
        text_c(d, (SS[0] + SS[2] / 2 + 160, CL[1] + CL[3] + 170), "commit", font("bold", 34), mix(BG, GREEN, a))
    # step list
    step_pill(d, 110, 870, 1, "Snapshot", prog(t, t_snap - 0.2), YELLOW)
    step_pill(d, 560, 870, 2, "Apply + watchdog", prog(t, t_apply - 0.2), GREEN)
    step_pill(d, 1010, 870, 3, "Canary login", prog(t, t_canary - 0.2), CYAN)
    step_pill(d, 1460, 870, 4, "Commit", prog(t, t_commit - 0.2), GREEN)


def scene_rollback(d, t, tm, dur):
    brand(d)
    text_c(d, (W / 2, 140), "No canary, no commit", font("bold", 50), FG)
    diagram(d, t)
    gx = GU[0] + GU[2] / 2
    y = CL[1] + CL[3] + 70
    # failed canary
    arrow(d, (CL[0] + CL[2] / 2, CL[1] + CL[3] + 10), (CL[0] + CL[2] / 2, y), RED, 1, dashed=True, head=False)
    p = prog(t, 0.3, 1.0)
    arrow(d, (CL[0] + CL[2] / 2, y), (CL[0] + CL[2] / 2 + (SS[0] - CL[0]) * 0.75, y), RED, p, dashed=True, head=False)
    cross(d, SS[0] - 20, y, 30, RED, prog(t, 1.2, 0.3))
    text_c(d, ((CL[0] + SS[0]) / 2 + 60, y + 50), "canary can't get in", font("bold", 26), mix(BG, RED, prog(t, 1.2)))
    # timer runs out
    t_out = tm.at("runs out", 4.0)
    remain = clamp(1 - (t - 0.5) / max(0.1, t_out - 0.5))
    secs = int(math.ceil(remain * 15))
    color = RED if remain < 0.35 else YELLOW
    timer(d, gx, 760, 70, remain, f"{secs}s", color)
    t_rest = tm.at("restores", t_out + 1.5)
    a = prog(t, t_rest - 0.4)
    if a > 0:
        d.rounded_rectangle([gx - 170, 560, gx + 170, 640], radius=14, fill=PANEL, outline=mix(BG, YELLOW, a), width=3)
        text_c(d, (gx, 600), "snapshot", font("bold", 24), mix(BG, YELLOW, a))
        arrow(d, (gx, 556), (gx, GU[1] + GU[3] + 8), GREEN, prog(t, t_rest - 0.2, 0.6))
        text_c(d, (gx - 20, 290), "previous config restored", font("bold", 28), mix(BG, GREEN, prog(t, t_rest, 0.5)))
        check(d, gx + 210, 290, 22, GREEN, prog(t, t_rest, 0.5))
    t_lap = tm.at("laptop", t_rest + 1.5)
    a = prog(t, t_lap - 0.2)
    if a > 0:
        cx, cy = CL[0] + CL[2] / 2, 820
        d.rounded_rectangle([cx - 110, cy - 70, cx + 110, cy + 60], radius=10, outline=mix(BG, DIM, a), width=5)
        d.line([(cx - 150, cy + 72), (cx + 150, cy + 72)], fill=mix(BG, DIM, a), width=8)
        cross(d, cx + 120, cy - 70, 28, RED, a)
        text_c(d, (cx + 440, cy), "works even if the client\nor the network is gone", font("bold", 30), mix(BG, FG, a))


def scene_cta(d, t, tm, dur):
    a = prog(t, 0.1, 0.6)
    text_c(d, (W / 2, 290), "ssh-tx", font("monob", 150), mix(BG, CYAN, a))
    text_c(d, (W / 2, 420), "Change sshd and firewall rules without locking yourself out.", font("bold", 42), mix(BG, FG, a))
    chips = [("sshd", tm.at("sshd", 1.0)), ("nftables", tm.at("nftables", 1.4)), ("ufw", tm.at("ufw", 1.8)),
             ("firewalld", tm.at("firewalld", 2.2)), ("MCP for AI agents", tm.at("firewalld", 2.2) + 0.5)]
    fx = font("bold", 32)
    widths = [fx.getlength(c) + 60 for c, _ in chips]
    x = W / 2 - (sum(widths) + 24 * (len(chips) - 1)) / 2
    for (c, st), wdt in zip(chips, widths):
        b = prog(t, st - 0.2, 0.4)
        if b > 0:
            d.rounded_rectangle([x, 520, x + wdt, 590], radius=35, fill=mix(BG, PANEL, b), outline=mix(BG, GREEN, b), width=3)
            text_c(d, (x + wdt / 2, 555), c, fx, mix(BG, FG, b))
        x += wdt + 24
    b = prog(t, tm.at("single static", 4.0) - 0.2)
    text_c(d, (W / 2, 680), "single static binary  ·  MIT  ·  .deb / .rpm  ·  dry-run  ·  audit log", font("sans", 32), mix(BG, DIM, b))
    b = prog(t, tm.at("GitHub", 7.0) - 0.3)
    text_c(d, (W / 2, 800), "github.com/manassesbinga/ssh-tx", font("monob", 54), mix(BG, YELLOW, b))


ANIM = {"hook": scene_hook, "problem": scene_problem, "how": scene_how,
        "rollback": scene_rollback, "cta": scene_cta}


# --------------------------------------------------------------------------- encoding


def audio_duration(path):
    out = subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                   "-of", "csv=p=0", path], text=True)
    return float(out.strip())


def encoder(path, audio, dur):
    return subprocess.Popen(
        ["ffmpeg", "-loglevel", "error", "-y",
         "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
         "-i", audio,
         "-filter_complex", f"[1:a]adelay={int(LEAD * 1000)}:all=1,apad[a]",
         "-map", "0:v", "-map", "[a]", "-t", f"{dur:.3f}",
         "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p", "-r", str(FPS),
         "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2", path],
        stdin=subprocess.PIPE)


def render_anim(kind, tm, dur, path, audio):
    enc = encoder(path, audio, dur)
    chunks = tm.captions()
    for i in range(int(dur * FPS) + 1):
        t = i / FPS
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        ANIM[kind](d, t, tm, dur)
        caption(d, chunks, t)
        # fade in/out
        f = min(1.0, t / 0.25, max(0.0, (dur - t) / 0.25))
        if f < 1:
            img = Image.blend(Image.new("RGB", (W, H), BG), img, f)
        enc.stdin.write(img.tobytes())
    enc.stdin.close()
    if enc.wait() != 0:
        raise SystemExit(f"ffmpeg failed on {path}")


def render_clip(clip, tm, dur, path, audio, skip=3.0):
    src = os.path.join(ROOT, "docs", "videos", clip)
    clip_len = audio_duration(src) - skip
    speed = max(1.0, clip_len / max(1.0, dur - 0.6))
    cw, ch = 1800, 830
    reader = subprocess.Popen(
        ["ffmpeg", "-loglevel", "error", "-ss", str(skip), "-i", src, "-vf",
         f"setpts=PTS/{speed:.4f},fps={FPS},scale={cw}:{ch}:force_original_aspect_ratio=decrease,"
         f"pad={cw}:{ch}:(ow-iw)/2:(oh-ih)/2:color=0x181a21",
         "-f", "rawvideo", "-pix_fmt", "rgb24", "-"], stdout=subprocess.PIPE)
    enc = encoder(path, audio, dur)
    chunks = tm.captions()
    frame_bytes = cw * ch * 3
    last = None
    label = "Real server · Ubuntu 24.04 · real commands" + (f" · {speed:.1f}× speed" if speed > 1.05 else "")
    for i in range(int(dur * FPS) + 1):
        t = i / FPS
        buf = reader.stdout.read(frame_bytes)
        if len(buf) == frame_bytes:
            last = Image.frombytes("RGB", (cw, ch), buf)
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        brand(d)
        d.text((W - 48, 40), label, font=font("sans", 26), fill=DIM, anchor="ra")
        d.rounded_rectangle([(W - cw) / 2 - 4, 96, (W + cw) / 2 + 4, 96 + ch + 8], radius=14, fill=(24, 26, 33), outline=BORDER, width=2)
        if last:
            img.paste(last, ((W - cw) // 2, 100))
        caption(d, chunks, t)
        f = min(1.0, t / 0.25, max(0.0, (dur - t) / 0.25))
        if f < 1:
            img = Image.blend(Image.new("RGB", (W, H), BG), img, f)
        enc.stdin.write(img.tobytes())
    reader.kill()
    enc.stdin.close()
    if enc.wait() != 0:
        raise SystemExit(f"ffmpeg failed on {path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "videos", "ssh-tx-explainer-en.mp4"))
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    with open(os.path.join(HERE, "narration.json"), encoding="utf-8") as fh:
        cfg = json.load(fh)
    work = tempfile.mkdtemp(prefix="explainer-")
    parts = []
    for s in cfg["scenes"]:
        if args.only and s["id"] not in args.only:
            continue
        audio = os.path.join(HERE, "audio", s["id"] + ".mp3")
        tm = Timing(os.path.join(HERE, "audio", s["id"] + ".json"))
        dur = LEAD + audio_duration(audio) + TAIL
        part = os.path.join(work, s["id"] + ".mp4")
        kind, _, arg = s["visual"].partition(":")
        if kind == "anim":
            render_anim(arg, tm, dur, part, audio)
        else:
            render_clip(arg, tm, dur, part, audio)
        print(f"rendered {s['id']} ({dur:.1f}s)", flush=True)
        parts.append(part)
    lst = os.path.join(work, "list.txt")
    with open(lst, "w") as fh:
        fh.writelines(f"file '{p}'\n" for p in parts)
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst,
                    "-c:v", "copy", "-af", "loudnorm=I=-16:TP=-1.5:LRA=11", "-c:a", "aac", "-b:a", "192k",
                    "-movflags", "+faststart", args.out], check=True)
    print("wrote", args.out)
    base = os.path.splitext(args.out)[0]
    thumbnail(base + "-thumbnail.png")
    vertical(args.out, base + "-vertical.mp4")


def thumbnail(path):
    img = Image.new("RGB", (1280, 720), BG)
    d = ImageDraw.Draw(img)
    d.text((70, 60), "ssh-tx", font=font("monob", 44), fill=CYAN)
    d.text((70, 150), "Never lock yourself", font=font("bold", 86), fill=FG)
    d.text((70, 255), "out of SSH again", font=font("bold", 86), fill=FG)
    d.rounded_rectangle([70, 400, 700, 470], radius=12, fill=PANEL, outline=RED, width=3)
    d.text((95, 435), "tcp dport 22 drop", font=font("monob", 38), fill=RED, anchor="lm")
    d.text((70, 520), "↺ rolled back by the server in 15 s", font=font("bold", 40), fill=GREEN)
    d.text((70, 610), "sshd · nftables · ufw · firewalld · MCP", font=font("sans", 32), fill=DIM)
    padlock(d, 1060, 480, 80, GREEN)
    img.save(path)
    print("wrote", path)


def vertical(src, path):
    """9:16 cut for Shorts / Reels / LinkedIn: the 16:9 video centred, with a title and footer."""
    VW, VH = 1080, 1920
    frame = Image.new("RGBA", (VW, VH), BG + (255,))
    d = ImageDraw.Draw(frame)
    d.text((VW / 2, 300), "ssh-tx", font=font("monob", 64), fill=CYAN, anchor="mm")
    d.text((VW / 2, 420), "Never lock yourself", font=font("bold", 70), fill=FG, anchor="mm")
    d.text((VW / 2, 510), "out of SSH again", font=font("bold", 70), fill=FG, anchor="mm")
    d.text((VW / 2, 1450), "Real server · real commands", font=font("sans", 38), fill=DIM, anchor="mm")
    d.text((VW / 2, 1560), "github.com/manassesbinga/ssh-tx", font=font("monob", 40), fill=YELLOW, anchor="mm")
    top = (VH - 608) // 2
    d.rectangle([0, top, VW, top + 608], fill=(0, 0, 0, 0))
    overlay = path + ".png"
    frame.save(overlay)
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", src, "-i", overlay, "-filter_complex",
                    f"color=c=0x0d1117:s={VW}x{VH}:r={FPS}[bg];[0:v]scale={VW}:-2[v];"
                    f"[bg][v]overlay=0:{top}:shortest=1[b];[b][1:v]overlay=0:0",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p",
                    "-c:a", "copy", "-movflags", "+faststart", path], check=True)
    os.remove(overlay)
    print("wrote", path)


if __name__ == "__main__":
    main()
