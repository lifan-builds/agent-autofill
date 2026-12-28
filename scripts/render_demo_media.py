#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Render the split-screen demo media committed under docs/media/.

Requires Pillow and ffmpeg (maintainer tooling only; not a runtime dependency):

    python3 scripts/render_demo_media.py            # 30s MP4 + 10s GIF
    python3 scripts/render_demo_media.py --only gif

All values on screen are synthetic. The closing terminal card shows the real
output of ``agent-autofill demo`` captured at render time (memory-only run in a
throwaway HOME).
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
MEDIA = ROOT / "docs" / "media"
MP4_PATH = MEDIA / "agent-autofill-split-30s.mp4"
GIF_PATH = MEDIA / "agent-autofill-demo-10s.gif"

W, H = 1280, 720
FPS = 30
VIDEO_SECONDS = 30.0
GIF_SECONDS = 10.0
GIF_FPS = 12
GIF_WIDTH = 880

BG = (11, 18, 32)
PANEL_L = (30, 27, 38)
PANEL_R = (14, 40, 36)
RED = (248, 113, 113)
RED_BG = (88, 28, 38)
GREEN = (74, 222, 128)
GREEN_BG = (20, 83, 45)
WHITE = (237, 242, 247)
GRAY = (148, 163, 184)
VIOLET = (167, 139, 250)
BLUE = (125, 211, 252)
AMBER = (251, 191, 36)

MONO_PATH = "/System/Library/Fonts/Menlo.ttc"
SANS_PATH = "/System/Library/Fonts/Helvetica.ttc"

Segment = tuple[str, tuple[int, int, int]]
Row = list[Segment]


def mono(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(MONO_PATH, size, index=1 if bold else 0)


def sans(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(SANS_PATH, size, index=1 if bold else 0)


F_MONO = mono(16)
F_MONO_B = mono(16, bold=True)
F_MONO_S = mono(14)
F_HEAD = sans(20, bold=True)
F_PILL = sans(14, bold=True)
F_BODY = sans(17)
F_BODY_B = sans(17, bold=True)
F_SMALL = sans(14)
F_TITLE = sans(46, bold=True)
F_SUB = sans(24)
F_BIG = sans(36, bold=True)
F_CODE = mono(22, bold=True)


def real_demo_lines() -> list[str]:
    """Capture the genuine ``agent-autofill demo`` pass lines (memory-only run)."""
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "HOME": home, "USERPROFILE": home}
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys;from agent_autofill.cli_parser import main;sys.exit(main(['demo']))",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
    lines = [ln.strip() for ln in result.stdout.splitlines() if ln.startswith("Passed:")]
    if len(lines) != 3:
        raise SystemExit(f"unexpected agent-autofill demo output: {result.stdout!r}")
    return lines


def clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def row_len(rows: list[Row]) -> int:
    return sum(len(text) for row in rows for text, _ in row)


class Timeline:
    """Absolute event times (seconds) on the 30s master clock."""

    TITLE_END = 3.0
    YOU = 3.6
    L_PASSWORD = 5.0
    L_TOOL_OK = 8.2
    L_READ = 14.6
    L_CODE = 16.2
    L_OTP = 18.4
    L_BANNER = 20.6
    R_CRED = 5.0
    R_HANDLE = 6.6
    R_FILL = 8.0
    R_CLICK = 13.2
    R_OTP = 14.6
    R_OTP_HANDLE = 16.2
    TOAST = 16.6
    R_OTP_FILL = 18.0
    R_VERIFY = 21.0
    SIGNED_IN = 22.2
    OUTRO = 24.6


T = Timeline


def reveal(rows: list[Row], count: int) -> list[Row]:
    out: list[Row] = []
    for row in rows:
        shown: Row = []
        for text, color in row:
            if count <= 0:
                break
            shown.append((text[:count], color))
            count -= len(text)
        if shown:
            out.append(shown)
        if count <= 0:
            break
    return out


class Transcript:
    def __init__(self) -> None:
        self.entries: list[tuple[float, float, list[Row]]] = []

    def add(self, start: float, rows: list[Row], cps: float = 40.0) -> None:
        self.entries.append((start, cps, rows))

    def draw(self, d: ImageDraw.ImageDraw, t: float, x: int, y: int, row_h: int) -> None:
        for start, cps, rows in self.entries:
            if t < start:
                break
            count = int((t - start) * cps) + 1
            for row in reveal(rows, count):
                cx = x
                for text, color in row:
                    d.text((cx, y), text, font=F_MONO, fill=color)
                    cx += int(d.textlength(text, font=F_MONO))
                y += row_h
            # advance by the full height so later entries do not jump
            y += (len(rows) - len(reveal(rows, count))) * row_h


def role(name: str, color: tuple[int, int, int]) -> Segment:
    return (f"{name:<6}", color)


def left_transcript() -> Transcript:
    tr = Transcript()
    tr.add(T.YOU, [[role("you", BLUE), ("Log me into acme.test", WHITE)]])
    tr.add(
        T.L_PASSWORD,
        [
            [role("agent", VIOLET), ('type_text(field="password",', WHITE)],
            [("       text=", WHITE), ('"CorrectHorse-Battery9!"', RED), (")", WHITE)],
        ],
    )
    tr.add(T.L_TOOL_OK, [[role("tool", GRAY), ("ok", GRAY)]])
    tr.add(T.L_READ, [[role("agent", VIOLET), ("read_messages()", WHITE)]])
    tr.add(T.L_CODE, [[role("tool", GRAY), ('"Your acme code is ', GRAY), ("482910", RED), ('"', GRAY)]])
    tr.add(
        T.L_OTP,
        [[role("agent", VIOLET), ('type_text(field="otp", text="', WHITE), ("482910", RED), ('")', WHITE)]],
    )
    return tr


def right_transcript() -> Transcript:
    tr = Transcript()
    tr.add(T.YOU, [[role("you", BLUE), ("Log me into acme.test", WHITE)]])
    tr.add(T.R_CRED, [[role("agent", VIOLET), ('request_credential_use(origin="acme.test")', WHITE)]])
    tr.add(
        T.R_HANDLE,
        [[role("tool", GRAY), ('{handle: "', GRAY), ("afh_v1_x8Fq\u2022\u2022\u2022\u2022", GREEN), ('", one-time}', GRAY)]],
    )
    tr.add(T.R_CLICK, [[role("agent", VIOLET), ('click("Sign in")', WHITE)]])
    tr.add(T.R_OTP, [[role("agent", VIOLET), ('request_otp(origin="acme.test")', WHITE)]])
    tr.add(
        T.R_OTP_HANDLE,
        [[role("tool", GRAY), ('{handle: "', GRAY), ("afh_v1_m3Zp\u2022\u2022\u2022\u2022", GREEN), ('", one-time}', GRAY)]],
    )
    tr.add(T.R_VERIFY, [[role("agent", VIOLET), ('click("Verify")', WHITE)]])
    return tr


LEFT_TR = left_transcript()
RIGHT_TR = right_transcript()


def pill(d: ImageDraw.ImageDraw, x: int, y: int, text: str, fg, bg) -> None:
    w = int(d.textlength(text, font=F_PILL)) + 22
    d.rounded_rectangle((x, y, x + w, y + 26), radius=13, fill=bg)
    d.text((x + 11, y + 5), text, font=F_PILL, fill=fg)


def dots(n: int) -> str:
    return "\u2022" * n


def typed(text: str, t: float, start: float, cps: float) -> str:
    return text[: max(0, int((t - start) * cps))]


def draw_chrome(d: ImageDraw.ImageDraw, t: float) -> None:
    x0, y0, x1, y1 = 666, 338, 1234, 578
    d.rounded_rectangle((x0, y0, x1, y1), radius=12, fill=(241, 245, 249))
    d.rounded_rectangle((x0, y0, x1, y0 + 34), radius=12, fill=(203, 213, 225))
    d.rectangle((x0, y0 + 22, x1, y0 + 34), fill=(203, 213, 225))
    for i, c in enumerate(((248, 113, 113), (251, 191, 36), (74, 222, 128))):
        d.ellipse((x0 + 14 + i * 20, y0 + 11, x0 + 26 + i * 20, y0 + 23), fill=c)
    d.rounded_rectangle((x0 + 90, y0 + 6, x1 - 16, y0 + 28), radius=11, fill=(248, 250, 252))
    d.text((x0 + 104, y0 + 9), "https://acme.test/login", font=F_SMALL, fill=(51, 65, 85))

    body_y = y0 + 44
    ink = (30, 41, 59)
    field = (255, 255, 255)
    local_outline = GREEN

    def field_box(y: int, label: str, value: str, filled: bool) -> None:
        d.text((x0 + 24, y), label, font=F_SMALL, fill=(100, 116, 139))
        d.rounded_rectangle(
            (x0 + 24, y + 20, x0 + 320, y + 52),
            radius=6,
            fill=field,
            outline=local_outline if filled else (203, 213, 225),
            width=2 if filled else 1,
        )
        d.text((x0 + 36, y + 27), value, font=F_BODY, fill=ink)

    if t < T.R_CLICK + 1.0:
        d.text((x0 + 24, body_y), "Sign in to Acme", font=F_HEAD, fill=ink)
        email = typed("ada@example.test", t, T.R_FILL, 18)
        field_box(body_y + 26, "Email", email, bool(email))
        pw_n = min(22, max(0, int((t - (T.R_FILL + 1.0)) * 18)))
        field_box(body_y + 86, "Password", dots(pw_n), pw_n > 0)
        pressed = t >= T.R_CLICK
        d.rounded_rectangle(
            (x0 + 24, body_y + 150, x0 + 140, body_y + 182),
            radius=6,
            fill=(29, 78, 216) if not pressed else (30, 58, 138),
        )
        d.text((x0 + 48, body_y + 157), "Sign in", font=F_BODY_B, fill=(255, 255, 255))
        if T.R_FILL <= t < T.R_CLICK:
            d.text(
                (x0 + 340, body_y + 40),
                "filled locally\nvia one-time handle",
                font=F_SMALL,
                fill=(21, 128, 61),
                spacing=4,
            )
    elif t < T.SIGNED_IN:
        d.text((x0 + 24, body_y), "Enter your verification code", font=F_HEAD, fill=ink)
        n = min(6, max(0, int((t - T.R_OTP_FILL) * 5)))
        for i in range(6):
            bx = x0 + 24 + i * 52
            on = i < n
            d.rounded_rectangle(
                (bx, body_y + 44, bx + 42, body_y + 92),
                radius=6,
                fill=field,
                outline=local_outline if on else (203, 213, 225),
                width=2 if on else 1,
            )
            if on:
                d.text((bx + 15, body_y + 57), "\u2022", font=F_HEAD, fill=ink)
        pressed = t >= T.R_VERIFY
        d.rounded_rectangle(
            (x0 + 24, body_y + 120, x0 + 140, body_y + 152),
            radius=6,
            fill=(29, 78, 216) if not pressed else (30, 58, 138),
        )
        d.text((x0 + 48, body_y + 127), "Verify", font=F_BODY_B, fill=(255, 255, 255))
        if T.R_OTP_FILL <= t < T.R_VERIFY:
            d.text(
                (x0 + 340, body_y + 52),
                "filled locally\nvia one-time handle",
                font=F_SMALL,
                fill=(21, 128, 61),
                spacing=4,
            )
        toast_in = T.TOAST <= t < T.R_VERIFY - 0.4
        if toast_in:
            tx0, ty0 = x1 - 262, y0 + 46
            d.rounded_rectangle((tx0, ty0, tx0 + 240, ty0 + 62), radius=10, fill=(15, 23, 42))
            d.text((tx0 + 12, ty0 + 8), "Messages \u00b7 acme", font=F_SMALL, fill=GRAY)
            d.text((tx0 + 12, ty0 + 28), "Code " + dots(6), font=F_BODY_B, fill=WHITE)
            d.text((tx0 + 112, ty0 + 31), "read locally", font=F_SMALL, fill=GREEN)
    else:
        cx, cy = x0 + 70, body_y + 60
        d.ellipse((cx - 26, cy - 26, cx + 26, cy + 26), fill=(22, 163, 74))
        d.line((cx - 12, cy, cx - 3, cy + 10, cx + 13, cy - 10), fill=(255, 255, 255), width=6)
        d.text((cx + 46, cy - 24), "Signed in", font=F_HEAD, fill=ink)
        d.text((cx + 46, cy + 4), "ada@example.test", font=F_BODY, fill=(100, 116, 139))


def draw_main(t: float) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    d.text((W // 2, 40), "Same task. Same model. Log in with a password and a 2FA code.", font=F_HEAD, fill=WHITE, anchor="mm")

    left = (28, 78, 632, 664)
    right = (648, 78, 1252, 664)
    d.rounded_rectangle(left, radius=16, fill=PANEL_L, outline=(127, 29, 29), width=2)
    d.rounded_rectangle(right, radius=16, fill=PANEL_R, outline=(22, 101, 52), width=2)

    d.text((left[0] + 20, left[1] + 16), "STANDARD AI AGENT", font=F_HEAD, fill=RED)
    pill(d, left[2] - 190, left[1] + 14, "secrets in the prompt", RED, RED_BG)
    d.text((right[0] + 20, right[1] + 16), "AGENT AUTOFILL", font=F_HEAD, fill=GREEN)
    pill(d, right[2] - 190, right[1] + 14, "opaque handles only", GREEN, GREEN_BG)

    d.text((left[0] + 20, 128), "What the model sees", font=F_SMALL, fill=GRAY)
    d.text((right[0] + 20, 128), "What the model sees", font=F_SMALL, fill=GRAY)
    LEFT_TR.draw(d, t, left[0] + 20, 152, 22)
    RIGHT_TR.draw(d, t, right[0] + 20, 152, 22)

    # Left: retained provider log
    log = (left[0] + 20, 352, left[2] - 20, 500)
    d.rounded_rectangle(log, radius=10, fill=(20, 18, 28), outline=(76, 29, 39))
    d.text((log[0] + 14, log[1] + 10), "Provider log (retained, searchable)", font=F_SMALL, fill=GRAY)
    ly = log[1] + 40
    if t >= T.L_PASSWORD + 1.0:
        d.text((log[0] + 14, ly), "password = CorrectHorse-Battery9!", font=F_MONO_B, fill=RED)
        ly += 30
    if t >= T.L_OTP + 0.6:
        d.text((log[0] + 14, ly), "otp      = 482910", font=F_MONO_B, fill=RED)
    if t >= T.L_BANNER:
        d.rounded_rectangle((left[0] + 20, 514, left[2] - 20, 580), radius=10, fill=RED_BG)
        d.text(
            (left[0] + 36, 523),
            "Password and 2FA code are now in the prompt,\nlogs, and provider history.",
            font=F_BODY_B,
            fill=(254, 202, 202),
            spacing=6,
        )
    n_leaked = (1 if t >= T.L_PASSWORD + 0.8 else 0) + (1 if t >= T.L_OTP + 0.4 else 0)
    d.text((left[0] + 20, 618), "Plaintext secrets in model context:", font=F_BODY, fill=GRAY)
    d.text((left[2] - 48, 612), str(n_leaked), font=F_BIG, fill=RED if n_leaked else GRAY)

    # Right: Chrome + counter
    draw_chrome(d, t)
    d.text((right[0] + 20, 618), "Plaintext secrets in model context:", font=F_BODY, fill=GRAY)
    d.text((right[2] - 48, 612), "0", font=F_BIG, fill=GREEN)
    if t >= T.SIGNED_IN:
        d.text((right[0] + 20, 586), "Signed in. The model only ever saw two opaque handles.", font=F_BODY_B, fill=GREEN)
    elif T.R_FILL <= t:
        label = "Browser fill and OTP read happen locally on your Mac."
        d.text((right[0] + 20, 586), label, font=F_BODY, fill=(167, 243, 208))

    d.text(
        (W // 2, 694),
        "Synthetic data. Handles use the real afh_v1_ format; the browser fill and OTP read run locally, outside the model.",
        font=F_SMALL,
        fill=(100, 116, 139),
        anchor="mm",
    )
    return img


def fade_in(t: float, start: float, dur: float) -> float:
    return clamp01((t - start) / dur)


def overlay_title(img: Image.Image, t: float) -> Image.Image:
    alpha = 1.0 - clamp01((t - (T.TITLE_END - 0.7)) / 0.7)
    if alpha <= 0:
        return img
    layer = Image.new("RGBA", (W, H), (*BG, int(255 * alpha)))
    d = ImageDraw.Draw(layer)
    a = int(255 * alpha)
    d.text((W // 2, 300), "Your agent should never see", font=F_TITLE, fill=(*WHITE, a), anchor="mm")
    d.text((W // 2, 362), "your password.", font=F_TITLE, fill=(*GREEN, a), anchor="mm")
    d.text(
        (W // 2, 440),
        "Left: a standard agent.  Right: Agent Autofill.",
        font=F_SUB,
        fill=(*GRAY, a),
        anchor="mm",
    )
    return Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB")


def overlay_outro(img: Image.Image, t: float, demo_lines: list[str]) -> Image.Image:
    alpha = fade_in(t, T.OUTRO, 0.7)
    if alpha <= 0:
        return img
    a = int(255 * alpha)
    layer = Image.new("RGBA", (W, H), (*BG, int(255 * alpha)))
    d = ImageDraw.Draw(layer)
    d.text((W // 2, 92), "Let AI agents log in & read 2FA codes", font=F_BIG, fill=(*WHITE, a), anchor="mm")
    d.text((W // 2, 140), "without ever seeing your password or OTP.", font=F_BIG, fill=(*GREEN, a), anchor="mm")

    box = (190, 188, 1090, 450)
    d.rounded_rectangle(box, radius=14, fill=(2, 6, 23, a), outline=(51, 65, 85, a))
    y = box[1] + 18
    d.text((box[0] + 24, y), "$ uvx agent-autofill demo", font=F_CODE, fill=(*WHITE, a))
    y += 40
    for line in demo_lines:
        d.text((box[0] + 24, y), line, font=F_MONO_B, fill=(*GREEN, a))
        y += 28
    y += 18
    d.text((box[0] + 24, y), "$ pipx run agent-autofill init", font=F_CODE, fill=(*WHITE, a))
    y += 40
    d.text((box[0] + 24, y), "Synthetic, memory-only demo output captured from the real CLI.", font=F_SMALL, fill=(*GRAY, a))

    cta = (330, 500, 950, 572)
    d.rounded_rectangle(cta, radius=36, fill=(250, 204, 21, a))
    cx, cy = cta[0] + 58, (cta[1] + cta[3]) // 2
    star = []
    for i in range(10):
        r = 20 if i % 2 == 0 else 8
        ang = -math.pi / 2 + i * math.pi / 5
        star.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    d.polygon(star, fill=(30, 27, 19, a))
    d.text((cta[0] + 96, cy), "Star on GitHub", font=sans(30, bold=True), fill=(30, 27, 19, a), anchor="lm")
    d.text((W // 2, 616), "github.com/lifan-builds/agent-autofill", font=F_SUB, fill=(*GRAY, a), anchor="mm")
    return Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB")


def frame_at(t: float, demo_lines: list[str]) -> Image.Image:
    img = draw_main(t)
    img = overlay_title(img, t)
    return overlay_outro(img, t, demo_lines)


def gif_source_time(out_t: float) -> float:
    """Condense the master timeline into 10s: skip the title card, then hold the outro."""
    if out_t < 8.0:
        return 3.0 + out_t * (22.0 / 8.0)
    return 25.0 + (out_t - 8.0) * (5.0 / 2.0)


def render_video(demo_lines: list[str]) -> None:
    MEDIA.mkdir(parents=True, exist_ok=True)
    cmd = [
        "ffmpeg", "-v", "error", "-y",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
        "-f", "lavfi", "-i", "anullsrc=r=44100:cl=stereo",
        "-t", str(VIDEO_SECONDS),
        "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p",
        "-profile:v", "high", "-c:a", "aac", "-b:a", "96k", "-shortest",
        "-movflags", "+faststart", str(MP4_PATH),
    ]  # fmt: skip
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    assert proc.stdin is not None
    for i in range(int(VIDEO_SECONDS * FPS)):
        proc.stdin.write(frame_at(i / FPS, demo_lines).tobytes())
    proc.stdin.close()
    if proc.wait() != 0:
        raise SystemExit("ffmpeg mp4 encode failed")


def render_gif(demo_lines: list[str]) -> None:
    MEDIA.mkdir(parents=True, exist_ok=True)
    height = GIF_WIDTH * H // W // 2 * 2
    with tempfile.TemporaryDirectory() as tmp:
        frames = int(GIF_SECONDS * GIF_FPS)
        for i in range(frames):
            src_t = gif_source_time(i / GIF_FPS)
            frame_at(src_t, demo_lines).resize((GIF_WIDTH, height), Image.LANCZOS).save(Path(tmp) / f"f{i:04d}.png")
        cmd = [
            "ffmpeg", "-v", "error", "-y", "-framerate", str(GIF_FPS),
            "-i", str(Path(tmp) / "f%04d.png"),
            "-vf", "split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle",
            "-loop", "0", str(GIF_PATH),
        ]  # fmt: skip
        subprocess.run(cmd, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", choices=("mp4", "gif"))
    args = parser.parse_args()
    demo_lines = real_demo_lines()
    steps: dict[str, Callable[[list[str]], None]] = {"mp4": render_video, "gif": render_gif}
    for name, step in steps.items():
        if args.only in (None, name):
            step(demo_lines)
            print(f"wrote {name}")


if __name__ == "__main__":
    main()
