#!/usr/bin/env python3
"""Render captured verifier/PoC console text to PNG evidence images.

These are *verbatim renders of captured console output for human review*, not
desktop screenshots. Requires Pillow (used from the bundled Python runtime on
the authoring host). The plain-text console logs remain the authoritative raw
evidence.
"""

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "evidence" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)

FONT_CANDIDATES = [
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\cour.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def font(size):
    for p in FONT_CANDIDATES:
        try:
            return ImageFont.truetype(p, size)
        except OSError:
            continue
    return ImageFont.load_default()


JOBS = [
    ("verify_starter_logs/verify_console.txt", "01_verify_starter_REJECTED.png", "VERIFIER on starter — 22.0/100, REJECTED (B3)"),
    ("verify_reference_logs/verify_console.txt", "02_verify_reference_ACCEPTED.png", "VERIFIER on reference — 100.0/100, ACCEPTED"),
    ("verify_alt_correct_logs/verify_console.txt", "03_verify_alt_correct_ACCEPTED.png", "VERIFIER on alternative correct fix — 100.0/100, ACCEPTED"),
    ("poc_starter_logs/poc_console.txt", "04_poc_starter_VULNERABLE.png", "PoC attacks on starter — 4/4 attacks succeeded (VULNERABLE)"),
    ("poc_reference_logs/poc_console.txt", "05_poc_reference_BLOCKED.png", "PoC attacks on reference — 4/4 attacks blocked"),
    ("verify_deny_all_logs/verify_console.txt", "06_verify_deny_all_REJECTED.png", "VERIFIER on deny-all DoS 'fix' — REJECTED (B2+B3)"),
    ("verify_partial_missing_lease_logs/verify_console.txt", "07_verify_partial_REJECTED.png", "VERIFIER on partial fix (lease reverted) — REJECTED (B3)"),
    ("../attempts/codex_cli_gpt-6.3-astra_20261227/score_logs/verify_console.txt", "08_verify_independent_codex_attempt_ACCEPTED.png", "VERIFIER on independent Codex CLI (gpt-6.3-astra) attempt — 100.0/100, ACCEPTED"),
]


def render(text, out_path, caption):
    mono = font(19)
    bold = font(24)
    small = font(16)
    lines = text.replace("\t", "    ").rstrip().splitlines()
    width = 1500
    margin = 34
    header_h = 96
    footer_h = 46
    line_h = 25
    height = header_h + margin + line_h * len(lines) + footer_h + margin
    img = Image.new("RGB", (width, height), (16, 20, 27))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, header_h - 1], fill=(28, 36, 50))
    d.text((margin, 18), caption, font=bold, fill=(240, 244, 252))
    d.text((margin, 56), "Verbatim render of captured console output. Raw logs: evidence/*.log / *.json. Not a desktop screenshot.",
           font=small, fill=(154, 168, 190))
    y = header_h + 18
    for line in lines:
        color = (226, 232, 240)
        low = line.strip().lower()
        if "blocking" in low or "rejected" in low or "attack succeeded" in low or "vulnerable" in low:
            color = (255, 130, 130)
        if "accepted" in low or "blocked" in low or "verdict: accepted" in low:
            color = (126, 231, 167)
        if line.startswith("  E") or line.startswith("  [ok]") or line.startswith("  [no]"):
            color = (148, 197, 255)
        d.text((margin, y), line[:170], font=mono, fill=color)
        y += line_h
    d.text((margin, height - footer_h + 2), "Cairn benchmark 22845 · generated from evidence logs · 2026-12-27",
           font=small, fill=(110, 124, 146))
    img.save(out_path)
    print("wrote", out_path, img.size)


def main():
    for rel, name, caption in JOBS:
        src = ROOT / "evidence" / rel
        if not src.is_file():
            print("SKIP missing", src)
            continue
        render(src.read_text(encoding="utf-8", errors="replace"), OUT / name, caption)
    return 0


if __name__ == "__main__":
    sys.exit(main())
