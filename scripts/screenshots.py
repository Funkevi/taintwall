"""Render docs/images/*.png from the demo and charts with headless Microsoft Edge.

    python scripts/screenshots.py

Runs `taintwall demo`, turns its coloured terminal output into an HTML page,
and screenshots that page, the HTML demo and every SVG chart. Edge's profile
and temp files go under build/ (nothing is written outside the repo).
"""
from __future__ import annotations

import html
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMG = ROOT / "docs" / "images"
BUILD = ROOT / "build" / "shots"
EDGE = next((p for p in [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"] if Path(p).exists()), "msedge")

ANSI = {"1": "font-weight:700", "2": "color:#8b93a7", "31": "color:#ff6b6b", "32": "color:#3fb950", "33": "color:#e3b341", "35": "color:#d2a8ff", "36": "color:#58a6ff"}


def ansi_to_html(text: str) -> str:
    out, open_spans = [], 0
    for part in re.split(r"(\x1b\[\d+m)", text):
        m = re.fullmatch(r"\x1b\[(\d+)m", part)
        if not m:
            out.append(html.escape(part))
        elif m.group(1) == "0":
            out.append("</span>" * open_spans)
            open_spans = 0
        else:
            out.append(f"<span style='{ANSI.get(m.group(1), '')}'>")
            open_spans += 1
    return "".join(out) + "</span>" * open_spans


def shoot(url: Path, png: Path, width: int, height: int) -> None:
    # a profile per shot: Edge hands a second launch on the same profile to the
    # running instance and returns before the screenshot exists
    prof = BUILD / f"edge-profile-{png.stem}"
    prof.mkdir(parents=True, exist_ok=True)
    if png.exists():
        png.unlink()
    subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={prof}", "--force-device-scale-factor=2",
                    f"--window-size={width},{height}", f"--screenshot={png}", url.resolve().as_uri()], check=True, capture_output=True, timeout=120)
    for _ in range(100):
        if png.exists() and png.stat().st_size > 0:
            break
        time.sleep(0.2)
    else:
        raise RuntimeError(f"Edge did not write {png}")
    print("wrote", png.relative_to(ROOT))


def main() -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    IMG.mkdir(parents=True, exist_ok=True)
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    from taintwall.demo import run_demo

    demo_html = BUILD / "demo.html"
    text = run_demo(html_out=str(demo_html), color=True, echo=False)
    (ROOT / "docs" / "demo_output.txt").write_text(re.sub(r"\x1b\[\d+m", "", text), encoding="utf-8")
    sections = text.split("\n\x1b[1m\x1b[36m[")
    pages = [("demo_terminal_1.png", sections[0] + "\n\x1b[1m\x1b[36m[" + sections[1]), ("demo_summary.png", "\x1b[1m\x1b[36m[" + sections[-1])]
    for name, chunk in pages:
        plain = re.sub(r"\x1b\[\d+m", "", chunk)
        lines = sum(max(1, -(-len(line) // 175)) for line in plain.split("\n"))  # wrapped rows at 1400 px
        page = BUILD / (name + ".html")
        page.write_text("<!doctype html><meta charset='utf-8'><body style='margin:0;background:#0f1115'><pre style='margin:0;padding:22px 26px;color:#e6e8ee;"
                        "font:13px/1.5 Cascadia Mono,Consolas,monospace;white-space:pre-wrap'>" + ansi_to_html(chunk) + "</pre></body>", encoding="utf-8")
        shoot(page, IMG / name, 1400, 60 + lines * 20)
    shoot(demo_html, IMG / "demo_html.png", 1240, 1500)
    for svg in sorted(IMG.glob("*.svg")):
        m = re.search(r"width='(\d+)' height='(\d+)'|width=\"(\d+)\" height=\"(\d+)\"", svg.read_text(encoding="utf-8"))
        w, h = (int(m.group(1) or m.group(3)), int(m.group(2) or m.group(4))) if m else (900, 400)
        page = BUILD / (svg.stem + ".html")
        page.write_text(f"<!doctype html><body style='margin:0'><img src='{svg.resolve().as_uri()}' width='{w}' height='{h}'></body>", encoding="utf-8")
        shoot(page, IMG / (svg.stem + ".png"), w, h)


if __name__ == "__main__":
    main()
