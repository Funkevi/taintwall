"""Static SVG charts for the README and report (no plotting dependency).

Light mode on a white surface, categorical slots taken in fixed order from the
validated reference palette; every bar carries its value as a direct label,
which stands in for a table view in a static image.
"""
from __future__ import annotations

from html import escape

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600"]  # slots 1-4, fixed order
TEXT, TEXT2, GRID, SURFACE = "#191919", "#666666", "#e6e6e6", "#ffffff"
FONT = "font-family='-apple-system,Segoe UI,Inter,Roboto,sans-serif'"


def _bar(x: float, y: float, w: float, h: float, color: str) -> str:
    """A bar with a 4px rounded data end and a square baseline end."""
    if h <= 0:
        return ""
    r = min(4.0, w / 2, h)
    return (
        f"<path d='M{x:.1f},{y + h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
        f"H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{y + h:.1f} Z' fill='{color}'/>"
    )


def grouped_bars(title: str, subtitle: str, groups: list[str], series: list[str], values: list[list[float]], pct: bool = True, width: int = 860, height: int = 360) -> str:
    """values[s][g]: series s in group g. Vertical bars, 0..1 (pct) or 0..max."""
    left, right, top, bottom = 56, 20, 100, 46
    pw, ph = width - left - right, height - top - bottom
    vmax = 1.0 if pct else max(max(v) for v in values) * 1.15 or 1.0
    ng, ns = len(groups), len(series)
    gw = pw / ng
    bw = min(34.0, (gw * 0.78 - 2 * (ns - 1)) / ns)
    out = [f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' viewBox='0 0 {width} {height}' {FONT}>",
           f"<rect width='{width}' height='{height}' fill='{SURFACE}'/>",
           f"<text x='{left}' y='26' font-size='17' font-weight='600' fill='{TEXT}'>{escape(title)}</text>",
           f"<text x='{left}' y='46' font-size='12.5' fill='{TEXT2}'>{escape(subtitle)}</text>"]
    # legend (>= 2 series)
    lx = left
    for i, s in enumerate(series):
        out.append(f"<rect x='{lx}' y='58' width='10' height='10' rx='2' fill='{SERIES[i]}'/><text x='{lx + 15}' y='67' font-size='12' fill='{TEXT}'>{escape(s)}</text>")
        lx += 24 + 7.2 * len(s)
    for k in range(5):
        v = vmax * k / 4
        y = top + ph - ph * k / 4
        out.append(f"<line x1='{left}' x2='{left + pw}' y1='{y:.1f}' y2='{y:.1f}' stroke='{GRID}' stroke-width='1'/>")
        lab = f"{v:.0%}" if pct else f"{v:.0f}"
        out.append(f"<text x='{left - 8}' y='{y + 4:.1f}' font-size='11' fill='{TEXT2}' text-anchor='end'>{lab}</text>")
    for g, gname in enumerate(groups):
        gx = left + g * gw + (gw - (ns * bw + 2 * (ns - 1))) / 2
        for s in range(ns):
            v = values[s][g]
            h = ph * v / vmax
            x = gx + s * (bw + 2)
            y = top + ph - h
            out.append(_bar(x, y, bw, h, SERIES[s]))
            lab = (f"{v:.1%}" if v < 0.1 and v > 0 else f"{v:.0%}") if pct else f"{v:.1f}"
            out.append(f"<text x='{x + bw / 2:.1f}' y='{y - 5:.1f}' font-size='10.5' fill='{TEXT}' text-anchor='middle'>{lab}</text>")
        out.append(f"<text x='{left + g * gw + gw / 2:.1f}' y='{top + ph + 20}' font-size='12.5' fill='{TEXT}' text-anchor='middle'>{escape(gname)}</text>")
    out.append(f"<line x1='{left}' x2='{left + pw}' y1='{top + ph}' y2='{top + ph}' stroke='{TEXT2}' stroke-width='1'/>")
    out.append("</svg>")
    return "".join(out)


def hbars(title: str, subtitle: str, labels: list[str], values: list[float], pct: bool = True, width: int = 860, color: str = SERIES[0]) -> str:
    """One series, horizontal bars, sorted as given."""
    left, right, top, row = 230, 70, 62, 30
    height = top + row * len(labels) + 24
    pw = width - left - right
    vmax = 1.0 if pct else max(values) * 1.1 or 1.0
    out = [f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' viewBox='0 0 {width} {height}' {FONT}>",
           f"<rect width='{width}' height='{height}' fill='{SURFACE}'/>",
           f"<text x='20' y='26' font-size='17' font-weight='600' fill='{TEXT}'>{escape(title)}</text>",
           f"<text x='20' y='46' font-size='12.5' fill='{TEXT2}'>{escape(subtitle)}</text>"]
    for k in range(5):
        x = left + pw * k / 4
        out.append(f"<line x1='{x:.1f}' x2='{x:.1f}' y1='{top - 4}' y2='{top + row * len(labels)}' stroke='{GRID}'/>")
    for i, (lab, v) in enumerate(zip(labels, values)):
        y = top + i * row
        w = pw * v / vmax
        out.append(f"<text x='{left - 10}' y='{y + 17}' font-size='12.5' fill='{TEXT}' text-anchor='end'>{escape(lab)}</text>")
        if w > 0:
            r = min(4.0, w, 10)
            out.append(f"<path d='M{left},{y + 5} H{left + w - r:.1f} Q{left + w:.1f},{y + 5} {left + w:.1f},{y + 5 + r} V{y + 21 - r} Q{left + w:.1f},{y + 21} {left + w - r:.1f},{y + 21} H{left} Z' fill='{color}'/>")
        out.append(f"<text x='{left + w + 6:.1f}' y='{y + 17}' font-size='11.5' fill='{TEXT}'>{(f'{v:.0%}' if pct else f'{v:.1f}')}</text>")
    out.append("</svg>")
    return "".join(out)
