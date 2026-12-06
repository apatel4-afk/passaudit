import math
import tkinter as tk
from typing import Dict


def score_color(score: int) -> str:
    if score >= 80:
        return "#34d399"
    if score >= 65:
        return "#38bdf8"
    if score >= 45:
        return "#f59e0b"
    return "#ef4444"


def draw_signal_bar(canvas: tk.Canvas, score: int, length: int) -> None:
    canvas.delete("all")
    width = max(canvas.winfo_width(), 440)
    height = max(canvas.winfo_height(), 12)
    blocks = 24
    gap = 3
    cell_w = max(4.0, (width - gap * (blocks - 1)) / blocks)
    lit = 0 if length == 0 else max(1, round((score / 100.0) * blocks))
    color = score_color(score)

    for i in range(blocks):
        x1 = i * (cell_w + gap)
        x2 = x1 + cell_w
        fill = color if i < lit else "#1b1f29"
        canvas.create_rectangle(x1, 2, x2, height - 2, fill=fill, outline="")


def draw_score_gauge(canvas: tk.Canvas, score: int, grade: str, posture: str, font_mono: str) -> None:
    canvas.delete("all")
    cx, cy, r = 110, 92, 60
    start_deg = 215.0
    sweep_deg = 250.0
    clamped = max(0, min(100, int(score)))
    color = score_color(clamped)

    for i in range(21):
        tk_deg = start_deg - (i / 20.0) * sweep_deg
        rad = math.radians(tk_deg)
        major = (i % 5 == 0)
        r1 = r + 7
        r2 = r + (13 if major else 10)
        x1, y1 = cx + r1 * math.cos(rad), cy - r1 * math.sin(rad)
        x2, y2 = cx + r2 * math.cos(rad), cy - r2 * math.sin(rad)
        canvas.create_line(
            x1, y1, x2, y2,
            fill="#52525b" if major else "#27272a",
            width=1.5 if major else 1,
        )

    bbox = (cx - r, cy - r, cx + r, cy + r)
    canvas.create_arc(bbox, start=start_deg, extent=-sweep_deg, style=tk.ARC, outline="#1f242e", width=8)

    if clamped > 0:
        val_extent = -(clamped / 100.0) * sweep_deg
        if abs(val_extent) < 1.0:
            val_extent = -1.0
        canvas.create_arc(bbox, start=start_deg, extent=val_extent, style=tk.ARC, outline=color, width=8)

    canvas.create_text(cx, cy + 2, text=str(clamped), fill="#f4f4f5", font=(font_mono, 24, "bold"))
    canvas.create_text(cx, cy + 24, text=f"GRADE {grade}", fill="#71717a", font=(font_mono, 8, "bold"))
    canvas.create_text(cx, cy + 48, text=posture.upper(), fill=color, font=(font_mono, 8, "bold"))


def draw_vector_radar(canvas: tk.Canvas, radar: Dict[str, int], font_mono: str) -> None:
    canvas.delete("all")
    cx, cy, max_r = 150, 96, 58
    axes = (
        ("lengthScore", "LEN"),
        ("unpredictability", "RAND"),
        ("diversity", "POOL"),
        ("patternSafety", "SAFE"),
        ("crackResistance", "RESIST"),
    )
    n = len(axes)

    def angle_for(idx: int) -> float:
        return -math.pi / 2.0 + (idx * 2.0 * math.pi) / n

    for scale in (0.25, 0.5, 0.75, 1.0):
        pts = []
        for i in range(n):
            a = angle_for(i)
            pts.extend((cx + math.cos(a) * max_r * scale, cy + math.sin(a) * max_r * scale))
        canvas.create_polygon(
            *pts,
            fill="",
            outline="#343b4a" if scale == 1.0 else "#232732",
            width=1,
            dash=(2, 3) if scale == 0.5 else (),
        )

    for i, (_, label) in enumerate(axes):
        a = angle_for(i)
        canvas.create_line(cx, cy, cx + math.cos(a) * max_r, cy + math.sin(a) * max_r, fill="#272b36", width=1)
        lx = cx + math.cos(a) * (max_r + 17)
        ly = cy + math.sin(a) * (max_r + 15)
        cos_a = math.cos(a)
        anchor = "w" if cos_a > 0.25 else ("e" if cos_a < -0.25 else "center")
        canvas.create_text(lx, ly, text=label, anchor=anchor, fill="#a1a1aa", font=(font_mono, 8, "bold"))

    poly_pts = []
    vertex_pts = []
    for i, (key, _) in enumerate(axes):
        val = max(8, min(100, int(radar.get(key, 0)))) / 100.0
        a = angle_for(i)
        px = cx + math.cos(a) * max_r * val
        py = cy + math.sin(a) * max_r * val
        poly_pts.extend((px, py))
        vertex_pts.append((px, py))

    canvas.create_polygon(*poly_pts, fill="#132b24", outline="#34d399", width=2)
    for px, py in vertex_pts:
        canvas.create_rectangle(px - 2.5, py - 2.5, px + 2.5, py + 2.5, fill="#34d399", outline="#090a0d", width=1)


def draw_diagnostics_ring(canvas: tk.Canvas, counts: Dict[str, int], passed_checks: int, font_mono: str) -> None:
    canvas.delete("all")
    cx, cy, r = 100, 82, 52
    bbox = (cx - r, cy - r, cx + r, cy + r)

    segments = (
        (counts.get("critical", 0), "#ef4444"),
        (counts.get("high", 0), "#fb923c"),
        (counts.get("medium", 0), "#f59e0b"),
        (counts.get("low", 0), "#38bdf8"),
        (max(0, passed_checks), "#34d399"),
    )
    active_segs = [(val, col) for val, col in segments if val > 0]
    total = sum(val for val, _ in active_segs) or 1
    issues = sum(counts.get(k, 0) for k in ("critical", "high", "medium", "low"))

    canvas.create_oval(bbox, outline="#1f242e", width=9)

    if len(active_segs) == 1:
        canvas.create_oval(bbox, outline=active_segs[0][1], width=9)
    else:
        angle = 90.0
        for val, col in active_segs:
            sweep = (val / total) * 360.0
            vis_sweep = max(2.0, sweep - 4.0)
            canvas.create_arc(bbox, start=angle, extent=-vis_sweep, style=tk.ARC, outline=col, width=9)
            angle -= sweep

    canvas.create_text(cx, cy - 3, text=f"{passed_checks}/{passed_checks + issues}", fill="#f4f4f5", font=(font_mono, 18, "bold"))
    canvas.create_text(cx, cy + 16, text="PASSED", fill="#71717a", font=(font_mono, 8, "bold"))
