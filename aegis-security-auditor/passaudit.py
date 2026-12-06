import ctypes
import json
import tkinter as tk
from tkinter import filedialog, font as tkfont
from typing import Any, Dict, List, Optional

from charts import (
    draw_diagnostics_ring,
    draw_score_gauge,
    draw_signal_bar,
    draw_vector_radar,
    score_color,
)
from engine import audit_password, generate_secure_secret

BG = "#090a0d"
PANEL = "#101217"
PANEL_ALT = "#14171f"
INNER = "#0b0d11"
BORDER = "#232732"
BORDER_HI = "#343b4a"
FG = "#e4e4e7"
FG_DIM = "#a1a1aa"
FG_MUTED = "#71717a"
MINT = "#34d399"
AMBER = "#f59e0b"
ORANGE = "#fb923c"
RED = "#ef4444"
SKY = "#38bdf8"

SEV_COLORS = {
    "critical": (RED, "#2a1215", "#fca5a5"),
    "high": (ORANGE, "#2a1911", "#fdba74"),
    "medium": (AMBER, "#281e0f", "#fcd34d"),
    "low": (SKY, "#0f202c", "#7dd3fc"),
}

PRESETS = {
    "breach": "password123",
    "habit": "Tr0ub4dor&3_2025",
    "diceware": "correct-horse-battery-staple-42",
    "csprng": None,
}


class PassAuditApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("passaudit — entropy & pattern analyzer")
        self.root.configure(bg=BG)
        self.root.geometry("1240x840")
        self.root.minsize(960, 640)

        self.font_mono = self._pick_font(("Cascadia Code", "JetBrains Mono", "Consolas", "Courier New"))
        self.font_sans = self._pick_font(("Segoe UI", "Inter", "Arial"))

        self.secret_var = tk.StringVar(value=PRESETS["habit"])
        self.gen_len_var = tk.IntVar(value=24)
        self.gen_mode = "symbols"
        self.masked = False
        self.active_preset: Optional[str] = "habit"
        self.last_result: Optional[Dict[str, Any]] = None
        self._toast_after: Optional[str] = None
        self._programmatic_edit = False

        self.preset_buttons: Dict[str, tk.Button] = {}
        self.mode_buttons: Dict[str, tk.Button] = {}
        self.flag_chips: Dict[str, tk.Label] = {}
        self.spec_values: Dict[str, tk.Label] = {}
        self.legend_counts: Dict[str, tk.Label] = {}

        self._build_layout()
        self.secret_var.trace_add("write", self._on_secret_changed)

        self._refresh_generated()
        self._run_audit()
        self.root.after(40, self._redraw_signal_bar)

    def _pick_font(self, candidates: tuple) -> str:
        available = set(tkfont.families(self.root))
        for name in candidates:
            if name in available:
                return name
        return candidates[-1]

    def _make_panel(self, parent: tk.Widget, **pack_or_grid: Any) -> tk.Frame:
        frame = tk.Frame(
            parent,
            bg=PANEL,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=BORDER,
        )
        return frame

    def _make_btn(
        self,
        parent: tk.Widget,
        text: str,
        command: Any,
        accent: bool = False,
        padx: int = 9,
        pady: int = 3,
    ) -> tk.Button:
        bg = MINT if accent else PANEL
        fg = "#051b12" if accent else FG_DIM
        border = MINT if accent else BORDER
        weight = "bold" if accent else "normal"
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground="#2bb886" if accent else "#1c212b",
            activeforeground="#051b12" if accent else FG,
            font=(self.font_mono, 9, weight),
            relief="flat",
            bd=0,
            padx=padx,
            pady=pady,
            highlightthickness=1,
            highlightbackground=border,
            highlightcolor=border,
            cursor="hand2",
        )
        return btn

    def _build_layout(self) -> None:
        # Scrollable canvas wrapper for smaller laptop displays
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)

        self.scroll_canvas = tk.Canvas(outer, bg=BG, highlightthickness=0, bd=0)
        v_scroll = tk.Scrollbar(outer, orient="vertical", command=self.scroll_canvas.yview)
        self.scroll_canvas.configure(yscrollcommand=v_scroll.set)

        v_scroll.pack(side="right", fill="y")
        self.scroll_canvas.pack(side="left", fill="both", expand=True)

        self.container = tk.Frame(self.scroll_canvas, bg=BG, padx=20, pady=16)
        self.canvas_win = self.scroll_canvas.create_window((0, 0), window=self.container, anchor="nw")

        self.container.bind("<Configure>", lambda _e: self.scroll_canvas.configure(scrollregion=self.scroll_canvas.bbox("all")))
        self.scroll_canvas.bind("<Configure>", self._on_viewport_resize)
        self.root.bind_all("<MouseWheel>", self._on_mousewheel)

        self._build_topbar()
        self._build_input_panel()
        self._build_graphics_row()
        self._build_bottom_grid()

        self.toast_lbl = tk.Label(
            self.root,
            text="",
            bg="#181b23",
            fg=FG,
            font=(self.font_mono, 9),
            padx=12,
            pady=6,
            highlightthickness=1,
            highlightbackground=MINT,
        )

    def _on_viewport_resize(self, event: tk.Event) -> None:
        width = min(max(event.width, 900), 1200)
        x_offset = max(0, (event.width - width) // 2)
        self.scroll_canvas.coords(self.canvas_win, x_offset, 0)
        self.scroll_canvas.itemconfigure(self.canvas_win, width=width)

    def _on_mousewheel(self, event: tk.Event) -> None:
        self.scroll_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _build_topbar(self) -> None:
        bar = self._make_panel(self.container)
        bar.pack(fill="x", pady=(0, 10))
        inner = tk.Frame(bar, bg=PANEL, padx=12, pady=8)
        inner.pack(fill="x")

        left = tk.Frame(inner, bg=PANEL)
        left.pack(side="left")

        lock_cv = tk.Canvas(left, width=18, height=18, bg=PANEL, highlightthickness=0)
        lock_cv.create_rectangle(3, 8, 15, 16, outline=MINT, width=1.6)
        lock_cv.create_arc(5, 2, 13, 12, start=0, extent=180, style=tk.ARC, outline=MINT, width=1.6)
        lock_cv.create_oval(8, 11, 10, 13, fill=MINT, outline="")
        lock_cv.pack(side="left", padx=(0, 8))

        tk.Label(left, text="passaudit", bg=PANEL, fg=FG, font=(self.font_mono, 11, "bold")).pack(side="left")
        tk.Label(left, text=" / ", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 10)).pack(side="left")
        tk.Label(left, text="entropy & pattern analyzer", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 9)).pack(side="left")

        offline_box = tk.Frame(left, bg=PANEL, highlightthickness=1, highlightbackground=BORDER, padx=6, pady=2)
        offline_box.pack(side="left", padx=(10, 0))
        dot_cv = tk.Canvas(offline_box, width=8, height=8, bg=PANEL, highlightthickness=0)
        dot_cv.create_oval(1, 1, 7, 7, fill=MINT, outline="")
        dot_cv.pack(side="left", padx=(0, 5))
        tk.Label(offline_box, text="offline", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 8)).pack(side="left")

        right = tk.Frame(inner, bg=PANEL)
        right.pack(side="right")

        tk.Label(right, text="samples:", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8)).pack(side="left", padx=(0, 4))
        for key in ("breach", "habit", "diceware", "csprng"):
            btn = self._make_btn(right, key, lambda k=key: self._select_preset(k), padx=7, pady=2)
            btn.pack(side="left", padx=2)
            self.preset_buttons[key] = btn

        tk.Frame(right, bg=BORDER, width=1, height=18).pack(side="left", padx=8)

        self._make_btn(right, "copy md", self._copy_markdown, padx=7, pady=2).pack(side="left", padx=2)
        self._make_btn(right, "json", self._save_json, padx=7, pady=2).pack(side="left", padx=2)
        self._make_btn(right, "md", self._save_markdown, padx=7, pady=2).pack(side="left", padx=2)
        self._sync_preset_styles()

    def _build_input_panel(self) -> None:
        panel = self._make_panel(self.container)
        panel.pack(fill="x", pady=(0, 10))

        top = tk.Frame(panel, bg=PANEL, padx=14, pady=12)
        top.pack(fill="x")

        prompt = tk.Frame(top, bg=INNER, highlightthickness=1, highlightbackground=BORDER, padx=10, pady=6)
        prompt.pack(fill="x")

        tk.Label(prompt, text=">", bg=INNER, fg=MINT, font=(self.font_mono, 11, "bold")).pack(side="left", padx=(0, 8))

        self.entry = tk.Entry(
            prompt,
            textvariable=self.secret_var,
            bg=INNER,
            fg=FG,
            insertbackground=MINT,
            relief="flat",
            bd=0,
            font=(self.font_mono, 11),
        )
        self.entry.pack(side="left", fill="x", expand=True)

        self.btn_clear = self._make_btn(prompt, "clear", self._clear_input, padx=8, pady=2)
        self.btn_clear.pack(side="right", padx=(4, 0))
        self.btn_mask = self._make_btn(prompt, "mask", self._toggle_mask, padx=8, pady=2)
        self.btn_mask.pack(side="right", padx=(6, 0))

        sig_row = tk.Frame(top, bg=PANEL)
        sig_row.pack(fill="x", pady=(10, 0))

        self.signal_canvas = tk.Canvas(sig_row, height=12, bg=PANEL, highlightthickness=0)
        self.signal_canvas.pack(side="left", fill="x", expand=True, padx=(0, 12))
        self.signal_canvas.bind("<Configure>", lambda _e: self._redraw_signal_bar())

        readout = tk.Frame(sig_row, bg=PANEL)
        readout.pack(side="right")

        self.rating_lbl = tk.Label(
            readout,
            text="MODERATE",
            bg=PANEL_ALT,
            fg=AMBER,
            font=(self.font_mono, 9, "bold"),
            padx=7,
            pady=2,
            highlightthickness=1,
            highlightbackground=BORDER,
        )
        self.rating_lbl.pack(side="left", padx=(0, 8))

        self.verdict_lbl = tk.Label(readout, text="", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9))
        self.verdict_lbl.pack(side="left")

        # 7-column hairline spec strip
        tk.Frame(panel, bg=BORDER, height=1).pack(fill="x")
        strip = tk.Frame(panel, bg=PANEL)
        strip.pack(fill="x")

        cols = (
            ("score", "SCORE"),
            ("entropy", "ENTROPY"),
            ("shannon", "SHANNON"),
            ("pool", "POOL (N)"),
            ("length", "LENGTH (L)"),
            ("gpu", "GPU (10^10/s)"),
            ("online", "ONLINE (100/s)"),
        )
        for idx, (key, title) in enumerate(cols):
            strip.columnconfigure(idx * 2, weight=1)
            cell = tk.Frame(strip, bg=PANEL, padx=12, pady=8)
            cell.grid(row=0, column=idx * 2, sticky="nsew")
            tk.Label(cell, text=title, bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8), anchor="w").pack(fill="x")
            val_lbl = tk.Label(cell, text="--", bg=PANEL, fg=FG, font=(self.font_mono, 10, "bold"), anchor="w")
            val_lbl.pack(fill="x")
            self.spec_values[key] = val_lbl
            if idx < len(cols) - 1:
                tk.Frame(strip, bg=BORDER, width=1).grid(row=0, column=idx * 2 + 1, sticky="ns")

    def _build_graphics_row(self) -> None:
        row = tk.Frame(self.container, bg=BG)
        row.pack(fill="x", pady=(0, 10))
        for col in range(3):
            row.columnconfigure(col, weight=1, uniform="graphs")

        # Card 1: Strength Index
        c1 = self._make_panel(row)
        c1.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        c1_in = tk.Frame(c1, bg=PANEL, padx=14, pady=12)
        c1_in.pack(fill="both", expand=True)

        h1 = tk.Frame(c1_in, bg=PANEL)
        h1.pack(fill="x")
        tk.Label(h1, text="STRENGTH INDEX", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9, "bold")).pack(side="left")
        self.meta_badge = tk.Label(h1, text="16 chars · grade C", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8))
        self.meta_badge.pack(side="right")

        self.gauge_canvas = tk.Canvas(c1_in, width=220, height=166, bg=PANEL, highlightthickness=0)
        self.gauge_canvas.pack(pady=4)

        tk.Frame(c1_in, bg=BORDER, height=1).pack(fill="x", pady=(4, 8))
        flags_row = tk.Frame(c1_in, bg=PANEL)
        flags_row.pack()
        for key, label in (("lower", "a-z"), ("upper", "A-Z"), ("digit", "0-9"), ("symbol", "!@#")):
            lbl = tk.Label(
                flags_row,
                text=label,
                bg=PANEL,
                fg=FG_MUTED,
                font=(self.font_mono, 8),
                padx=8,
                pady=2,
                highlightthickness=1,
                highlightbackground=BORDER,
            )
            lbl.pack(side="left", padx=3)
            self.flag_chips[key] = lbl

        # Card 2: 5-Axis Vector
        c2 = self._make_panel(row)
        c2.grid(row=0, column=1, sticky="nsew", padx=3)
        c2_in = tk.Frame(c2, bg=PANEL, padx=14, pady=12)
        c2_in.pack(fill="both", expand=True)

        h2 = tk.Frame(c2_in, bg=PANEL)
        h2.pack(fill="x")
        tk.Label(h2, text="5-AXIS VECTOR", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9, "bold")).pack(side="left")
        tk.Label(h2, text="5 dimensions", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8)).pack(side="right")

        self.radar_canvas = tk.Canvas(c2_in, width=300, height=192, bg=PANEL, highlightthickness=0)
        self.radar_canvas.pack(expand=True, pady=(6, 0))

        # Card 3: Rule Diagnostics
        c3 = self._make_panel(row)
        c3.grid(row=0, column=2, sticky="nsew", padx=(6, 0))
        c3_in = tk.Frame(c3, bg=PANEL, padx=14, pady=12)
        c3_in.pack(fill="both", expand=True)

        h3 = tk.Frame(c3_in, bg=PANEL)
        h3.pack(fill="x")
        tk.Label(h3, text="RULE DIAGNOSTICS", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9, "bold")).pack(side="left")
        self.diag_meta = tk.Label(h3, text="6/7 passed", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8))
        self.diag_meta.pack(side="right")

        self.ring_canvas = tk.Canvas(c3_in, width=200, height=166, bg=PANEL, highlightthickness=0)
        self.ring_canvas.pack(pady=4)

        tk.Frame(c3_in, bg=BORDER, height=1).pack(fill="x", pady=(4, 8))
        leg_row = tk.Frame(c3_in, bg=PANEL)
        leg_row.pack(fill="x")
        for key, label, col in (
            ("critical", "crit", RED),
            ("high", "high", ORANGE),
            ("medium", "med", AMBER),
            ("low", "low", SKY),
            ("passed", "pass", MINT),
        ):
            item = tk.Frame(leg_row, bg=PANEL)
            item.pack(side="left", expand=True)
            sq = tk.Canvas(item, width=7, height=7, bg=PANEL, highlightthickness=0)
            sq.create_rectangle(0, 0, 7, 7, fill=col, outline="")
            sq.pack(side="left", padx=(0, 3))
            tk.Label(item, text=label, bg=PANEL, fg=FG_DIM, font=(self.font_mono, 8)).pack(side="left")
            cnt = tk.Label(item, text="0", bg=PANEL, fg=FG, font=(self.font_mono, 8, "bold"))
            cnt.pack(side="left", padx=(3, 0))
            self.legend_counts[key] = cnt

    def _build_bottom_grid(self) -> None:
        grid = tk.Frame(self.container, bg=BG)
        grid.pack(fill="both", expand=True)
        grid.columnconfigure(0, weight=12, uniform="bottom")
        grid.columnconfigure(1, weight=9, uniform="bottom")

        # Left: Pattern & Weakness Trace
        left_panel = self._make_panel(grid)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        left_in = tk.Frame(left_panel, bg=PANEL, padx=14, pady=12)
        left_in.pack(fill="both", expand=True)

        lh = tk.Frame(left_in, bg=PANEL)
        lh.pack(fill="x", pady=(0, 10))
        tk.Label(lh, text="PATTERN & WEAKNESS TRACE", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9, "bold")).pack(side="left")
        self.trace_count_lbl = tk.Label(lh, text="0 warnings", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8))
        self.trace_count_lbl.pack(side="right")

        self.findings_container = tk.Frame(left_in, bg=PANEL)
        self.findings_container.pack(fill="both", expand=True)

        # Right Stack: CSPRNG Generator + Scoring Model
        right_stack = tk.Frame(grid, bg=BG)
        right_stack.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        gen_panel = self._make_panel(right_stack)
        gen_panel.pack(fill="x", pady=(0, 10))
        gen_in = tk.Frame(gen_panel, bg=PANEL, padx=14, pady=12)
        gen_in.pack(fill="both", expand=True)

        gh = tk.Frame(gen_in, bg=PANEL)
        gh.pack(fill="x", pady=(0, 8))
        tk.Label(gh, text="CSPRNG GENERATOR", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9, "bold")).pack(side="left")
        tk.Label(gh, text="secrets module", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8)).pack(side="right")

        slider_row = tk.Frame(gen_in, bg=PANEL)
        slider_row.pack(fill="x", pady=(0, 8))
        self.gen_len_lbl = tk.Label(slider_row, text="len=24", bg=PANEL, fg=FG, font=(self.font_mono, 9, "bold"), width=7, anchor="w")
        self.gen_len_lbl.pack(side="left")

        scale = tk.Scale(
            slider_row,
            from_=12,
            to=64,
            orient="horizontal",
            variable=self.gen_len_var,
            showvalue=False,
            bg=PANEL,
            fg=MINT,
            troughcolor="#262b38",
            activebackground=MINT,
            highlightthickness=0,
            bd=0,
            sliderlength=18,
            sliderrelief="flat",
            command=lambda _v: self._refresh_generated(),
        )
        scale.pack(side="left", fill="x", expand=True, padx=(8, 0))

        modes_row = tk.Frame(gen_in, bg=PANEL)
        modes_row.pack(fill="x", pady=(0, 10))
        for key, label in (("symbols", "symbols"), ("alphanum", "alphanum"), ("passphrase", "diceware"), ("hex", "hex256")):
            btn = self._make_btn(modes_row, label, lambda k=key: self._select_gen_mode(k))
            btn.pack(side="left", padx=(0, 5))
            self.mode_buttons[key] = btn
        self._sync_mode_styles()

        out_box = tk.Frame(gen_in, bg=INNER, highlightthickness=1, highlightbackground=BORDER, padx=11, pady=10)
        out_box.pack(fill="x")

        self.generated_lbl = tk.Label(
            out_box,
            text="",
            bg=INNER,
            fg=MINT,
            font=(self.font_mono, 10),
            anchor="w",
            justify="left",
            wraplength=420,
        )
        self.generated_lbl.pack(fill="x", pady=(0, 10))

        out_btns = tk.Frame(out_box, bg=INNER)
        out_btns.pack(fill="x")
        self._make_btn(out_btns, "regen", self._refresh_generated, accent=True).pack(side="left", padx=(0, 5))
        self._make_btn(out_btns, "audit", self._audit_generated).pack(side="left", padx=(0, 5))
        self._make_btn(out_btns, "copy", self._copy_generated).pack(side="left")

        # Scoring Model Panel
        spec_panel = self._make_panel(right_stack)
        spec_panel.pack(fill="x")
        spec_in = tk.Frame(spec_panel, bg=PANEL, padx=14, pady=12)
        spec_in.pack(fill="both", expand=True)

        sh = tk.Frame(spec_in, bg=PANEL)
        sh.pack(fill="x", pady=(0, 8))
        tk.Label(sh, text="SCORING MODEL", bg=PANEL, fg=FG_DIM, font=(self.font_mono, 9, "bold")).pack(side="left")
        tk.Label(sh, text="deterministic · zero-upload", bg=PANEL, fg=FG_MUTED, font=(self.font_mono, 8)).pack(side="right")

        f_box = tk.Frame(spec_in, bg=INNER, highlightthickness=1, highlightbackground=BORDER, padx=11, pady=9)
        f_box.pack(fill="x")

        formulas = (
            ("H_pool = L * log2(N)", " // search space"),
            ("H_shannon = -sum(p * log2(p)) * L", " // spread"),
            ("H_eff = min(H_pool, H_shannon*1.15+10) - pen", ""),
            ("t_crack = 2^(H_eff - 1) / rate", " // 1e10/s, 100/s"),
        )
        for code, comment in formulas:
            line = tk.Frame(f_box, bg=INNER)
            line.pack(fill="x", pady=1)
            tk.Label(line, text=code, bg=INNER, fg=FG, font=(self.font_mono, 8)).pack(side="left")
            if comment:
                tk.Label(line, text=comment, bg=INNER, fg=FG_MUTED, font=(self.font_mono, 8)).pack(side="left")

    def _sync_preset_styles(self) -> None:
        for key, btn in self.preset_buttons.items():
            active = (key == self.active_preset)
            btn.configure(
                bg="#1c212b" if active else PANEL,
                fg=MINT if active else FG_DIM,
                highlightbackground=MINT if active else BORDER,
                highlightcolor=MINT if active else BORDER,
            )

    def _sync_mode_styles(self) -> None:
        for key, btn in self.mode_buttons.items():
            active = (key == self.gen_mode)
            btn.configure(
                bg="#1c212b" if active else PANEL,
                fg=MINT if active else FG_DIM,
                highlightbackground=MINT if active else BORDER,
                highlightcolor=MINT if active else BORDER,
            )

    def _select_preset(self, key: str) -> None:
        self.active_preset = key
        self._sync_preset_styles()
        value = generate_secure_secret(32, "symbols") if key == "csprng" else PRESETS[key]
        self._programmatic_edit = True
        self.secret_var.set(value)
        self._programmatic_edit = False

    def _select_gen_mode(self, mode: str) -> None:
        self.gen_mode = mode
        self._sync_mode_styles()
        self._refresh_generated()

    def _on_secret_changed(self, *_args: Any) -> None:
        if not self._programmatic_edit and self.active_preset is not None:
            self.active_preset = None
            self._sync_preset_styles()
        self._run_audit()

    def _toggle_mask(self) -> None:
        self.masked = not self.masked
        self.entry.configure(show="*" if self.masked else "")
        self.btn_mask.configure(text="unmask" if self.masked else "mask")

    def _clear_input(self) -> None:
        self.active_preset = None
        self._sync_preset_styles()
        self._programmatic_edit = True
        self.secret_var.set("")
        self._programmatic_edit = False
        self.entry.focus_set()

    def _redraw_signal_bar(self) -> None:
        if not self.last_result:
            return
        draw_signal_bar(
            self.signal_canvas,
            self.last_result["summary"]["score"],
            self.last_result["metrics"]["length"],
        )

    def _run_audit(self) -> None:
        res = audit_password(self.secret_var.get())
        self.last_result = res
        m = res["metrics"]
        s = res["summary"]
        findings = res["findings"]

        color = score_color(s["score"])
        self.rating_lbl.configure(text=m["rating"].upper(), fg=color)

        if m["length"] == 0:
            verdict_txt = "awaiting input"
        elif not findings and m["effectiveBits"] >= 72:
            verdict_txt = f"{m['effectiveBits']} effective bits — zero pattern penalties"
        else:
            top = findings[0]["title"].lower() if findings else "low entropy"
            verdict_txt = f"{m['effectiveBits']} effective bits — {top}"
        self.verdict_lbl.configure(text=verdict_txt)

        self.spec_values["score"].configure(text=f"{s['score']} / 100")
        self.spec_values["entropy"].configure(text=f"{m['effectiveBits']} bits")
        self.spec_values["shannon"].configure(text=f"{m['shannonPerChar']} b/c")
        self.spec_values["pool"].configure(text=str(m["charsetSize"]))
        self.spec_values["length"].configure(text=str(m["length"]))
        self.spec_values["gpu"].configure(text=m["offlineCrackTime"])
        self.spec_values["online"].configure(text=m["onlineCrackTime"])

        self.meta_badge.configure(text=f"{m['length']} chars · grade {s['grade']}")
        self.diag_meta.configure(text=f"{s['passedChecks']}/{s['totalChecksCount']} passed")
        w_cnt = len(findings)
        self.trace_count_lbl.configure(text=f"{w_cnt} warning{'' if w_cnt == 1 else 's'}")

        self.legend_counts["critical"].configure(text=str(s["counts"]["critical"]))
        self.legend_counts["high"].configure(text=str(s["counts"]["high"]))
        self.legend_counts["medium"].configure(text=str(s["counts"]["medium"]))
        self.legend_counts["low"].configure(text=str(s["counts"]["low"]))
        self.legend_counts["passed"].configure(text=str(s["passedChecks"]))

        class_map = {
            "lower": m["hasLower"],
            "upper": m["hasUpper"],
            "digit": m["hasDigit"],
            "symbol": m["hasSymbol"],
        }
        for key, lbl in self.flag_chips.items():
            met = class_map[key]
            lbl.configure(
                fg=MINT if met else FG_MUTED,
                bg="#122720" if met else PANEL,
                highlightbackground=MINT if met else BORDER,
                highlightcolor=MINT if met else BORDER,
            )

        self._redraw_signal_bar()
        draw_score_gauge(self.gauge_canvas, s["score"], s["grade"], s["posture"], self.font_mono)
        draw_vector_radar(self.radar_canvas, s["radar"], self.font_mono)
        draw_diagnostics_ring(self.ring_canvas, s["counts"], s["passedChecks"], self.font_mono)
        self._render_findings(findings, m["length"])

    def _render_findings(self, findings: List[Dict[str, str]], length: int) -> None:
        for child in self.findings_container.winfo_children():
            child.destroy()

        if not findings and length > 0:
            ok = tk.Frame(
                self.findings_container,
                bg="#0f211c",
                highlightthickness=1,
                highlightbackground=MINT,
                padx=12,
                pady=12,
            )
            ok.pack(fill="x")
            tk.Label(ok, text="[PASS] 0 predictable pattern rules triggered", bg="#0f211c", fg=MINT, font=(self.font_mono, 9, "bold"), anchor="w").pack(fill="x")
            tk.Label(
                ok,
                text="Sufficient length, mixed character space, and no dictionary, keyboard-walk, or year-suffix matches.",
                bg="#0f211c",
                fg=FG_DIM,
                font=(self.font_sans, 9),
                anchor="w",
                justify="left",
                wraplength=540,
            ).pack(fill="x", pady=(4, 0))
            return

        for f in findings:
            accent, badge_bg, badge_fg = SEV_COLORS.get(f["severity"], (SKY, "#0f202c", "#7dd3fc"))
            card = tk.Frame(self.findings_container, bg=INNER, highlightthickness=1, highlightbackground=BORDER)
            card.pack(fill="x", pady=(0, 8))

            stripe = tk.Frame(card, bg=accent, width=3)
            stripe.pack(side="left", fill="y")

            body = tk.Frame(card, bg=INNER, padx=11, pady=9)
            body.pack(side="left", fill="both", expand=True)

            head = tk.Frame(body, bg=INNER)
            head.pack(fill="x")

            tk.Label(
                head,
                text=f"{f['id']} · {f['severity'].upper()}",
                bg=badge_bg,
                fg=badge_fg,
                font=(self.font_mono, 8, "bold"),
                padx=5,
                pady=1,
            ).pack(side="left", padx=(0, 8))

            tk.Label(head, text=f["title"], bg=INNER, fg=FG, font=(self.font_sans, 10, "bold"), anchor="w").pack(side="left", fill="x")

            tk.Label(
                body,
                text=f["description"],
                bg=INNER,
                fg=FG_DIM,
                font=(self.font_sans, 9),
                anchor="w",
                justify="left",
                wraplength=520,
            ).pack(fill="x", pady=(5, 4))

            tk.Label(
                body,
                text=f"> fix: {f['fix']}",
                bg=INNER,
                fg=MINT,
                font=(self.font_mono, 8),
                anchor="w",
                justify="left",
                wraplength=520,
            ).pack(fill="x")

    def _refresh_generated(self) -> None:
        length = int(self.gen_len_var.get())
        self.gen_len_lbl.configure(text=f"len={length}")
        self.generated_lbl.configure(text=generate_secure_secret(length, self.gen_mode))

    def _audit_generated(self) -> None:
        self.active_preset = None
        self._sync_preset_styles()
        self._programmatic_edit = True
        self.secret_var.set(self.generated_lbl.cget("text"))
        self._programmatic_edit = False
        self._show_toast("loaded into analyzer")

    def _copy_to_clipboard(self, text: str, message: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update()
        self._show_toast(message)

    def _copy_generated(self) -> None:
        self._copy_to_clipboard(self.generated_lbl.cget("text"), "copied secret")

    def _build_markdown(self) -> str:
        r = self.last_result
        if not r:
            return ""
        m = r["metrics"]
        s = r["summary"]
        lines = [
            "# passaudit report",
            f"- score: **{s['score']}/100** (grade **{s['grade']}** · {m['rating']})",
            f"- entropy: **{m['effectiveBits']} bits** (shannon {m['shannonPerChar']} b/c · pool {m['charsetSize']} · len {m['length']})",
            f"- crack estimate: GPU **{m['offlineCrackTime']}** | online **{m['onlineCrackTime']}**",
            "",
        ]
        if not r["findings"]:
            lines.append("`[PASS]` 0 predictable pattern weaknesses detected.")
        else:
            lines.append("## trace")
            for f in r["findings"]:
                lines.append(f"- `[{f['id']} {f['severity'].upper()}]` {f['title']} — {f['fix']}")
        return "\n".join(lines)

    def _copy_markdown(self) -> None:
        md = self._build_markdown()
        if md:
            self._copy_to_clipboard(md, "copied markdown summary")

    def _save_json(self) -> None:
        if not self.last_result:
            return
        path = filedialog.asksaveasfilename(
            title="Save JSON Report",
            defaultextension=".json",
            initialfile="passaudit-report.json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self.last_result, fh, indent=2)
            self._show_toast("saved json report")

    def _save_markdown(self) -> None:
        md = self._build_markdown()
        if not md:
            return
        path = filedialog.asksaveasfilename(
            title="Save Markdown Report",
            defaultextension=".md",
            initialfile="passaudit-report.md",
            filetypes=[("Markdown files", "*.md"), ("All files", "*.*")],
        )
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(md + "\n")
            self._show_toast("saved markdown report")

    def _show_toast(self, message: str) -> None:
        if self._toast_after is not None:
            self.root.after_cancel(self._toast_after)
        self.toast_lbl.configure(text=message)
        self.toast_lbl.place(relx=1.0, rely=1.0, x=-18, y=-18, anchor="se")
        self._toast_after = self.root.after(2100, self.toast_lbl.place_forget)


def main() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    PassAuditApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
