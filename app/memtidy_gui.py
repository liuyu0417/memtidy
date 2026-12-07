#!/usr/bin/env python3
"""memtidy GUI — Windows 内存 / 缓存 / 页面链表清理（Win11 深色 Mica 外框）。

底层复用 memtidy.py 的 ACTIONS；本文件只做界面层，不重复实现系统调用。
启动（独立进程，不随会话回收）：
  pythonw.exe memtidy_gui.py
"""

from __future__ import annotations

import ctypes
import os
import queue
import sys
import threading
import tkinter as tk
from ctypes import wintypes
from tkinter import ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from memtidy import ACTIONS, Result, environment, is_admin, run_action  # noqa: E402
import memstats  # noqa: E402
from memstats import fmt_bytes  # noqa: E402

# ---------------------------------------------------------------- Win11 DWM

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWA_SYSTEMBACKDROP_TYPE = 38
DWMWCP_ROUND = 2
DWMSBT_MAINWINDOW = 2  # Mica

BG = "#1b1b1f"
BG_CARD = "#232329"
BG_HOVER = "#2c2c34"
FG = "#e8e8ee"
FG_DIM = "#8d8d99"
ACCENT = "#4d9fff"
OK_COLOR = "#4ec9a0"
FAIL_COLOR = "#f06a6a"
WARN_COLOR = "#e0b050"


def _hwnd_top(widget: tk.Misc) -> int:
    """Tk 的 winfo_id 是子窗口；DWM 属性必须设在顶层 HWND 上。"""
    hwnd = widget.winfo_id()
    GA_ROOT = 2
    top = ctypes.windll.user32.GetAncestor(hwnd, GA_ROOT)
    return top or hwnd


def apply_mica(root: tk.Tk) -> bool:
    """Win11 深色标题栏 + 圆角 + Mica。失败静默降级为纯色背景。"""
    try:
        root.update_idletasks()
        hwnd = _hwnd_top(root)
        dwm = ctypes.windll.dwmapi
        v = ctypes.c_int(1)
        r1 = dwm.DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE,
                                       ctypes.byref(v), ctypes.sizeof(v))
        corner = ctypes.c_int(DWMWCP_ROUND)
        dwm.DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE,
                                  ctypes.byref(corner), ctypes.sizeof(corner))
        backdrop = ctypes.c_int(DWMSBT_MAINWINDOW)
        r3 = dwm.DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE,
                                       ctypes.byref(backdrop), ctypes.sizeof(backdrop))
        return r1 == 0 and r3 == 0
    except Exception:
        return False


# ---------------------------------------------------------------- widgets


class Card(tk.Frame):
    """一块可点击的动作卡片。"""

    def __init__(self, master, action, on_run, **kw):
        super().__init__(master, bg=BG_CARD, highlightthickness=1,
                         highlightbackground="#33333c", **kw)
        self.action = action
        self._on_run = on_run
        self._enabled = True

        pad = tk.Frame(self, bg=BG_CARD)
        pad.pack(fill="both", expand=True, padx=14, pady=12)

        head = tk.Frame(pad, bg=BG_CARD)
        head.pack(fill="x")

        self.badge = tk.Label(head, text=action.short, bg="#31313c", fg=ACCENT,
                              font=("Consolas", 11, "bold"), width=2,
                              padx=6, pady=2)
        self.badge.pack(side="left")

        self.title = tk.Label(head, text=action.name, bg=BG_CARD, fg=FG,
                              font=("Microsoft YaHei UI", 11, "bold"), anchor="w")
        self.title.pack(side="left", padx=(10, 0))

        self.state = tk.Label(head, text="", bg=BG_CARD, fg=FG_DIM,
                              font=("Consolas", 10), anchor="e")
        self.state.pack(side="right")

        self.desc = tk.Label(pad, text=self._desc(), bg=BG_CARD, fg=FG_DIM,
                             font=("Microsoft YaHei UI", 9), anchor="w",
                             justify="left")
        self.desc.pack(fill="x", pady=(8, 0))

        self.btn = tk.Button(pad, text="执行", command=self._click,
                             bg="#31313c", fg=FG, activebackground=ACCENT,
                             activeforeground="#0d0d10", relief="flat",
                             font=("Microsoft YaHei UI", 9), cursor="hand2",
                             borderwidth=0, padx=16, pady=3)
        self.btn.pack(side="right", pady=(8, 0))

        for w in (self, pad, head, self.title, self.desc):
            w.bind("<Enter>", self._hover_in)
            w.bind("<Leave>", self._hover_out)
        self.bind("<Button-1>", lambda e: self._click())

    def _desc(self) -> str:
        if not self.action.privilege:
            return "普通用户即可执行 · 只清理本进程工作集"
        return "需要管理员权限 · 直接调用 ntdll!NtSetSystemInformation"

    def _hover_in(self, _evt=None):
        for w in (self, self.desc.master, self.desc.master.master):
            try:
                w.configure(bg=BG_HOVER)
            except tk.TclError:
                pass
        for c in self.desc.master.winfo_children():
            if isinstance(c, tk.Label) and c is not self.badge:
                c.configure(bg=BG_HOVER)
        self.badge.configure(bg="#3a3a46")
        self.btn.configure(bg="#3a3a46")

    def _hover_out(self, _evt=None):
        for w in (self, self.desc.master, self.desc.master.master):
            try:
                w.configure(bg=BG_CARD)
            except tk.TclError:
                pass
        for c in self.desc.master.winfo_children():
            if isinstance(c, tk.Label) and c is not self.badge:
                c.configure(bg=BG_CARD)
        self.badge.configure(bg="#31313c")
        self.btn.configure(bg="#31313c")

    def _click(self):
        if self._enabled:
            self._on_run(self.action)

    def set_enabled(self, on: bool):
        self._enabled = on
        self.btn.configure(state="normal" if on else "disabled",
                           text="执行" if on else "…")

    def show_result(self, r: Result):
        color = {"ok": OK_COLOR, "skipped": WARN_COLOR,
                 "dry-run": FG_DIM, "failed": FAIL_COLOR,
                 "error": FAIL_COLOR}.get(r.status, FG_DIM)
        label = {"ok": "成功", "skipped": "跳过", "dry-run": "试运行",
                 "failed": "失败", "error": "异常"}.get(r.status, r.status)
        text = label
        if r.ntstatus is not None:
            text += f" · NTSTATUS 0x{r.ntstatus & 0xFFFFFFFF:08X}"
        self.state.configure(text=text, fg=color)
        self.btn.configure(text="执行", state="normal")
        self._enabled = True


# ---------------------------------------------------------------- app


class MetricsBar(tk.Frame):
    """四格实时内存读数 + 清理前后差值。"""

    FIELDS = (
        ("available", "可用内存"),
        ("standby", "备用缓存"),
        ("cache", "文件缓存"),
        ("used", "已用"),
    )

    def __init__(self, master, **kw):
        super().__init__(master, bg=BG_CARD, highlightthickness=1,
                         highlightbackground="#33333c", **kw)
        self.baseline: memstats.MemorySnapshot | None = None
        self.cells: dict[str, tuple[tk.Label, tk.Label]] = {}

        box = tk.Frame(self, bg=BG_CARD)
        box.pack(fill="both", expand=True, padx=16, pady=12)

        for key, label in self.FIELDS:
            col = tk.Frame(box, bg=BG_CARD)
            col.pack(side="left", expand=True, fill="x")

            tk.Label(col, text=label, bg=BG_CARD, fg=FG_DIM,
                     font=("Microsoft YaHei UI", 8)).pack(anchor="w")
            val = tk.Label(col, text="—", bg=BG_CARD, fg=FG,
                           font=("Segoe UI Variable Display", 15, "bold"))
            val.pack(anchor="w")
            delta = tk.Label(col, text="", bg=BG_CARD, fg=FG_DIM,
                             font=("Consolas", 8))
            delta.pack(anchor="w")

            self.cells[key] = (val, delta)

        self.lbl_note = tk.Label(box, text="", bg=BG_CARD, fg=FG_DIM,
                                 font=("Microsoft YaHei UI", 8), anchor="e")
        self.lbl_note.pack(side="right", padx=(8, 0))

    def _values(self, s: memstats.MemorySnapshot) -> dict[str, int]:
        return {
            "available": s.available,
            "standby": s.standby,
            "cache": s.cache,
            "used": s.used,
        }

    def refresh_baseline(self) -> None:
        """首次进入界面（或点刷新）时记下基线。"""
        try:
            s = memstats.snapshot()
        except Exception:
            return
        self.baseline = s
        self._render(s, None)

    def set_baseline(self, s: memstats.MemorySnapshot) -> None:
        self.baseline = s

    def show_after(self, after: memstats.MemorySnapshot) -> None:
        self._render(after, self.baseline)

    def _render(self, cur, base) -> None:
        vals = self._values(cur)
        base_vals = self._values(base) if base else {}
        for key, _label in self.FIELDS:
            val_lbl, delta_lbl = self.cells[key]
            val_lbl.configure(text=fmt_bytes(vals[key]))
            high = {"available": True, "used": False}.get(key, False)
            val_lbl.configure(
                fg=OK_COLOR if high and vals[key] > 0.9 * cur.total * 0.3 else FG)

            if not base:
                delta_lbl.configure(text="", fg=FG_DIM)
                continue
            diff = vals[key] - base_vals.get(key, 0)
            if abs(diff) < 32 * 1024 * 1024:      # 小于 32MB 不显示噪声
                delta_lbl.configure(text="≈ 无变化", fg=FG_DIM)
                continue
            gain = (diff < 0) if key != "available" else (diff > 0)
            arrow = "↓" if diff < 0 else "↑"
            delta_lbl.configure(
                text=f"{arrow} {fmt_bytes(abs(diff))}",
                fg=OK_COLOR if gain else WARN_COLOR)

        if base:
            freed = (cur.available - base.available)
            if freed > 32 * 1024 * 1024:
                self.lbl_note.configure(
                    text=f"本次释放 {fmt_bytes(freed)}",
                    fg=OK_COLOR)
            else:
                self.lbl_note.configure(text="", fg=FG_DIM)



class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.queue: queue.Queue = queue.Queue()
        self.busy = False
        self.cards: dict[str, Card] = {}

        root.title("memtidy — Windows 内存清理")
        root.configure(bg=BG)
        root.geometry("760x720")
        root.minsize(680, 620)

        self.mica = apply_mica(root)

        self._build()
        self._poll()

    def _build(self):
        # ---- header
        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=22, pady=(18, 6))

        tk.Label(head, text="memtidy", bg=BG, fg=FG,
                 font=("Segoe UI Variable Display", 20, "bold")).pack(side="left")
        tk.Label(head, text="内存 · 缓存 · 页面链表清理", bg=BG, fg=FG_DIM,
                 font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(12, 0), pady=(8, 0))

        # ---- status bar
        env = environment()
        admin = env["is_admin"]
        stat = tk.Frame(self.root, bg=BG)
        stat.pack(fill="x", padx=22, pady=(0, 10))
        self.lbl_admin = tk.Label(
            stat,
            text="管理员权限：已获得" if admin else "管理员权限：未获得（S/M/B/L/F 会跳过）",
            bg=BG, fg=OK_COLOR if admin else WARN_COLOR,
            font=("Microsoft YaHei UI", 9))
        self.lbl_admin.pack(side="left")
        self.lbl_plat = tk.Label(stat, text=env["platform"], bg=BG, fg=FG_DIM,
                                 font=("Consolas", 8))
        self.lbl_plat.pack(side="right")

        # ---- metrics strip
        self.metrics = MetricsBar(self.root)
        self.metrics.pack(fill="x", padx=18, pady=(0, 10))
        self.metrics.refresh_baseline()

        # ---- cards
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=18)

        for a in ACTIONS:
            card = Card(body, a, self._run_one)
            card.pack(fill="x", pady=4)
            self.cards[a.code] = card

        # ---- footer
        foot = tk.Frame(self.root, bg=BG)
        foot.pack(fill="x", padx=22, pady=(10, 16))

        self.btn_all = tk.Button(
            foot, text="全部清理", command=self._run_all,
            bg=ACCENT, fg="#0d0d10", activebackground="#6fb2ff",
            activeforeground="#0d0d10", relief="flat", borderwidth=0,
            font=("Microsoft YaHei UI", 10, "bold"), padx=26, pady=6,
            cursor="hand2")
        self.btn_all.pack(side="left")

        self.btn_dry = tk.Button(
            foot, text="试运行（只探权限）", command=self._run_dry,
            bg="#31313c", fg=FG, activebackground=BG_HOVER,
            activeforeground=FG, relief="flat", borderwidth=0,
            font=("Microsoft YaHei UI", 9), padx=18, pady=6, cursor="hand2")
        self.btn_dry.pack(side="left", padx=(10, 0))

        self.lbl_msg = tk.Label(foot, text="", bg=BG, fg=FG_DIM,
                                font=("Microsoft YaHei UI", 9))
        self.lbl_msg.pack(side="right")

    # ---- execution (worker thread, UI via queue)

    def _dispatch(self, actions, dry_run=False):
        if self.busy:
            return
        self.busy = True
        for c in self.cards.values():
            c.set_enabled(False)
        self.btn_all.configure(state="disabled")
        self.btn_dry.configure(state="disabled")
        self.lbl_msg.configure(text="执行中…", fg=FG_DIM)
        self.metrics.refresh_baseline()      # 执行前定基线

        admin = is_admin()

        def work():
            out = []
            for a in actions:
                out.append(run_action(a, dry_run, admin))
                self.queue.put(("one", out[-1]))
            self.queue.put(("done", out))

        threading.Thread(target=work, daemon=True).start()

    def _run_one(self, action):
        self._dispatch([action])

    def _run_all(self):
        self._dispatch(list(ACTIONS))

    def _run_dry(self):
        self._dispatch(list(ACTIONS), dry_run=True)

    def _poll(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "one":
                    card = self.cards.get(payload.code)
                    if card:
                        card.show_result(payload)
                elif kind == "done":
                    self._finish(payload)
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _finish(self, results):
        self.busy = False
        ok = sum(1 for r in results if r.status == "ok")
        skip = sum(1 for r in results if r.status == "skipped")
        fail = sum(1 for r in results if r.status in ("failed", "error"))
        parts = []
        if ok:
            parts.append(f"{ok} 成功")
        if skip:
            parts.append(f"{skip} 跳过")
        if fail:
            parts.append(f"{fail} 失败")
        self.lbl_msg.configure(
            text="完成 · " + " / ".join(parts) if parts else "完成",
            fg=OK_COLOR if not fail else WARN_COLOR)

        # 清理后重新采样：这是"到底有没有用"的唯一硬证据
        try:
            if self.metrics.baseline:
                self.root.after(700, lambda: self.metrics.show_after(
                    memstats.snapshot()))
        except Exception:
            pass

        for c in self.cards.values():
            c.set_enabled(True)
            c.btn.configure(text="执行")
        self.btn_all.configure(state="normal")
        self.btn_dry.configure(state="normal")


def selftest(log_path: str) -> int:
    """无人工干预地走完 建窗 → 建卡片 → 执行 → 回显 的整条链路。"""
    lines: list[str] = []

    def log(msg: str) -> None:
        lines.append(msg)

    root = tk.Tk()
    app = App(root)
    root.update_idletasks()
    root.update()

    log(f"window.title={root.title()}")
    log(f"window.geometry={root.winfo_width()}x{root.winfo_height()}")
    log(f"mica_applied={app.mica}")

    def walk(w, depth=0):
        for c in w.winfo_children():
            log(f"  {depth:>2} {type(c).__name__:<10} {c.winfo_class():<12} "
                f"{c.winfo_width()}x{c.winfo_height()}")
            walk(c, depth + 1)

    log("--- widget tree ---")
    walk(root)

    log("--- cards ---")
    for code, card in app.cards.items():
        log(f"card {code:<12} title={card.title.cget('text')} "
            f"btn={card.btn.cget('text')} state={card.btn.cget('state')}")

    log("--- metrics baseline ---")
    b = app.metrics.baseline
    if b:
        log(f"total={fmt_bytes(b.total)} available={fmt_bytes(b.available)} "
            f"standby={fmt_bytes(b.standby)} cache={fmt_bytes(b.cache)}")
        for key, _ in MetricsBar.FIELDS:
            val, delta = app.metrics.cells[key]
            log(f"  cell {key:<10} value={val.cget('text')} delta={delta.cget('text')}")
    else:
        log("baseline=None  <-- 失败")

    admin = is_admin()
    log(f"--- dry run (admin={admin}) ---")
    for a in ACTIONS:
        r = run_action(a, dry_run=True, admin=admin)
        app.cards[a.code].show_result(r)
        root.update()
        log(f"{r.code:<12} status={r.status:<8} label={app.cards[a.code].state.cget('text')}")

    log("--- real run ---")
    for a in ACTIONS:
        r = run_action(a, dry_run=False, admin=admin)
        app.cards[a.code].show_result(r)
        root.update()
        nt = "-" if r.ntstatus is None else f"0x{r.ntstatus & 0xFFFFFFFF:08X}"
        log(f"{r.code:<12} status={r.status:<8} nt={nt:<12} "
            f"detail={r.detail!r} label={app.cards[a.code].state.cget('text')}")

    ok = sum(1 for c in app.cards.values() if "成功" in c.state.cget("text"))
    log(f"--- summary: {ok}/{len(ACTIONS)} ok, window_exists={bool(root.winfo_exists())} ---")

    # 清理后重新采样，验证 memo 差值是否真的显示出来
    import time
    time.sleep(0.8)
    after = memstats.snapshot()
    app.metrics.show_after(after)
    root.update()
    log("--- after-clean metrics ---")
    log(f"available={fmt_bytes(after.available)} standby={fmt_bytes(after.standby)} "
        f"cache={fmt_bytes(after.cache)}")
    for key, _ in MetricsBar.FIELDS:
        val, delta = app.metrics.cells[key]
        log(f"  cell {key:<10} value={val.cget('text'):<12} delta={delta.cget('text')}")
    log(f"note={app.metrics.lbl_note.cget('text')!r}")

    root.destroy()
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return 0 if ok == len(ACTIONS) else 1


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    if "--selftest" in sys.argv:
        idx = sys.argv.index("--selftest")
        out = sys.argv[idx + 1] if len(sys.argv) > idx + 1 else "selftest.log"
        sys.exit(selftest(out))
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
