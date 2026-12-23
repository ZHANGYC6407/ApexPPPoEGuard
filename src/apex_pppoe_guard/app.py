"""ApexPPPoEGuard — Desktop GUI, System Tray, IPC, and Apex Session Lifecycle."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import queue
import sys
import threading
import time
import tkinter as tk
import traceback
import winreg
from ctypes import wintypes
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Dict, List, Optional, Tuple

from PIL import Image, ImageDraw
import pystray

from . import config as cfg_mod
from . import win_net
from .monitor import (
    MonitorSnapshot,
    PPPoEGuardService,
    STATE_ADAPTER_DISABLED,
    STATE_ADAPTER_DOWN,
    STATE_AUTH_LOCKED,
    STATE_BACKOFF,
    STATE_CONNECTED,
    STATE_DIALING,
    STATE_ERROR,
    STATE_NEED_CREDENTIAL,
    STATE_NO_ENTRY,
    STATE_PAUSED,
    STATE_STABILIZING,
    STATE_WAITING_GAME,
    find_running_game_process,
)

# Enable crisp High-DPI rendering on Windows
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

BG_APP = "#F3F5F9"
BG_CARD = "#FFFFFF"
BORDER = "#E2E8F0"
TEXT_MAIN = "#0F172A"
TEXT_SUB = "#475569"
TEXT_MUTED = "#64748B"

ACCENT_BLUE = "#2563EB"
ACCENT_BLUE_HOVER = "#1D4ED8"
COLOR_GREEN = "#16A34A"
COLOR_AMBER = "#D97706"
COLOR_RED = "#DC2626"
COLOR_GRAY = "#64748B"

FONT_FAMILY = "Microsoft YaHei UI"

STATE_VISUALS: Dict[str, Tuple[str, str]] = {
    STATE_CONNECTED: (COLOR_GREEN, "已连接"),
    STATE_STABILIZING: (COLOR_AMBER, "等待稳定"),
    STATE_DIALING: (COLOR_AMBER, "正在拨号"),
    STATE_BACKOFF: (COLOR_AMBER, "等待重试"),
    STATE_WAITING_GAME: (ACCENT_BLUE, "等待游戏"),
    STATE_PAUSED: (COLOR_GRAY, "已暂停"),
    STATE_ADAPTER_DISABLED: (COLOR_RED, "网卡禁用"),
    STATE_ADAPTER_DOWN: (COLOR_AMBER, "链路断开"),
    STATE_NEED_CREDENTIAL: (COLOR_RED, "缺少密码"),
    STATE_AUTH_LOCKED: (COLOR_RED, "认证锁定"),
    STATE_NO_ENTRY: (COLOR_RED, "无宽带项"),
    STATE_ERROR: (COLOR_RED, "异常"),
}

MUTEX_NAME = "Local\\ApexPPPoEGuard_SingleInstance"
SHOW_EVENT_NAME = "Local\\ApexPPPoEGuard_ShowWindow"
LAUNCH_EVENT_NAME = "Local\\ApexPPPoEGuard_LaunchApex"
ERROR_ALREADY_EXISTS = 183
WAIT_OBJECT_0 = 0
WAIT_OBJECT_1 = 1
EVENT_MODIFY_STATE = 0x0002

kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = ctypes.c_void_p
kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateEventW.restype = ctypes.c_void_p
kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.OpenEventW.restype = ctypes.c_void_p
kernel32.SetEvent.argtypes = [ctypes.c_void_p]
kernel32.SetEvent.restype = wintypes.BOOL
kernel32.WaitForMultipleObjects.argtypes = [
    wintypes.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    wintypes.BOOL,
    wintypes.DWORD,
]
kernel32.WaitForMultipleObjects.restype = wintypes.DWORD
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.restype = wintypes.BOOL


class SingleInstanceGuard:
    def __init__(self, wait_for_release: bool = False, signal_launch: bool = False) -> None:
        self.mutex_handle = None
        self.show_event_handle = None
        self.launch_event_handle = None
        self.is_primary = False

        deadline = time.monotonic() + (5.0 if wait_for_release else 0.0)
        while True:
            ctypes.set_last_error(0)
            h = kernel32.CreateMutexW(None, False, MUTEX_NAME)
            err = ctypes.get_last_error()
            if h and err != ERROR_ALREADY_EXISTS:
                self.mutex_handle = h
                self.is_primary = True
                self.show_event_handle = kernel32.CreateEventW(None, False, False, SHOW_EVENT_NAME)
                self.launch_event_handle = kernel32.CreateEventW(None, False, False, LAUNCH_EVENT_NAME)
                return
            if h:
                kernel32.CloseHandle(h)
            if time.monotonic() >= deadline:
                ev_name = LAUNCH_EVENT_NAME if signal_launch else SHOW_EVENT_NAME
                ev = kernel32.OpenEventW(EVENT_MODIFY_STATE, False, ev_name)
                if ev:
                    kernel32.SetEvent(ev)
                    kernel32.CloseHandle(ev)
                return
            time.sleep(0.2)

    def release(self) -> None:
        for attr in ("launch_event_handle", "show_event_handle", "mutex_handle"):
            h = getattr(self, attr)
            if h:
                kernel32.CloseHandle(h)
                setattr(self, attr, None)


def build_tray_icon_image(dot_hex: str) -> Image.Image:
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((4, 4, 60, 60), radius=14, fill="#0F172A")
    draw.arc((14, 18, 50, 54), start=210, end=330, fill="#FFFFFF", width=5)
    draw.arc((21, 26, 43, 48), start=210, end=330, fill="#E2E8F0", width=4)
    draw.ellipse((29, 40, 35, 46), fill="#FFFFFF")
    draw.ellipse((40, 40, 62, 62), fill="#FFFFFF")
    draw.ellipse((43, 43, 59, 59), fill=dot_hex)
    return img


class ProcessListDialog(tk.Toplevel):
    def __init__(self, parent: tk.Misc, processes: List[str]) -> None:
        super().__init__(parent)
        self.title("编辑监控的游戏/反作弊进程")
        self.geometry("420x340")
        self.resizable(False, False)
        self.configure(bg=BG_APP)
        self.transient(parent)
        self.grab_set()
        self.result: Optional[List[str]] = None

        tk.Label(
            self,
            text="每行填写一个进程名（仅做只读名称检测，不触碰游戏内存）：",
            bg=BG_APP,
            fg=TEXT_SUB,
            font=(FONT_FAMILY, 9),
            anchor="w",
        ).pack(fill="x", padx=16, pady=(14, 6))

        self.text = tk.Text(
            self,
            font=("Consolas", 10),
            bg=BG_CARD,
            fg=TEXT_MAIN,
            relief="solid",
            bd=1,
            highlightthickness=0,
            height=11,
        )
        self.text.pack(fill="both", expand=True, padx=16, pady=4)
        self.text.insert("1.0", "\n".join(processes))

        btn_row = tk.Frame(self, bg=BG_APP)
        btn_row.pack(fill="x", padx=16, pady=12)
        ttk.Button(btn_row, text="恢复默认", command=self._reset_defaults).pack(side="left")
        ttk.Button(btn_row, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btn_row, text="保存", command=self._save).pack(side="right")

    def _reset_defaults(self) -> None:
        self.text.delete("1.0", "end")
        self.text.insert("1.0", "\n".join(cfg_mod.DEFAULT_GAME_PROCESSES))

    def _save(self) -> None:
        lines = [ln.strip() for ln in self.text.get("1.0", "end").splitlines() if ln.strip()]
        if not lines:
            messagebox.showwarning("提示", "进程列表不能为空。", parent=self)
            return
        self.result = lines
        self.destroy()


class GuardApp:
    NO_ADAPTER_LABEL = "（不绑定物理网卡）"

    def __init__(
        self,
        guard: SingleInstanceGuard,
        start_minimized: bool = False,
        launch_apex_on_start: bool = False,
        force_show_ui: bool = False,
    ) -> None:
        self.guard = guard
        self.entry_script = os.path.abspath(
            sys.executable if getattr(sys, "frozen", False) else os.path.join(cfg_mod.BASE_DIR, "main.py")
        )
        self.logger = cfg_mod.setup_logger()
        self.is_admin = win_net.is_admin()

        self.entries = win_net.list_dialup_entries()
        self.adapters = win_net.list_ethernet_adapters()
        default_entry = self.entries[0].name if self.entries else ""
        default_adapter = self._pick_default_adapter()
        detected_target, detected_icon = win_net.detect_apex_launch_target()
        self.apex_icon_path = detected_icon

        self.cfg = cfg_mod.load_config(default_entry=default_entry, default_adapter=default_adapter)
        if not self.cfg.entry_name and default_entry:
            self.cfg.entry_name = default_entry
        if not self.cfg.apex_launch_target and detected_target:
            self.cfg.apex_launch_target = detected_target

        effective_launch_apex = bool(
            launch_apex_on_start
            or (self.cfg.auto_launch_apex_on_open and not force_show_ui and not start_minimized)
        )

        self.service = PPPoEGuardService(cfg_mod.AppConfig(**vars(self.cfg)), self.logger)
        self._last_snapshot = MonitorSnapshot(is_admin=self.is_admin)
        self._exiting = False
        self._tray_icon: Optional[pystray.Icon] = None
        self._tray_color = ""
        self._adapter_display_to_alias: Dict[str, str] = {}
        self._suppress_save = False
        self._ui_actions: "queue.Queue[str]" = queue.Queue()

        self._session_state = "idle"
        self._pre_launch_deadline = 0.0
        self._game_start_deadline = 0.0
        self._game_exited_since: Optional[float] = None
        self._last_session_poll = 0.0

        self.root = tk.Tk()
        try:
            dpi = int(ctypes.windll.user32.GetDpiForSystem())
        except Exception:
            dpi = 96
        self._dpi_scale = max(1.0, min(2.0, dpi / 96.0))
        scr_w = self.root.winfo_screenwidth()
        scr_h = self.root.winfo_screenheight()
        win_w = min(int(690 * self._dpi_scale), max(620, scr_w - 80))
        win_h = min(int(760 * self._dpi_scale), max(680, scr_h - 100))
        self.root.title(f"{cfg_mod.APP_NAME} v{cfg_mod.APP_VERSION}" + (" [管理员]" if self.is_admin else ""))
        self.root.configure(bg=BG_APP)
        pos_x = max(20, (scr_w - win_w) // 2)
        pos_y = max(20, (scr_h - win_h) // 2 - 20)
        self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.root.minsize(min(620, win_w), min(620, win_h))

        self._tk_icon_ref = None
        self._apply_window_icon(COLOR_GRAY)
        self._setup_styles()
        self._build_ui()
        self._load_config_into_widgets()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close_window)
        self._start_tray()
        self._start_ipc_listener()
        self.service.start()

        should_hide = (not force_show_ui) and (
            start_minimized
            or self.cfg.start_minimized
            or (effective_launch_apex and self.cfg.launch_minimize_to_tray)
        )
        if should_hide:
            self.root.withdraw()

        if effective_launch_apex:
            self.root.after(300, lambda: self._start_apex_flow(from_shortcut=True))

        self._poll_ui_events()

    def _pick_default_adapter(self) -> str:
        for preferred in ("以太网", "Ethernet"):
            for a in self.adapters:
                if a.alias == preferred:
                    return a.alias
        return self.adapters[0].alias if self.adapters else ""

    def _apply_window_icon(self, color_hex: str) -> None:
        try:
            from PIL import ImageTk

            img = build_tray_icon_image(color_hex).resize((32, 32), Image.LANCZOS)
            photo = ImageTk.PhotoImage(img)
            self._tk_icon_ref = photo
            self.root.iconphoto(True, photo)
        except Exception:
            pass

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("vista")
        except Exception:
            pass
        style.configure("TCombobox", font=(FONT_FAMILY, 9))
        style.configure("TButton", font=(FONT_FAMILY, 9), padding=(10, 5))
        style.configure("Card.TCheckbutton", background=BG_CARD, font=(FONT_FAMILY, 9), foreground=TEXT_MAIN)
        style.configure("Card.TRadiobutton", background=BG_CARD, font=(FONT_FAMILY, 9), foreground=TEXT_MAIN)

    def _make_card(self, parent: tk.Misc, pad_top: int = 0) -> tk.Frame:
        outer = tk.Frame(parent, bg=BORDER, padx=1, pady=1)
        outer.pack(fill="x", padx=16, pady=(pad_top, 10))
        inner = tk.Frame(outer, bg=BG_CARD)
        inner.pack(fill="both", expand=True)
        return inner

    def _build_ui(self) -> None:
        status_outer = tk.Frame(self.root, bg=BORDER, padx=1, pady=1)
        status_outer.pack(fill="x", padx=16, pady=(14, 10))
        self.status_accent_bar = tk.Frame(status_outer, bg=COLOR_GRAY, height=4)
        self.status_accent_bar.pack(fill="x")
        status_card = tk.Frame(status_outer, bg=BG_CARD, padx=16, pady=14)
        status_card.pack(fill="x")

        top_row = tk.Frame(status_card, bg=BG_CARD)
        top_row.pack(fill="x")

        self.dot_canvas = tk.Canvas(top_row, width=18, height=18, bg=BG_CARD, highlightthickness=0)
        self.dot_canvas.pack(side="left", pady=2)
        self.dot_oval = self.dot_canvas.create_oval(2, 2, 16, 16, fill=COLOR_GRAY, outline="")

        title_box = tk.Frame(top_row, bg=BG_CARD)
        title_box.pack(side="left", fill="x", expand=True, padx=(10, 12))

        self.headline_var = tk.StringVar(value="正在检测网络状态...")
        tk.Label(
            title_box,
            textvariable=self.headline_var,
            bg=BG_CARD,
            fg=TEXT_MAIN,
            font=(FONT_FAMILY, 13, "bold"),
            anchor="w",
        ).pack(fill="x")

        self.detail_var = tk.StringVar(value="正在读取宽带连接和物理网卡信息")
        tk.Label(
            title_box,
            textvariable=self.detail_var,
            bg=BG_CARD,
            fg=TEXT_SUB,
            font=(FONT_FAMILY, 9),
            anchor="w",
            wraplength=int(390 * self._dpi_scale),
            justify="left",
        ).pack(fill="x", pady=(2, 0))

        self.auto_toggle_btn = tk.Button(
            top_row,
            text="自动重连：开启",
            command=self._toggle_auto_redial,
            font=(FONT_FAMILY, 9, "bold"),
            relief="flat",
            cursor="hand2",
            padx=14,
            pady=8,
            bg=COLOR_GREEN,
            fg="#FFFFFF",
            activebackground="#15803D",
            activeforeground="#FFFFFF",
        )
        self.auto_toggle_btn.pack(side="right")

        metrics = tk.Frame(status_card, bg="#F8FAFC", padx=10, pady=8, highlightbackground=BORDER, highlightthickness=1)
        metrics.pack(fill="x", pady=(12, 0))
        for col in range(4):
            metrics.columnconfigure(col, weight=1, uniform="m")

        self.chip_pppoe_var = tk.StringVar(value="检测中")
        self.chip_nic_var = tk.StringVar(value="检测中")
        self.chip_cred_var = tk.StringVar(value="检测中")
        self.chip_stat_var = tk.StringVar(value="0 / 0")
        self._build_chip(metrics, 0, "宽带连接", self.chip_pppoe_var)
        self._build_chip(metrics, 1, "物理网卡", self.chip_nic_var)
        self._build_chip(metrics, 2, "系统凭据", self.chip_cred_var)
        self._build_chip(metrics, 3, "重拨成功/尝试", self.chip_stat_var)

        act_frame = tk.Frame(self.root, bg=BG_APP)
        act_frame.pack(fill="x", padx=16, pady=(0, 10))

        tk.Button(
            act_frame,
            text="启动 Apex",
            command=lambda: self._start_apex_flow(from_shortcut=False),
            font=(FONT_FAMILY, 9, "bold"),
            bg=COLOR_RED,
            fg="#FFFFFF",
            activebackground="#B91C1C",
            activeforeground="#FFFFFF",
            relief="flat",
            cursor="hand2",
            padx=14,
            pady=6,
        ).pack(side="left")

        tk.Button(
            act_frame,
            text="立即重拨",
            command=self._on_manual_dial,
            font=(FONT_FAMILY, 9, "bold"),
            bg=ACCENT_BLUE,
            fg="#FFFFFF",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#FFFFFF",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
        ).pack(side="left", padx=(8, 0))

        ttk.Button(act_frame, text="断开并暂停", command=self._on_manual_disconnect).pack(side="left", padx=(8, 0))
        ttk.Button(act_frame, text="启用网卡", command=self._on_enable_adapter).pack(side="left", padx=(8, 0))

        if self.is_admin:
            tk.Label(act_frame, text="● 已获管理员权限", bg=BG_APP, fg=COLOR_GREEN, font=(FONT_FAMILY, 8, "bold")).pack(
                side="right"
            )
        else:
            ttk.Button(act_frame, text="以管理员重启", command=self._on_restart_admin).pack(side="right")

        ttk.Button(act_frame, text="网络连接", command=win_net.open_network_connections).pack(side="right", padx=(0, 6))

        cfg_card = self._make_card(self.root)
        cfg_inner = tk.Frame(cfg_card, bg=BG_CARD, padx=16, pady=12)
        cfg_inner.pack(fill="x")
        cfg_inner.columnconfigure(1, weight=1)

        tk.Label(
            cfg_inner,
            text="连接与监控设置",
            bg=BG_CARD,
            fg=TEXT_MAIN,
            font=(FONT_FAMILY, 10, "bold"),
            anchor="w",
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))

        tk.Label(cfg_inner, text="宽带连接：", bg=BG_CARD, fg=TEXT_SUB, font=(FONT_FAMILY, 9)).grid(row=1, column=0, sticky="w", pady=4)
        self.entry_var = tk.StringVar()
        self.entry_combo = ttk.Combobox(cfg_inner, textvariable=self.entry_var, state="readonly")
        self.entry_combo.grid(row=1, column=1, sticky="ew", padx=(4, 8), pady=4)
        self.entry_combo.bind("<<ComboboxSelected>>", lambda _e: self._save_and_apply("已切换宽带连接。"))
        ttk.Button(cfg_inner, text="刷新", command=self._refresh_devices).grid(row=1, column=2, pady=4)

        tk.Label(cfg_inner, text="绑定网卡：", bg=BG_CARD, fg=TEXT_SUB, font=(FONT_FAMILY, 9)).grid(row=2, column=0, sticky="w", pady=4)
        self.adapter_var = tk.StringVar()
        self.adapter_combo = ttk.Combobox(cfg_inner, textvariable=self.adapter_var, state="readonly")
        self.adapter_combo.grid(row=2, column=1, sticky="ew", padx=(4, 8), pady=4)
        self.adapter_combo.bind("<<ComboboxSelected>>", lambda _e: self._save_and_apply("已切换绑定网卡。"))
        ttk.Button(cfg_inner, text="系统拨号", command=self._on_open_rasphone).grid(row=2, column=2, pady=4)

        tk.Label(cfg_inner, text="监控模式：", bg=BG_CARD, fg=TEXT_SUB, font=(FONT_FAMILY, 9)).grid(row=3, column=0, sticky="w", pady=(8, 4))
        mode_row = tk.Frame(cfg_inner, bg=BG_CARD)
        mode_row.grid(row=3, column=1, columnspan=2, sticky="ew", padx=(4, 0), pady=(8, 4))
        self.mode_var = tk.StringVar(value="always")
        ttk.Radiobutton(
            mode_row,
            text="始终监控（推荐）",
            value="always",
            variable=self.mode_var,
            style="Card.TRadiobutton",
            command=lambda: self._save_and_apply("监控模式已切换为：始终监控。"),
        ).pack(side="left")
        ttk.Radiobutton(
            mode_row,
            text="仅在游戏/反作弊运行时",
            value="game_only",
            variable=self.mode_var,
            style="Card.TRadiobutton",
            command=lambda: self._save_and_apply("监控模式已切换为：仅在游戏/反作弊运行时。"),
        ).pack(side="left", padx=(12, 6))
        ttk.Button(mode_row, text="进程列表", command=self._edit_process_list).pack(side="right")

        tk.Label(cfg_inner, text="重试参数：", bg=BG_CARD, fg=TEXT_SUB, font=(FONT_FAMILY, 9)).grid(row=4, column=0, sticky="w", pady=(8, 4))
        time_row = tk.Frame(cfg_inner, bg=BG_CARD)
        time_row.grid(row=4, column=1, columnspan=2, sticky="w", padx=(4, 0), pady=(8, 4))

        self.poll_var = tk.DoubleVar(value=0.5)
        self.stabilize_var = tk.DoubleVar(value=0.0)
        self.init_backoff_var = tk.DoubleVar(value=1.0)
        self.max_backoff_var = tk.DoubleVar(value=15.0)
        self._build_spin(time_row, "检测间隔", self.poll_var, 0.2, 30.0, "秒", step=0.5)
        self._build_spin(time_row, "稳定等待", self.stabilize_var, 0.0, 30.0, "秒", step=0.5)
        self._build_spin(time_row, "初始退避", self.init_backoff_var, 0.5, 60.0, "秒", step=0.5)
        self._build_spin(time_row, "最大退避", self.max_backoff_var, 2.0, 180.0, "秒", step=1.0)

        chk_box = tk.Frame(cfg_inner, bg=BG_CARD)
        chk_box.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        chk_box.columnconfigure(0, weight=1)
        chk_box.columnconfigure(1, weight=1)

        self.check_link_var = tk.BooleanVar(value=True)
        self.auto_enable_var = tk.BooleanVar(value=False)
        self.zombie_detect_var = tk.BooleanVar(value=True)
        self.notify_var = tk.BooleanVar(value=True)
        self.min_tray_var = tk.BooleanVar(value=True)
        self.autostart_var = tk.BooleanVar(value=False)

        ttk.Checkbutton(chk_box, text="拨号前检查物理网卡链路状态（推荐）", variable=self.check_link_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=0, column=0, sticky="w", pady=2)
        ttk.Checkbutton(chk_box, text="网卡被禁用时自动重新启用（需管理员权限）", variable=self.auto_enable_var, style="Card.TCheckbutton", command=self._on_toggle_auto_enable).grid(row=0, column=1, sticky="w", pady=2)
        ttk.Checkbutton(chk_box, text="检测假在线/静默断流并强制重拨（推荐）", variable=self.zombie_detect_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=1, column=0, sticky="w", pady=2)
        ttk.Checkbutton(chk_box, text="断线/重连时发送桌面通知", variable=self.notify_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=1, column=1, sticky="w", pady=2)
        ttk.Checkbutton(chk_box, text="关闭窗口时最小化到系统托盘", variable=self.min_tray_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=2, column=0, sticky="w", pady=2)
        ttk.Checkbutton(chk_box, text="开机自动启动（最小化到托盘）", variable=self.autostart_var, style="Card.TCheckbutton", command=self._on_toggle_autostart).grid(row=2, column=1, sticky="w", pady=2)

        tk.Label(chk_box, text="凭据说明：直接调用系统已保存的宽带密码，不落盘", bg=BG_CARD, fg=TEXT_MUTED, font=(FONT_FAMILY, 8)).grid(row=3, column=0, columnspan=2, sticky="w", pady=(2, 0))

        tk.Frame(cfg_inner, bg=BORDER, height=1).grid(row=6, column=0, columnspan=3, sticky="ew", pady=(10, 8))

        tk.Label(cfg_inner, text="Apex 一体化启动", bg=BG_CARD, fg=TEXT_MAIN, font=(FONT_FAMILY, 9, "bold"), anchor="w").grid(row=7, column=0, sticky="w", pady=(0, 4))
        target_row = tk.Frame(cfg_inner, bg=BG_CARD)
        target_row.grid(row=7, column=1, columnspan=2, sticky="ew", padx=(10, 0), pady=(0, 4))
        self.apex_target_var = tk.StringVar()
        apex_entry = ttk.Entry(target_row, textvariable=self.apex_target_var, font=("Consolas", 9))
        apex_entry.pack(side="left", fill="x", expand=True)
        apex_entry.bind("<FocusOut>", lambda _e: self._save_and_apply())
        apex_entry.bind("<Return>", lambda _e: self._save_and_apply())
        ttk.Button(target_row, text="自动检测", command=self._auto_detect_apex).pack(side="left", padx=(6, 0))
        ttk.Button(target_row, text="浏览", command=self._browse_apex_target).pack(side="left", padx=(4, 0))

        apex_chk_row = tk.Frame(cfg_inner, bg=BG_CARD)
        apex_chk_row.grid(row=8, column=0, columnspan=3, sticky="ew", pady=(2, 0))
        apex_chk_row.columnconfigure(0, weight=1)
        apex_chk_row.columnconfigure(1, weight=1)
        self.launch_ensure_net_var = tk.BooleanVar(value=True)
        self.launch_min_tray_var = tk.BooleanVar(value=True)
        self.auto_exit_game_var = tk.BooleanVar(value=True)
        self.auto_launch_on_open_var = tk.BooleanVar(value=False)

        ttk.Checkbutton(apex_chk_row, text="启动前确保宽带已连接", variable=self.launch_ensure_net_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=0, column=0, sticky="w", pady=2)
        ttk.Checkbutton(apex_chk_row, text="一键启动最小化到托盘", variable=self.launch_min_tray_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=0, column=1, sticky="w", pady=2)
        ttk.Checkbutton(apex_chk_row, text="Apex 关闭后自动退出", variable=self.auto_exit_game_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=1, column=0, sticky="w", pady=2)
        ttk.Checkbutton(apex_chk_row, text="双击主程序直接启动 Apex", variable=self.auto_launch_on_open_var, style="Card.TCheckbutton", command=lambda: self._save_and_apply()).grid(row=1, column=1, sticky="w", pady=2)
        ttk.Button(apex_chk_row, text="创建桌面快捷方式", command=self._create_desktop_shortcut).grid(row=0, column=2, rowspan=2, sticky="e", padx=(8, 0))

        log_outer = tk.Frame(self.root, bg=BORDER, padx=1, pady=1)
        log_outer.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        log_card = tk.Frame(log_outer, bg=BG_CARD, padx=16, pady=10)
        log_card.pack(fill="both", expand=True)

        log_hdr = tk.Frame(log_card, bg=BG_CARD)
        log_hdr.pack(fill="x", pady=(0, 6))
        tk.Label(log_hdr, text="运行日志", bg=BG_CARD, fg=TEXT_MAIN, font=(FONT_FAMILY, 10, "bold")).pack(side="left")
        ttk.Button(log_hdr, text="打开日志目录", command=self._open_log_dir).pack(side="right", padx=(6, 0))
        ttk.Button(log_hdr, text="清空显示", command=self._clear_log).pack(side="right")

        self.log_text = scrolledtext.ScrolledText(
            log_card,
            font=("Consolas", 9),
            bg="#F8FAFC",
            fg=TEXT_MAIN,
            relief="solid",
            bd=1,
            highlightthickness=0,
            state="disabled",
            wrap="word",
            height=9,
        )
        self.log_text.pack(fill="both", expand=True)

    def _build_chip(self, parent: tk.Frame, col: int, title: str, value_var: tk.StringVar) -> None:
        box = tk.Frame(parent, bg="#F8FAFC")
        box.grid(row=0, column=col, sticky="ew", padx=4)
        tk.Label(box, text=title, bg="#F8FAFC", fg=TEXT_MUTED, font=(FONT_FAMILY, 8), anchor="w").pack(fill="x")
        tk.Label(box, textvariable=value_var, bg="#F8FAFC", fg=TEXT_MAIN, font=(FONT_FAMILY, 9, "bold"), anchor="w").pack(fill="x", pady=(2, 0))

    def _build_spin(
        self,
        parent: tk.Frame,
        label: str,
        var: tk.Variable,
        min_v: float,
        max_v: float,
        unit: str,
        step: float = 1.0,
    ) -> None:
        tk.Label(parent, text=label, bg=BG_CARD, fg=TEXT_SUB, font=(FONT_FAMILY, 8)).pack(side="left")
        sp = ttk.Spinbox(parent, from_=min_v, to=max_v, increment=step, width=5, textvariable=var, command=lambda: self._save_and_apply())
        sp.pack(side="left", padx=(3, 2))
        sp.bind("<FocusOut>", lambda _e: self._save_and_apply())
        sp.bind("<Return>", lambda _e: self._save_and_apply())
        tk.Label(parent, text=unit, bg=BG_CARD, fg=TEXT_MUTED, font=(FONT_FAMILY, 8)).pack(side="left", padx=(0, 8))

    def _populate_comboboxes(self) -> None:
        entry_names = [e.name for e in self.entries]
        self.entry_combo["values"] = entry_names
        if self.cfg.entry_name in entry_names:
            self.entry_var.set(self.cfg.entry_name)
        elif entry_names:
            self.cfg.entry_name = entry_names[0]
            self.entry_var.set(entry_names[0])
        else:
            self.entry_var.set("")

        self._adapter_display_to_alias = {self.NO_ADAPTER_LABEL: ""}
        display_list = [self.NO_ADAPTER_LABEL]
        selected_display = self.NO_ADAPTER_LABEL
        for ad in self.adapters:
            disp = f"{ad.alias} ({ad.description})"
            self._adapter_display_to_alias[disp] = ad.alias
            display_list.append(disp)
            if ad.alias == self.cfg.adapter_alias:
                selected_display = disp
        if self.cfg.adapter_alias and selected_display == self.NO_ADAPTER_LABEL:
            disp = f"{self.cfg.adapter_alias} (当前未检测到)"
            self._adapter_display_to_alias[disp] = self.cfg.adapter_alias
            display_list.append(disp)
            selected_display = disp

        self.adapter_combo["values"] = display_list
        self.adapter_var.set(selected_display)

    def _load_config_into_widgets(self) -> None:
        self._suppress_save = True
        try:
            self._populate_comboboxes()
            self.mode_var.set(self.cfg.monitor_mode)
            self.poll_var.set(round(self.cfg.poll_interval_sec, 1))
            self.stabilize_var.set(round(self.cfg.stabilize_delay_sec, 1))
            self.init_backoff_var.set(round(self.cfg.initial_backoff_sec, 1))
            self.max_backoff_var.set(round(self.cfg.max_backoff_sec, 1))
            self.check_link_var.set(bool(self.cfg.check_adapter_link))
            self.auto_enable_var.set(bool(self.cfg.auto_enable_adapter))
            self.zombie_detect_var.set(bool(self.cfg.zombie_detect_enabled))
            self.notify_var.set(bool(self.cfg.notify_on_events))
            self.min_tray_var.set(bool(self.cfg.minimize_to_tray))
            self.autostart_var.set(cfg_mod.get_autostart_enabled())
            self.apex_target_var.set(self.cfg.apex_launch_target)
            self.launch_ensure_net_var.set(bool(self.cfg.launch_ensure_network))
            self.launch_min_tray_var.set(bool(self.cfg.launch_minimize_to_tray))
            self.auto_exit_game_var.set(bool(self.cfg.auto_exit_after_game))
            self.auto_launch_on_open_var.set(bool(self.cfg.auto_launch_apex_on_open))
            self._update_auto_button_style(self.cfg.auto_redial_enabled)
        finally:
            self._suppress_save = False

    def _safe_float(self, var: tk.DoubleVar, fallback: float) -> float:
        try:
            return float(var.get())
        except Exception:
            return fallback

    def _save_and_apply(self, reason: str = "") -> None:
        if self._suppress_save:
            return
        self.cfg.entry_name = self.entry_var.get().strip()
        self.cfg.adapter_alias = self._adapter_display_to_alias.get(self.adapter_var.get(), "")
        self.cfg.monitor_mode = self.mode_var.get()
        self.cfg.poll_interval_sec = self._safe_float(self.poll_var, 0.5)
        self.cfg.stabilize_delay_sec = self._safe_float(self.stabilize_var, 0.0)
        self.cfg.initial_backoff_sec = self._safe_float(self.init_backoff_var, 1.0)
        self.cfg.max_backoff_sec = self._safe_float(self.max_backoff_var, 15.0)
        self.cfg.check_adapter_link = bool(self.check_link_var.get())
        self.cfg.auto_enable_adapter = bool(self.auto_enable_var.get())
        self.cfg.zombie_detect_enabled = bool(self.zombie_detect_var.get())
        self.cfg.notify_on_events = bool(self.notify_var.get())
        self.cfg.minimize_to_tray = bool(self.min_tray_var.get())
        self.cfg.apex_launch_target = self.apex_target_var.get().strip()
        self.cfg.launch_ensure_network = bool(self.launch_ensure_net_var.get())
        self.cfg.launch_minimize_to_tray = bool(self.launch_min_tray_var.get())
        self.cfg.auto_exit_after_game = bool(self.auto_exit_game_var.get())
        self.cfg.auto_launch_apex_on_open = bool(self.auto_launch_on_open_var.get())
        self.cfg.sanitized()
        try:
            cfg_mod.save_config(self.cfg)
        except Exception as exc:
            self._append_log(f"[错误] 保存配置失败：{exc}")
        self.service.update_config(cfg_mod.AppConfig(**vars(self.cfg)), reason=reason)
        self._update_auto_button_style(self.cfg.auto_redial_enabled)

    def _update_auto_button_style(self, enabled: bool) -> None:
        if enabled:
            self.auto_toggle_btn.configure(text="自动重连：开启", bg=COLOR_GREEN, activebackground="#15803D")
        else:
            self.auto_toggle_btn.configure(text="自动重连：暂停", bg=COLOR_GRAY, activebackground="#475569")

    def _toggle_auto_redial(self) -> None:
        self.cfg.auto_redial_enabled = not self.cfg.auto_redial_enabled
        self._save_and_apply("已开启自动重连监控。" if self.cfg.auto_redial_enabled else "已暂停自动重连监控。")

    def _on_manual_dial(self) -> None:
        self._save_and_apply()
        self.service.trigger_manual_dial()

    def _on_manual_disconnect(self) -> None:
        self.service.trigger_manual_disconnect()

    def _on_enable_adapter(self) -> None:
        alias = self._adapter_display_to_alias.get(self.adapter_var.get(), "") or self.cfg.adapter_alias
        if not alias:
            messagebox.showinfo("提示", "请先在“绑定网卡”下拉框中选择要启用的以太网网卡。", parent=self.root)
            return
        ok, msg = win_net.enable_adapter_elevated(alias)
        self._append_log(f"[操作] {msg}")
        if not ok:
            messagebox.showwarning("启用网卡", msg, parent=self.root)

    def _on_restart_admin(self) -> None:
        self._save_and_apply()
        if win_net.restart_script_as_admin(self.entry_script):
            self._quit_app()
        else:
            self._append_log("[提示] 管理员重启被取消或未能启动。")

    def _on_toggle_auto_enable(self) -> None:
        if self.auto_enable_var.get() and not self.is_admin:
            ans = messagebox.askyesno(
                "需要管理员权限",
                "自动启用被禁用的网卡需要以管理员身份运行助手。\n\n是否现在以管理员身份重启？",
                parent=self.root,
            )
            self._save_and_apply("已开启“网卡被禁用时自动启用”。")
            if ans:
                self._on_restart_admin()
        else:
            self._save_and_apply("已开启“网卡被禁用时自动启用”。" if self.auto_enable_var.get() else "已关闭“网卡被禁用时自动启用”。")

    def _on_toggle_autostart(self) -> None:
        desired = bool(self.autostart_var.get())
        try:
            cfg_mod.set_autostart_enabled(desired, self.entry_script)
            self._append_log("[设置] 已开启开机自动启动（最小化到托盘）。" if desired else "[设置] 已取消开机自动启动。")
        except Exception as exc:
            self.autostart_var.set(not desired)
            messagebox.showerror("设置失败", f"无法修改开机启动项：{exc}", parent=self.root)

    def _refresh_devices(self) -> None:
        self.entries = win_net.list_dialup_entries()
        self.adapters = win_net.list_ethernet_adapters()
        self._suppress_save = True
        try:
            self._populate_comboboxes()
        finally:
            self._suppress_save = False
        self._save_and_apply(f"已刷新设备列表：发现 {len(self.entries)} 个宽带连接，{len(self.adapters)} 张物理网卡。")

    def _on_open_rasphone(self) -> None:
        entry = self.entry_var.get().strip() or self.cfg.entry_name
        if not entry:
            messagebox.showinfo("提示", "未检测到宽带连接，请在 Windows 网络设置中创建。", parent=self.root)
            return
        win_net.open_dialup_dialog(entry)

    def _edit_process_list(self) -> None:
        dlg = ProcessListDialog(self.root, list(self.cfg.game_processes))
        self.root.wait_window(dlg)
        if dlg.result:
            self.cfg.game_processes = dlg.result
            self._save_and_apply(f"已更新监控进程列表（共 {len(dlg.result)} 项）。")

    def _auto_detect_apex(self) -> None:
        target, icon = win_net.detect_apex_launch_target()
        if icon:
            self.apex_icon_path = icon
        if target:
            self.apex_target_var.set(target)
            self._save_and_apply(f"已自动检测到 Apex 启动项：{target}")
        else:
            messagebox.showinfo("未检测到", "未能自动找到 Apex 安装信息，请点击“浏览”手动选择游戏启动程序。", parent=self.root)

    def _browse_apex_target(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="选择 Apex 启动程序",
            filetypes=[("可执行文件/快捷方式", "*.exe;*.url;*.lnk"), ("所有文件", "*.*")],
        )
        if path:
            self.apex_target_var.set(path)
            if path.lower().endswith((".exe", ".ico")):
                self.apex_icon_path = path
            self._save_and_apply(f"已设置 Apex 启动项：{path}")

    def _create_desktop_shortcut(self) -> None:
        desktop_dir = os.path.join(os.path.expanduser("~"), "Desktop")
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "Desktop")
                expanded = os.path.expandvars(str(val))
                if expanded and os.path.isdir(expanded):
                    desktop_dir = expanded
        except OSError:
            pass
        sc_path = os.path.join(desktop_dir, "Apex Legends (自动重连).lnk")
        ok, msg = win_net.create_apex_shortcut(sc_path, self.entry_script, self.apex_icon_path)
        self._append_log(f"[快捷方式] {msg}")
        if ok:
            messagebox.showinfo("创建成功", f"已在桌面创建快捷方式：\n{sc_path}", parent=self.root)
        else:
            messagebox.showerror("创建失败", msg, parent=self.root)

    def _start_apex_flow(self, from_shortcut: bool = False) -> None:
        self._save_and_apply()
        if not self.cfg.auto_redial_enabled:
            self.cfg.auto_redial_enabled = True
            self._save_and_apply("启动 Apex 前已自动开启宽带重连监控。")

        if from_shortcut and self.cfg.launch_minimize_to_tray:
            self.root.withdraw()

        running = find_running_game_process(["r5apex_dx12.exe", "r5apex.exe"])
        if running:
            self._session_state = "running"
            self._game_exited_since = None
            self._append_log(f"[Apex] 检测到 {running} 已在运行，继续在后台守护宽带重连。")
            self._send_tray_notification("Apex 正在运行", "宽带自动重拨已在后台守护中。")
            return

        if not self.cfg.apex_launch_target:
            detected, icon = win_net.detect_apex_launch_target()
            if icon:
                self.apex_icon_path = icon
            if detected:
                self.apex_target_var.set(detected)
                self._save_and_apply()

        target = self.cfg.apex_launch_target
        if not target:
            self.show_window()
            messagebox.showwarning("缺少启动项", "尚未检测到 Apex 启动路径，请点击“自动检测”或“浏览”设置。", parent=self.root)
            return

        if self.cfg.launch_ensure_network and self.cfg.entry_name:
            conns = win_net.get_active_connections()
            already_up = any(c.name == self.cfg.entry_name for c in conns)
            if not already_up:
                adapter = win_net.get_adapter_status(self.cfg.adapter_alias) if self.cfg.adapter_alias else None
                if adapter and adapter.is_disabled:
                    if self.cfg.auto_enable_adapter and self.is_admin:
                        self._append_log(f"[Apex] 以太网「{self.cfg.adapter_alias}」已禁用，等待自动启用并拨号后启动...")
                        self._send_tray_notification("准备启动 Apex", "正在启用以太网并尝试宽带拨号...")
                        self._session_state = "pre_launch"
                        self._pre_launch_deadline = time.monotonic() + 20.0
                        return
                    self._append_log("[Apex] 检测到以太网当前已禁用，将直接启动 Apex。")
                    self._send_tray_notification("直接启动 Apex", "当前以太网已禁用；如需有线拨号请启用网卡。")
                elif adapter and not adapter.is_link_up:
                    self._append_log(f"[Apex] 检测到以太网链路未连接（{adapter.status_label}），将直接启动 Apex。")
                else:
                    self._append_log("[Apex] 宽带尚未连接，先发起自动拨号再启动 Apex...")
                    self._send_tray_notification("准备启动 Apex", "正在先连接宽带，连接后自动启动 Apex...")
                    self.service.trigger_manual_dial()
                    self._session_state = "pre_launch"
                    self._pre_launch_deadline = time.monotonic() + 20.0
                    return

        self._execute_apex_launch()

    def _execute_apex_launch(self) -> None:
        ok, msg = win_net.launch_game_target(self.cfg.apex_launch_target)
        self._append_log(f"[Apex] {msg}")
        if ok:
            self._session_state = "waiting_start"
            self._game_start_deadline = time.monotonic() + 300.0
            self._game_exited_since = None
            self._send_tray_notification("正在启动 Apex", "宽带自动重拨已开启，掉线后将自动重连。")
        else:
            self._session_state = "idle"
            self.show_window()
            messagebox.showerror("启动 Apex 失败", msg, parent=self.root)

    def _tick_apex_session(self) -> None:
        if self._session_state == "idle":
            return
        now = time.monotonic()
        if (now - self._last_session_poll) < 2.0:
            return
        self._last_session_poll = now

        if self._session_state == "pre_launch":
            if any(c.name == self.cfg.entry_name for c in win_net.get_active_connections()):
                self._append_log("[Apex] 宽带已就绪，正在启动 Apex...")
                self._execute_apex_launch()
            elif now >= self._pre_launch_deadline:
                self._append_log("[Apex] 等待宽带连接超时（20 秒），先启动 Apex，后台将继续自动重拨。")
                self._execute_apex_launch()
            return

        active_proc = find_running_game_process(self.cfg.game_processes)
        if self._session_state == "waiting_start":
            if active_proc:
                self._session_state = "running"
                self._game_exited_since = None
                self._append_log(f"[Apex] 检测到 {active_proc} 已启动，全程守护宽带连接中。")
            elif now >= self._game_start_deadline:
                self._session_state = "idle"
                self._append_log("[Apex] 5 分钟内未检测到游戏启动，助手将继续在后台待命。")
            return

        if self._session_state == "running":
            if active_proc:
                if self._game_exited_since is not None:
                    self._append_log(f"[Apex] 检测到 {active_proc} 重新启动，取消自动退出。")
                self._game_exited_since = None
                return
            if not self.cfg.auto_exit_after_game:
                self._session_state = "idle"
                self._append_log("[Apex] 游戏已关闭，助手将继续保留在后台待命。")
                return
            if self._game_exited_since is None:
                self._game_exited_since = now
                self._append_log(f"[Apex] 检测到游戏与反作弊已退出，{self.cfg.game_exit_grace_sec} 秒后自动关闭助手。")
                return
            if (now - self._game_exited_since) >= self.cfg.game_exit_grace_sec:
                self._append_log("[Apex] 游戏会话已结束，自动退出助手。")
                self._send_tray_notification("Apex 已关闭", "自动重拨助手已完成守护并退出。")
                self._session_state = "idle"
                self.root.after(800, self._quit_app)

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _open_log_dir(self) -> None:
        os.makedirs(cfg_mod.LOG_DIR, exist_ok=True)
        try:
            os.startfile(cfg_mod.LOG_DIR)
        except Exception:
            pass

    def _append_log(self, line: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        line_count = int(self.log_text.index("end-1c").split(".")[0])
        if line_count > 420:
            self.log_text.delete("1.0", f"{line_count - 400}.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _render_snapshot(self, snap: MonitorSnapshot) -> None:
        self._last_snapshot = snap
        dot_color, short_label = STATE_VISUALS.get(snap.state, (COLOR_GRAY, "状态"))
        self.status_accent_bar.configure(bg=dot_color)
        self.dot_canvas.itemconfigure(self.dot_oval, fill=dot_color)
        self.headline_var.set(snap.headline)
        detail = snap.detail
        if snap.matched_game_proc:
            detail = (detail + " · " if detail else "") + f"检测到 {snap.matched_game_proc}"
        self.detail_var.set(detail)
        self.chip_pppoe_var.set(snap.pppoe_ip if snap.pppoe_ip else "已连接" if snap.pppoe_connected else "未连接")
        self.chip_nic_var.set(snap.adapter_label)
        self.chip_cred_var.set("已保存" if snap.creds_ok else "未保存")
        self.chip_stat_var.set(f"{snap.redial_success_total} / {snap.redial_attempts_total}")

        if self._tray_icon is not None:
            if dot_color != self._tray_color:
                self._tray_color = dot_color
                try:
                    self._tray_icon.icon = build_tray_icon_image(dot_color)
                except Exception:
                    pass
                self._apply_window_icon(dot_color)
            tip = f"Apex 宽带助手：{short_label}"
            if snap.pppoe_connected and snap.pppoe_ip:
                tip += f" ({snap.pppoe_ip})"
            try:
                self._tray_icon.title = tip[:127]
            except Exception:
                pass

    def _poll_ui_events(self) -> None:
        if self._exiting:
            return
        while True:
            try:
                action = self._ui_actions.get_nowait()
            except queue.Empty:
                break
            if action == "show":
                self.show_window()
            elif action == "dial":
                self._on_manual_dial()
            elif action == "launch_apex":
                self._start_apex_flow(from_shortcut=True)
            elif action == "toggle":
                self._toggle_auto_redial()
            elif action == "quit":
                self._quit_app()
                return

        self._tick_apex_session()

        latest_snap: Optional[MonitorSnapshot] = None
        for _ in range(100):
            try:
                ev = self.service.events.get_nowait()
            except queue.Empty:
                break
            if ev.kind == "log":
                self._append_log(ev.log_line)
            elif ev.kind == "snapshot" and ev.snapshot is not None:
                latest_snap = ev.snapshot
            elif ev.kind == "paused_manual":
                self.cfg.auto_redial_enabled = False
                try:
                    cfg_mod.save_config(self.cfg)
                except Exception:
                    pass
                self._update_auto_button_style(False)
            elif ev.kind == "notify":
                self._send_tray_notification(ev.title, ev.message)

        if latest_snap is not None:
            self._render_snapshot(latest_snap)
        self.root.after(200, self._poll_ui_events)

    def _send_tray_notification(self, title: str, message: str) -> None:
        if self._tray_icon is None:
            return
        try:
            self._tray_icon.notify(message, title)
        except Exception:
            pass

    def _start_tray(self) -> None:
        menu = pystray.Menu(
            pystray.MenuItem("启动 Apex", lambda _icon, _item: self._ui_actions.put("launch_apex")),
            pystray.MenuItem("显示主界面", lambda _icon, _item: self._ui_actions.put("show"), default=True),
            pystray.MenuItem("立即重拨", lambda _icon, _item: self._ui_actions.put("dial")),
            pystray.MenuItem(
                lambda _item: "暂停自动重连" if self.cfg.auto_redial_enabled else "开启自动重连",
                lambda _icon, _item: self._ui_actions.put("toggle"),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("打开网络连接", lambda _icon, _item: win_net.open_network_connections()),
            pystray.MenuItem("退出程序", lambda _icon, _item: self._ui_actions.put("quit")),
        )
        self._tray_color = COLOR_GRAY
        self._tray_icon = pystray.Icon(cfg_mod.APP_SHORT_NAME, build_tray_icon_image(COLOR_GRAY), cfg_mod.APP_NAME, menu)
        threading.Thread(target=self._tray_icon.run, daemon=True, name="TrayIconThread").start()

    def _start_ipc_listener(self) -> None:
        handles = [h for h in (self.guard.show_event_handle, self.guard.launch_event_handle) if h]
        if not handles:
            return

        def _wait_loop() -> None:
            arr = (ctypes.c_void_p * len(handles))(*handles)
            while not self._exiting:
                rc = kernel32.WaitForMultipleObjects(len(handles), arr, False, 500)
                if self._exiting:
                    break
                if rc == WAIT_OBJECT_0:
                    self._ui_actions.put("show")
                elif rc == WAIT_OBJECT_1 and len(handles) > 1:
                    self._ui_actions.put("launch_apex")

        threading.Thread(target=_wait_loop, daemon=True, name="IpcEventListener").start()

    def show_window(self) -> None:
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.focus_force()

    def _on_close_window(self) -> None:
        if self.min_tray_var.get() and self._tray_icon is not None:
            self.root.withdraw()
            self._send_tray_notification("已最小化到系统托盘", "宽带自动重拨助手仍在后台监控，双击托盘图标可重新打开。")
        else:
            self._quit_app()

    def _quit_app(self) -> None:
        if self._exiting:
            return
        self._exiting = True
        try:
            if hasattr(self, "entry_var"):
                self._save_and_apply()
        except Exception:
            pass
        self.service.stop()
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
        self.guard.release()
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self) -> None:
        self.root.mainloop()


def _install_crash_handler() -> None:
    def _handle_exception(exc_type, exc_value, exc_tb) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        try:
            cfg_mod.setup_logger().error("未捕获异常：\n%s", tb_text)
        except Exception:
            pass
        try:
            messagebox.showerror(cfg_mod.APP_NAME, f"程序遇到异常：{exc_value}\n\n详细信息已写入 logs\\guard.log。")
        except Exception:
            pass

    sys.excepthook = _handle_exception


def _run_self_test() -> int:
    """Headless self-test usable on both end-user PCs and GitHub Actions CI runners."""
    logger = cfg_mod.setup_logger()
    entries = win_net.list_dialup_entries()
    adapters = win_net.list_ethernet_adapters()
    target, icon = win_net.detect_apex_launch_target()

    ras_w = win_net.RasConnectionWatcher(lambda: None)
    np_w = win_net.NetworkProfileDisconnectWatcher(lambda _n, _t: None)
    ras_ok = ras_w.start()
    np_ok = np_w.start()
    ras_w.stop()
    np_w.stop()

    cfg = cfg_mod.load_config(
        default_entry=entries[0].name if entries else "",
        default_adapter=adapters[0].alias if adapters else "",
    )
    if not cfg.apex_launch_target and target:
        cfg.apex_launch_target = target
    cfg_mod.save_config(cfg)

    img = build_tray_icon_image(COLOR_GREEN)
    tk_ok = True
    try:
        root = tk.Tk()
        root.withdraw()
        from PIL import ImageTk

        _ = ImageTk.PhotoImage(img.resize((32, 32), Image.LANCZOS))
        root.destroy()
    except Exception:
        tk_ok = False

    report = {
        "ok": bool(tk_ok and img.size == (64, 64) and os.path.exists(cfg_mod.CONFIG_PATH)),
        "frozen": bool(getattr(sys, "frozen", False)),
        "version": cfg_mod.APP_VERSION,
        "base_dir": cfg_mod.BASE_DIR,
        "config_path": cfg_mod.CONFIG_PATH,
        "log_path": cfg_mod.LOG_PATH,
        "entries_count": len(entries),
        "adapters_count": len(adapters),
        "apex_target_detected": bool(target),
        "apex_icon_exists": bool(icon and os.path.exists(icon)),
        "ras_watcher_ok": ras_ok,
        "netprofile_watcher_ok": np_ok,
        "tk_image_ok": tk_ok,
    }
    report_path = os.path.join(cfg_mod.BASE_DIR, "self_test_report.json")
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    logger.info("自检完成：ok=%s frozen=%s ras=%s netprofile=%s tk=%s", report["ok"], report["frozen"], ras_ok, np_ok, tk_ok)
    return 0 if report["ok"] else 2


def main() -> int:
    _install_crash_handler()
    parser = argparse.ArgumentParser(description="Apex 宽带自动重拨助手")
    parser.add_argument("--minimized", action="store_true", help="启动时直接最小化到系统托盘")
    parser.add_argument("--wait-mutex", action="store_true", help="等待上一个实例退出后再启动")
    parser.add_argument("--launch-apex", action="store_true", help="一键开启重拨守护并启动 Apex Legends")
    parser.add_argument("--show-ui", action="store_true", help="强制打开主界面（覆盖双击直接启动 Apex）")
    parser.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.self_test:
        return _run_self_test()

    guard = SingleInstanceGuard(wait_for_release=args.wait_mutex, signal_launch=args.launch_apex)
    if not guard.is_primary:
        return 0

    try:
        app = GuardApp(
            guard=guard,
            start_minimized=args.minimized,
            launch_apex_on_start=args.launch_apex,
            force_show_ui=args.show_ui,
        )
        app.run()
    finally:
        guard.release()
    return 0
