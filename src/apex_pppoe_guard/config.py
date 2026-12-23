"""Configuration persistence, rotating UTF-8 logging, and HKCU autostart helper."""

from __future__ import annotations

import json
import logging
import os
import sys
import winreg
from dataclasses import asdict, dataclass, field
from logging.handlers import RotatingFileHandler
from typing import List

from . import __version__

APP_NAME = "Apex 宽带自动重拨助手"
APP_SHORT_NAME = "ApexPPPoEGuard"
APP_VERSION = __version__
RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"

DEFAULT_GAME_PROCESSES = [
    "r5apex.exe",
    "r5apex_dx12.exe",
    "EasyAntiCheat_EOS.exe",
    "EasyAntiCheat.exe",
    "EAAntiCheat.GameService.exe",
    "EAAntiCheat.GameServiceLauncher.exe",
]


def get_app_base_dir() -> str:
    """Return directory containing the frozen .exe or the project root."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    # src/apex_pppoe_guard/config.py -> repo root is 2 levels up
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


BASE_DIR = get_app_base_dir()
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_PATH = os.path.join(LOG_DIR, "guard.log")


@dataclass
class AppConfig:
    """User preferences (NEVER stores usernames or passwords)."""

    entry_name: str = ""
    adapter_alias: str = ""
    auto_redial_enabled: bool = True
    monitor_mode: str = "always"  # "always" or "game_only"
    game_processes: List[str] = field(default_factory=lambda: list(DEFAULT_GAME_PROCESSES))
    poll_interval_sec: float = 0.5
    stabilize_delay_sec: float = 0.0
    initial_backoff_sec: float = 1.0
    max_backoff_sec: float = 15.0
    dial_timeout_sec: float = 25.0
    max_consecutive_auth_errors: int = 3
    check_adapter_link: bool = True
    auto_enable_adapter: bool = False
    zombie_detect_enabled: bool = True
    probe_interval_sec: float = 0.8
    probe_fail_threshold: int = 3
    notify_on_events: bool = True
    minimize_to_tray: bool = True
    start_minimized: bool = False
    apex_launch_target: str = ""
    launch_ensure_network: bool = True
    launch_minimize_to_tray: bool = True
    auto_exit_after_game: bool = True
    game_exit_grace_sec: int = 20
    auto_launch_apex_on_open: bool = False

    def sanitized(self) -> "AppConfig":
        self.monitor_mode = self.monitor_mode if self.monitor_mode in ("always", "game_only") else "always"
        self.poll_interval_sec = max(0.2, min(30.0, float(self.poll_interval_sec)))
        self.stabilize_delay_sec = max(0.0, min(30.0, float(self.stabilize_delay_sec)))
        self.initial_backoff_sec = max(0.5, min(60.0, float(self.initial_backoff_sec)))
        self.max_backoff_sec = max(self.initial_backoff_sec, min(180.0, float(self.max_backoff_sec)))
        self.dial_timeout_sec = max(10.0, min(60.0, float(self.dial_timeout_sec)))
        self.max_consecutive_auth_errors = max(1, min(10, int(self.max_consecutive_auth_errors)))
        self.probe_interval_sec = max(0.4, min(10.0, float(self.probe_interval_sec)))
        self.probe_fail_threshold = max(2, min(10, int(self.probe_fail_threshold)))
        self.game_exit_grace_sec = max(5, min(120, int(self.game_exit_grace_sec)))
        cleaned_procs = [p.strip() for p in self.game_processes if p and p.strip()]
        self.game_processes = cleaned_procs or list(DEFAULT_GAME_PROCESSES)
        self.apex_launch_target = (self.apex_launch_target or "").strip()
        return self


def load_config(default_entry: str = "", default_adapter: str = "", path: str | None = None) -> AppConfig:
    cfg = AppConfig(entry_name=default_entry, adapter_alias=default_adapter)
    cfg_path = path or CONFIG_PATH
    if os.path.exists(cfg_path):
        try:
            # Accept UTF-8 with or without BOM (e.g., edited in Notepad / PowerShell 5.1)
            with open(cfg_path, "r", encoding="utf-8-sig") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                valid_fields = set(asdict(cfg).keys())
                for k, v in raw.items():
                    if k in valid_fields:
                        setattr(cfg, k, v)
        except Exception:
            pass
    if not cfg.entry_name and default_entry:
        cfg.entry_name = default_entry
    if not cfg.adapter_alias and default_adapter:
        cfg.adapter_alias = default_adapter
    return cfg.sanitized()


def save_config(cfg: AppConfig, path: str | None = None) -> None:
    cfg.sanitized()
    cfg_path = path or CONFIG_PATH
    parent = os.path.dirname(os.path.abspath(cfg_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = cfg_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(asdict(cfg), fh, ensure_ascii=False, indent=2)
    os.replace(tmp_path, cfg_path)


def setup_logger() -> logging.Logger:
    os.makedirs(LOG_DIR, exist_ok=True)
    logger = logging.getLogger(APP_SHORT_NAME)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(
            LOG_PATH,
            maxBytes=1_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


def get_autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, APP_SHORT_NAME)
            return bool(val)
    except OSError:
        return False


def set_autostart_enabled(enabled: bool, script_path: str) -> None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            if getattr(sys, "frozen", False):
                cmd = f'"{os.path.abspath(sys.executable)}" --minimized'
            else:
                exe = sys.executable
                pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
                launcher = pyw if os.path.exists(pyw) else exe
                cmd = f'"{launcher}" "{os.path.abspath(script_path)}" --minimized'
            winreg.SetValueEx(key, APP_SHORT_NAME, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(key, APP_SHORT_NAME)
            except FileNotFoundError:
                pass
