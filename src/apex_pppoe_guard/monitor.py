"""Background PPPoE & Ethernet monitoring engine with 3-layer zombie-drop detection."""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional, Tuple

import psutil

from . import win_net
from .config import AppConfig

STATE_CONNECTED = "CONNECTED"
STATE_PAUSED = "PAUSED"
STATE_WAITING_GAME = "WAITING_GAME"
STATE_NO_ENTRY = "NO_ENTRY"
STATE_ADAPTER_DISABLED = "ADAPTER_DISABLED"
STATE_ADAPTER_DOWN = "ADAPTER_DOWN"
STATE_STABILIZING = "STABILIZING"
STATE_DIALING = "DIALING"
STATE_BACKOFF = "BACKOFF"
STATE_NEED_CREDENTIAL = "NEED_CREDENTIAL"
STATE_AUTH_LOCKED = "AUTH_LOCKED"
STATE_ERROR = "ERROR"


@dataclass
class MonitorSnapshot:
    state: str = STATE_PAUSED
    headline: str = "正在初始化..."
    detail: str = ""
    pppoe_connected: bool = False
    pppoe_ip: str = ""
    adapter_label: str = "未检测"
    adapter_disabled: bool = False
    adapter_link_up: bool = False
    adapter_found: bool = False
    matched_game_proc: str = ""
    creds_ok: bool = False
    creds_hint: str = ""
    redial_attempts_total: int = 0
    redial_success_total: int = 0
    consecutive_failures: int = 0
    connected_since: Optional[str] = None
    last_event_time: Optional[str] = None
    countdown_sec: int = 0
    is_admin: bool = False


@dataclass
class UiEvent:
    kind: str  # "snapshot" | "log" | "notify" | "paused_manual"
    snapshot: Optional[MonitorSnapshot] = None
    log_line: str = ""
    title: str = ""
    message: str = ""


def _fmt_time(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time()).strftime("%H:%M:%S")


def find_running_game_process(target_names: List[str]) -> str:
    """Read-only process name snapshot (never opens game handles or reads memory)."""
    wanted = {name.strip().lower() for name in target_names if name and name.strip()}
    if not wanted:
        return ""
    try:
        for proc in psutil.process_iter(["name"]):
            try:
                pname = proc.info.get("name")
                if pname and pname.lower() in wanted:
                    return pname
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        pass
    return ""


class PPPoEGuardService:
    """Runs the auto-redial and silent-drop state machine in a daemon thread."""

    def __init__(self, cfg: AppConfig, logger: logging.Logger) -> None:
        self._cfg_lock = threading.Lock()
        self._cfg = cfg
        self._logger = logger
        self.events: "queue.Queue[UiEvent]" = queue.Queue()

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._manual_dial_event = threading.Event()
        self._manual_disconnect_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._was_connected = False
        self._connected_since_ts: Optional[float] = None
        self._consecutive_failures = 0
        self._consecutive_auth_errors = 0
        self._auth_locked = False
        self._redial_attempts_total = 0
        self._redial_success_total = 0
        self._next_retry_mono = 0.0
        self._stabilize_until_mono = 0.0
        self._last_enable_attempt_mono = 0.0
        self._last_notify_mono = 0.0
        self._last_notify_tag = ""
        self._last_wall_time = time.time()
        self._last_event_time: Optional[str] = None
        self._last_adapter_state_key = ""
        self._last_creds_check_mono = 0.0
        self._last_creds_entry = ""
        self._creds_ok = False
        self._creds_hint = ""
        self._is_admin = win_net.is_admin()

        self._active_hrasconn = 0
        self._probe_ever_ok = False
        self._probe_fail_streak = 0
        self._last_probe_mono = 0.0
        self._last_probe_rtt_ms: Optional[float] = None
        self._probe_cooldown_until_mono = 0.0
        self._consecutive_zombie_redials = 0
        self._np_lock = threading.Lock()
        self._np_disconnect_event: Optional[Tuple[str, float]] = None

        self._ras_watcher = win_net.RasConnectionWatcher(self._wake_event.set)
        self._np_watcher = win_net.NetworkProfileDisconnectWatcher(self._on_np_disconnect)

    def _on_np_disconnect(self, name: str, ts_utc: float) -> None:
        with self._np_lock:
            self._np_disconnect_event = (name, ts_utc)
        self._wake_event.set()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        ras_ok = self._ras_watcher.start()
        np_ok = self._np_watcher.start()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="PPPoEGuardLoop")
        self._thread.start()
        modes = []
        if ras_ok:
            modes.append("RAS内核事件")
        if np_ok:
            modes.append("NetworkProfile断连事件")
        if modes:
            self._log("INFO", f"后台监控引擎已启动（{' + '.join(modes)} + 绑定通道断流探测）。")
        else:
            self._log("INFO", "后台监控引擎已启动（高频轮询 + 绑定通道断流探测）。")

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        self._np_watcher.stop()
        self._ras_watcher.stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def get_config(self) -> AppConfig:
        with self._cfg_lock:
            return AppConfig(**vars(self._cfg))

    def update_config(self, new_cfg: AppConfig, reason: str = "") -> None:
        new_cfg.sanitized()
        with self._cfg_lock:
            old_entry = self._cfg.entry_name
            old_enabled = self._cfg.auto_redial_enabled
            self._cfg = new_cfg
        if new_cfg.entry_name != old_entry or (new_cfg.auto_redial_enabled and not old_enabled):
            self._auth_locked = False
            self._consecutive_auth_errors = 0
            self._consecutive_failures = 0
            self._next_retry_mono = 0.0
            self._last_creds_check_mono = 0.0
            self._stabilize_until_mono = 0.0
        if reason:
            self._log("INFO", reason)
        self._wake_event.set()

    def trigger_manual_dial(self) -> None:
        self._auth_locked = False
        self._consecutive_auth_errors = 0
        self._consecutive_failures = 0
        self._next_retry_mono = 0.0
        self._stabilize_until_mono = 0.0
        self._last_creds_check_mono = 0.0
        self._manual_dial_event.set()
        self._wake_event.set()

    def trigger_manual_disconnect(self) -> None:
        self._manual_disconnect_event.set()
        self._wake_event.set()

    def _log(self, level: str, message: str) -> None:
        if level == "ERROR":
            self._logger.error(message)
        elif level == "WARNING":
            self._logger.warning(message)
        else:
            self._logger.info(message)
        self.events.put(UiEvent(kind="log", log_line=f"[{_fmt_time()}] {message}"))

    def _notify(self, tag: str, title: str, message: str, cooldown_sec: float = 20.0) -> None:
        cfg = self.get_config()
        if not cfg.notify_on_events:
            return
        now = time.monotonic()
        if tag == self._last_notify_tag and (now - self._last_notify_mono) < cooldown_sec:
            return
        self._last_notify_tag = tag
        self._last_notify_mono = now
        self.events.put(UiEvent(kind="notify", title=title, message=message))

    def _emit_snapshot(self, snap: MonitorSnapshot) -> None:
        self.events.put(UiEvent(kind="snapshot", snapshot=snap))

    def _refresh_creds_cache(self, entry_name: str, force: bool = False) -> Tuple[bool, str]:
        now = time.monotonic()
        if not entry_name:
            self._creds_ok = False
            self._creds_hint = "未选择宽带连接"
            return False, self._creds_hint
        if force or entry_name != self._last_creds_entry or (now - self._last_creds_check_mono) > 30.0:
            ok, hint = win_net.check_saved_credentials(entry_name)
            self._creds_ok = ok
            self._creds_hint = hint
            self._last_creds_entry = entry_name
            self._last_creds_check_mono = now
        return self._creds_ok, self._creds_hint

    def _find_target_connection(self, entry_name: str) -> Optional[win_net.ActiveRasConnection]:
        if not entry_name:
            return None
        for conn in win_net.get_active_connections():
            if conn.name == entry_name:
                return conn
        return None

    def _attempt_dial(self, cfg: AppConfig, is_manual: bool) -> MonitorSnapshot:
        entry = cfg.entry_name
        prefix = "手动" if is_manual else "自动"

        existing = self._find_target_connection(entry)
        if existing:
            self._was_connected = True
            self._active_hrasconn = existing.hrasconn
            self._connected_since_ts = self._connected_since_ts or time.time()
            self._consecutive_failures = 0
            self._consecutive_auth_errors = 0
            return MonitorSnapshot(
                state=STATE_CONNECTED,
                headline="宽带已连接",
                detail=f"{entry}" + (f" · IP: {existing.ip_address}" if existing.ip_address else ""),
                pppoe_connected=True,
                pppoe_ip=existing.ip_address,
                creds_ok=self._creds_ok,
                creds_hint=self._creds_hint,
                redial_attempts_total=self._redial_attempts_total,
                redial_success_total=self._redial_success_total,
                connected_since=_fmt_time(self._connected_since_ts),
                last_event_time=self._last_event_time,
                is_admin=self._is_admin,
            )

        if is_manual or not self._creds_ok:
            creds_ok, creds_hint = self._refresh_creds_cache(entry, force=True)
        else:
            creds_ok, creds_hint = self._creds_ok, self._creds_hint
        if not creds_ok:
            self._log("WARNING", f"无法{prefix}拨号：{creds_hint}")
            self._notify("need_cred", "需要保存宽带密码", "请先在 Windows 宽带连接中勾选“记住密码”并连接一次。", 60.0)
            return MonitorSnapshot(
                state=STATE_NEED_CREDENTIAL,
                headline="未检测到保存的密码",
                detail=creds_hint,
                creds_ok=False,
                creds_hint=creds_hint,
                redial_attempts_total=self._redial_attempts_total,
                redial_success_total=self._redial_success_total,
                last_event_time=self._last_event_time,
                is_admin=self._is_admin,
            )

        self._redial_attempts_total += 1
        self._last_event_time = _fmt_time()
        self._log("INFO", f"正在{prefix}拨号「{entry}」（第 {self._consecutive_failures + 1} 次尝试）...")
        self._emit_snapshot(
            MonitorSnapshot(
                state=STATE_DIALING,
                headline="正在重新拨号...",
                detail=f"正在连接「{entry}」",
                creds_ok=True,
                creds_hint=creds_hint,
                redial_attempts_total=self._redial_attempts_total,
                redial_success_total=self._redial_success_total,
                consecutive_failures=self._consecutive_failures,
                last_event_time=self._last_event_time,
                is_admin=self._is_admin,
            )
        )

        code, msg, _hconn = win_net.dial_entry(entry, timeout_sec=cfg.dial_timeout_sec)
        if code == win_net.ERROR_SUCCESS:
            self._redial_success_total += 1
            self._consecutive_failures = 0
            self._consecutive_auth_errors = 0
            self._auth_locked = False
            self._was_connected = True
            self._connected_since_ts = time.time()
            self._next_retry_mono = 0.0
            self._stabilize_until_mono = 0.0
            self._last_event_time = _fmt_time()
            conn = self._find_target_connection(entry)
            ip = conn.ip_address if conn else ""
            if conn:
                self._active_hrasconn = conn.hrasconn
            detail = f"{entry}" + (f" · IP: {ip}" if ip else "")
            self._log("INFO", f"{prefix}重拨成功：{detail}")
            self._notify("reconnected", "宽带已自动重连", f"「{entry}」已恢复连接" + (f"（IP: {ip}）" if ip else ""), 5.0)
            return MonitorSnapshot(
                state=STATE_CONNECTED,
                headline="宽带已连接",
                detail=detail,
                pppoe_connected=True,
                pppoe_ip=ip,
                creds_ok=True,
                creds_hint=creds_hint,
                redial_attempts_total=self._redial_attempts_total,
                redial_success_total=self._redial_success_total,
                connected_since=_fmt_time(self._connected_since_ts),
                last_event_time=self._last_event_time,
                is_admin=self._is_admin,
            )

        if code == -2:
            self._creds_ok = False
            self._creds_hint = msg
            self._last_creds_check_mono = 0.0
            self._log("WARNING", f"无法{prefix}拨号：{msg}")
            self._notify("need_cred", "需要保存宽带密码", "请先在 Windows 宽带连接中勾选“记住密码”并连接一次。", 60.0)
            return MonitorSnapshot(
                state=STATE_NEED_CREDENTIAL,
                headline="未检测到保存的密码",
                detail=msg,
                creds_ok=False,
                creds_hint=msg,
                redial_attempts_total=self._redial_attempts_total,
                redial_success_total=self._redial_success_total,
                last_event_time=self._last_event_time,
                is_admin=self._is_admin,
            )

        if code in (win_net.ERROR_ALREADY_DIALING, win_net.ERROR_PORT_ALREADY_OPEN, win_net.ERROR_PORT_OR_DEVICE):
            self._next_retry_mono = time.monotonic() + 1.0
            self._log("WARNING", f"拨号端口暂时忙碌（{code}）：{msg}，1 秒后重试检测。")
            return MonitorSnapshot(
                state=STATE_BACKOFF,
                headline="拨号端口忙碌，稍后重试",
                detail=f"错误 {code}：{msg}",
                creds_ok=True,
                creds_hint=creds_hint,
                redial_attempts_total=self._redial_attempts_total,
                redial_success_total=self._redial_success_total,
                consecutive_failures=self._consecutive_failures,
                last_event_time=self._last_event_time,
                countdown_sec=1,
                is_admin=self._is_admin,
            )

        self._consecutive_failures += 1
        if code == win_net.ERROR_AUTHENTICATION_FAILURE:
            self._consecutive_auth_errors += 1
            if self._consecutive_auth_errors >= cfg.max_consecutive_auth_errors:
                self._auth_locked = True
                self._log(
                    "ERROR",
                    f"连续 {self._consecutive_auth_errors} 次返回错误 691（认证失败/旧会话未释放），已暂停自动重试以保护校园网账号。",
                )
                self._notify(
                    "auth_locked",
                    "已暂停自动重拨（错误 691）",
                    "连续认证失败，请确认校园网账号密码或等待旧会话释放后手动点击“立即重拨”。",
                    60.0,
                )
                return MonitorSnapshot(
                    state=STATE_AUTH_LOCKED,
                    headline="认证失败，已暂停自动重试",
                    detail="连续出现错误 691，请检查账号/密码或稍后点击“立即重拨”。",
                    creds_ok=True,
                    creds_hint=creds_hint,
                    redial_attempts_total=self._redial_attempts_total,
                    redial_success_total=self._redial_success_total,
                    consecutive_failures=self._consecutive_failures,
                    last_event_time=self._last_event_time,
                    is_admin=self._is_admin,
                )
            delay = min(cfg.max_backoff_sec, max(15.0, cfg.initial_backoff_sec * (2 ** self._consecutive_auth_errors)))
        else:
            self._consecutive_auth_errors = 0
            delay = min(cfg.max_backoff_sec, cfg.initial_backoff_sec * (1.6 ** (self._consecutive_failures - 1)))

        delay = round(delay, 1)
        self._next_retry_mono = time.monotonic() + delay
        self._log("WARNING", f"{prefix}拨号失败（错误 {code}）：{msg}；将在 {int(round(delay))} 秒后重试。")
        return MonitorSnapshot(
            state=STATE_BACKOFF,
            headline=f"重拨失败，{int(round(delay))} 秒后重试",
            detail=f"错误 {code}：{msg}",
            creds_ok=True,
            creds_hint=creds_hint,
            redial_attempts_total=self._redial_attempts_total,
            redial_success_total=self._redial_success_total,
            consecutive_failures=self._consecutive_failures,
            last_event_time=self._last_event_time,
            countdown_sec=int(round(delay)),
            is_admin=self._is_admin,
        )

    def _sleep_interruptible(self, seconds: float) -> None:
        self._wake_event.wait(timeout=max(0.05, seconds))
        self._wake_event.clear()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            cfg = self.get_config()
            now_mono = time.monotonic()
            now_wall = time.time()

            wall_jump = now_wall - self._last_wall_time
            self._last_wall_time = now_wall
            if wall_jump > max(20.0, cfg.poll_interval_sec * 6):
                extra_wait = max(5.0, cfg.stabilize_delay_sec)
                self._stabilize_until_mono = max(self._stabilize_until_mono, now_mono + extra_wait)
                self._next_retry_mono = 0.0
                self._log("INFO", f"检测到系统从休眠/睡眠恢复（时间跳跃 {int(wall_jump)} 秒），等待 {int(extra_wait)} 秒后再检查网络。")

            if self._manual_disconnect_event.is_set():
                self._manual_disconnect_event.clear()
                active = self._find_target_connection(cfg.entry_name)
                if active:
                    self._log("INFO", f"正在手动断开「{cfg.entry_name}」并暂停自动重连...")
                    win_net.hangup_connection(active.hrasconn)
                    self._was_connected = False
                    self._active_hrasconn = 0
                    self._connected_since_ts = None
                    self._last_event_time = _fmt_time()
                with self._cfg_lock:
                    self._cfg.auto_redial_enabled = False
                self.events.put(UiEvent(kind="paused_manual"))
                self._log("INFO", "已断开并暂停自动重连，需要时请重新开启监控。")
                self._sleep_interruptible(0.4)
                continue

            conn = self._find_target_connection(cfg.entry_name)
            adapter = win_net.get_adapter_status(cfg.adapter_alias) if cfg.adapter_alias else None
            adapter_label = adapter.status_label if adapter else ("未绑定网卡" if not cfg.adapter_alias else "未找到该网卡")
            adapter_disabled = bool(adapter and adapter.is_disabled)
            adapter_link_up = bool(adapter and adapter.is_link_up)
            adapter_found = adapter is not None

            ad_key = f"{cfg.adapter_alias}:{adapter_label}"
            if self._last_adapter_state_key and ad_key != self._last_adapter_state_key:
                self._log("INFO", f"网卡状态变化：{cfg.adapter_alias or '未绑定'} -> {adapter_label}")
            self._last_adapter_state_key = ad_key

            creds_ok, creds_hint = self._refresh_creds_cache(cfg.entry_name)
            matched_game = find_running_game_process(cfg.game_processes) if cfg.monitor_mode == "game_only" else ""

            if self._manual_dial_event.is_set():
                self._manual_dial_event.clear()
                if not cfg.entry_name:
                    self._log("WARNING", "尚未选择宽带连接名称，无法拨号。")
                elif adapter_disabled:
                    if cfg.auto_enable_adapter and self._is_admin:
                        self._log("INFO", f"手动拨号前检测到网卡「{cfg.adapter_alias}」已禁用，尝试重新启用...")
                        ok, msg = win_net.enable_adapter(cfg.adapter_alias)
                        self._log("INFO" if ok else "ERROR", msg)
                        self._stabilize_until_mono = time.monotonic() + max(3.0, cfg.stabilize_delay_sec)
                    else:
                        self._log("WARNING", f"网卡「{cfg.adapter_alias}」当前已禁用，请先点击“启用网卡”。")
                else:
                    snap = self._attempt_dial(cfg, is_manual=True)
                    snap.adapter_label = adapter_label
                    snap.adapter_disabled = adapter_disabled
                    snap.adapter_link_up = adapter_link_up
                    snap.adapter_found = adapter_found
                    snap.matched_game_proc = matched_game
                    self._emit_snapshot(snap)
                    self._sleep_interruptible(min(1.0, cfg.poll_interval_sec))
                    continue

            if not cfg.entry_name:
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_NO_ENTRY,
                        headline="未找到宽带连接",
                        detail="请先在 Windows 设置中创建并成功拨号一次校园网宽带连接，再点击“刷新”。",
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(cfg.poll_interval_sec)
                continue

            if conn is not None:
                is_new_session = (not self._was_connected) or (conn.hrasconn and conn.hrasconn != self._active_hrasconn)
                if is_new_session:
                    self._was_connected = True
                    self._active_hrasconn = conn.hrasconn
                    self._connected_since_ts = time.time()
                    self._consecutive_failures = 0
                    self._consecutive_auth_errors = 0
                    self._auth_locked = False
                    self._next_retry_mono = 0.0
                    self._stabilize_until_mono = 0.0
                    self._probe_ever_ok = False
                    self._probe_fail_streak = 0
                    self._last_probe_mono = 0.0
                    self._last_probe_rtt_ms = None
                    with self._np_lock:
                        self._np_disconnect_event = None
                    self._last_event_time = _fmt_time()
                    self._log("INFO", f"检测到「{cfg.entry_name}」已连接" + (f"（IP: {conn.ip_address}）" if conn.ip_address else ""))

                zombie_reason = ""
                triggered_by_probe = False
                should_check_zombie = cfg.auto_redial_enabled and (cfg.monitor_mode != "game_only" or bool(matched_game))
                iface_idx = 0
                if should_check_zombie:
                    if cfg.check_adapter_link and adapter is not None and not adapter.is_link_up:
                        zombie_reason = f"底层以太网已{'禁用' if adapter.is_disabled else '断开链路'}"

                    if not zombie_reason and conn.luid:
                        luid_info = win_net.get_interface_info_by_luid(conn.luid)
                        if luid_info is not None:
                            iface_idx, oper_status = luid_info
                            if oper_status != win_net.IF_OPER_STATUS_UP:
                                zombie_reason = f"PPPoE 接口状态异常（OperStatus={oper_status}）"

                    if not zombie_reason:
                        with self._np_lock:
                            np_ev = self._np_disconnect_event
                            if np_ev is not None:
                                self._np_disconnect_event = None
                        if np_ev is not None:
                            ev_name, ev_ts = np_ev
                            session_start = self._connected_since_ts or 0.0
                            if ev_name == cfg.entry_name and ev_ts >= (session_start + 0.3):
                                zombie_reason = "Windows 网络配置层报告宽带已断开"

                    if (
                        not zombie_reason
                        and cfg.zombie_detect_enabled
                        and conn.ip_address
                        and now_mono >= self._probe_cooldown_until_mono
                    ):
                        gap = 0.1 if self._probe_fail_streak > 0 else cfg.probe_interval_sec
                        if (now_mono - self._last_probe_mono) >= gap:
                            self._last_probe_mono = now_mono
                            alive, _detail, rtt_ms = win_net.probe_pppoe_connectivity(
                                conn.ip_address,
                                iface_index=iface_idx,
                                timeout_sec=0.6,
                            )
                            if alive:
                                self._probe_ever_ok = True
                                self._probe_fail_streak = 0
                                self._consecutive_zombie_redials = 0
                                self._last_probe_rtt_ms = rtt_ms
                            else:
                                self._probe_fail_streak += 1
                                if self._probe_ever_ok and self._probe_fail_streak >= cfg.probe_fail_threshold:
                                    zombie_reason = f"静默断流（连续 {self._probe_fail_streak} 次探测全部无响应）"
                                    triggered_by_probe = True

                if zombie_reason:
                    self._last_event_time = _fmt_time()
                    self._log("WARNING", f"检测到「{cfg.entry_name}」假在线/断流：{zombie_reason}！立即挂断并重拨。")
                    self._notify("zombie_dropped", "检测到宽带静默断流", f"{zombie_reason}，正在立即挂断并重拨...", 8.0)
                    win_net.hangup_connection(conn.hrasconn, wait_sec=0.2)
                    self._was_connected = False
                    self._active_hrasconn = 0
                    self._connected_since_ts = None
                    self._probe_fail_streak = 0
                    self._probe_ever_ok = False
                    self._last_probe_rtt_ms = None
                    self._stabilize_until_mono = 0.0
                    with self._np_lock:
                        self._np_disconnect_event = None
                    if triggered_by_probe:
                        self._consecutive_zombie_redials += 1
                        if self._consecutive_zombie_redials >= 3:
                            self._probe_cooldown_until_mono = time.monotonic() + 30.0
                            self._log("WARNING", "连续 3 次假在线重拨后公网仍无响应，暂停主动断流探测 30 秒（避免上游故障时反复挂断）。")
                            self._consecutive_zombie_redials = 0
                    adapter_ok_to_dial = (not cfg.check_adapter_link) or (adapter is None) or adapter.is_link_up
                    if adapter_ok_to_dial:
                        snap = self._attempt_dial(cfg, is_manual=False)
                        snap.adapter_label = adapter_label
                        snap.adapter_disabled = adapter_disabled
                        snap.adapter_link_up = adapter_link_up
                        snap.adapter_found = adapter_found
                        snap.matched_game_proc = matched_game
                        self._emit_snapshot(snap)
                        self._sleep_interruptible(min(0.4, cfg.poll_interval_sec))
                    continue

                detail_text = f"{cfg.entry_name}" + (f" · IP: {conn.ip_address}" if conn.ip_address else "")
                if self._probe_fail_streak > 0 and self._probe_ever_ok:
                    detail_text += f" · 探测无响应 ({self._probe_fail_streak}/{cfg.probe_fail_threshold})"
                elif self._last_probe_rtt_ms is not None and cfg.zombie_detect_enabled:
                    detail_text += f" · 链路 {int(round(self._last_probe_rtt_ms))}ms"

                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_CONNECTED,
                        headline="宽带已连接",
                        detail=detail_text,
                        pppoe_connected=True,
                        pppoe_ip=conn.ip_address,
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        connected_since=_fmt_time(self._connected_since_ts),
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(0.1 if (self._probe_fail_streak > 0 and cfg.zombie_detect_enabled) else min(cfg.poll_interval_sec, cfg.probe_interval_sec))
                continue

            if self._was_connected:
                self._was_connected = False
                self._active_hrasconn = 0
                self._connected_since_ts = None
                self._last_event_time = _fmt_time()
                self._stabilize_until_mono = (now_mono + cfg.stabilize_delay_sec) if cfg.stabilize_delay_sec > 0 else 0.0
                if cfg.auto_redial_enabled:
                    if cfg.stabilize_delay_sec > 0:
                        self._log("WARNING", f"检测到「{cfg.entry_name}」已断开连接！将在 {cfg.stabilize_delay_sec:g} 秒后准备自动重拨。")
                        self._notify("dropped", "检测到宽带断线", f"「{cfg.entry_name}」已断开，正在等待网络稳定后自动重拨。", 10.0)
                    else:
                        self._log("WARNING", f"检测到「{cfg.entry_name}」已断开连接！立即自动重拨...")
                        self._notify("dropped", "检测到宽带断线", f"「{cfg.entry_name}」已断开，正在立即自动重拨...", 10.0)
                else:
                    self._log("INFO", f"检测到「{cfg.entry_name}」已断开（当前自动重连已暂停）。")

            if not cfg.auto_redial_enabled:
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_PAUSED,
                        headline="自动重连已暂停",
                        detail=f"「{cfg.entry_name}」当前未连接，打开右上角开关即可自动重拨。",
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(cfg.poll_interval_sec)
                continue

            if cfg.monitor_mode == "game_only" and not matched_game:
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_WAITING_GAME,
                        headline="等待 Apex / 反作弊启动",
                        detail="当前为“仅在游戏运行时监控”模式，检测到游戏后将自动接管重拨。",
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(max(2.0, cfg.poll_interval_sec))
                continue

            if self._auth_locked:
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_AUTH_LOCKED,
                        headline="认证失败，已暂停自动重试",
                        detail="连续出现错误 691，请确认账号密码或等旧会话释放后点击“立即重拨”。",
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        consecutive_failures=self._consecutive_failures,
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(cfg.poll_interval_sec)
                continue

            if cfg.check_adapter_link and adapter is not None and adapter.is_disabled:
                if cfg.auto_enable_adapter:
                    if not self._is_admin:
                        self._emit_snapshot(
                            MonitorSnapshot(
                                state=STATE_ADAPTER_DISABLED,
                                headline="网卡已禁用（需管理员权限）",
                                detail=f"请点击“以管理员重启”，或手动点击“启用网卡”以恢复「{cfg.adapter_alias}」。",
                                adapter_label=adapter_label,
                                adapter_disabled=True,
                                adapter_link_up=False,
                                adapter_found=True,
                                matched_game_proc=matched_game,
                                creds_ok=creds_ok,
                                creds_hint=creds_hint,
                                redial_attempts_total=self._redial_attempts_total,
                                redial_success_total=self._redial_success_total,
                                last_event_time=self._last_event_time,
                                is_admin=False,
                            )
                        )
                        self._notify("need_admin", "以太网网卡已被禁用", "请以管理员身份运行助手或手动启用网卡。", 60.0)
                        self._sleep_interruptible(cfg.poll_interval_sec)
                        continue
                    if (now_mono - self._last_enable_attempt_mono) >= 4.0:
                        self._last_enable_attempt_mono = now_mono
                        self._log("WARNING", f"检测到网卡「{cfg.adapter_alias}」已被禁用，正在自动重新启用...")
                        ok, msg = win_net.enable_adapter(cfg.adapter_alias)
                        self._log("INFO" if ok else "ERROR", msg)
                        if ok:
                            self._stabilize_until_mono = time.monotonic() + cfg.stabilize_delay_sec
                            self._notify("nic_reenabled", "已自动启用以太网网卡", f"正在等待「{cfg.adapter_alias}」链路就绪后重拨。", 15.0)
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_ADAPTER_DISABLED,
                        headline="以太网网卡已禁用",
                        detail=(
                            f"「{cfg.adapter_alias}」处于禁用状态。"
                            + ("正在尝试自动启用..." if cfg.auto_enable_adapter and self._is_admin else "可勾选“自动启用网卡”并配合管理员权限，或点击“启用网卡”。")
                        ),
                        adapter_label=adapter_label,
                        adapter_disabled=True,
                        adapter_link_up=False,
                        adapter_found=True,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(0.25 if (cfg.auto_enable_adapter and self._is_admin) else min(1.0, cfg.poll_interval_sec))
                continue

            if cfg.check_adapter_link and adapter is not None and not adapter.is_link_up:
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_ADAPTER_DOWN,
                        headline="等待以太网链路恢复",
                        detail=f"「{cfg.adapter_alias}」状态：{adapter_label}。链路恢复后将自动拨号。",
                        adapter_label=adapter_label,
                        adapter_disabled=False,
                        adapter_link_up=False,
                        adapter_found=True,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                if cfg.stabilize_delay_sec > 0:
                    self._stabilize_until_mono = max(self._stabilize_until_mono, now_mono + min(cfg.stabilize_delay_sec, 3.0))
                self._sleep_interruptible(0.2)
                continue

            if not creds_ok:
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_NEED_CREDENTIAL,
                        headline="未检测到保存的宽带密码",
                        detail=creds_hint,
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        matched_game_proc=matched_game,
                        creds_ok=False,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        last_event_time=self._last_event_time,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(max(3.0, cfg.poll_interval_sec))
                continue

            if now_mono < self._stabilize_until_mono:
                rem = max(1, int(round(self._stabilize_until_mono - now_mono)))
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_STABILIZING,
                        headline=f"等待网络稳定（{rem} 秒后重拨）",
                        detail="正在避开网卡重置/反作弊初始化窗口，避免抢拨失败。",
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        last_event_time=self._last_event_time,
                        countdown_sec=rem,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(min(0.25, self._stabilize_until_mono - now_mono))
                continue

            if now_mono < self._next_retry_mono:
                rem = max(1, int(round(self._next_retry_mono - now_mono)))
                self._emit_snapshot(
                    MonitorSnapshot(
                        state=STATE_BACKOFF,
                        headline=f"等待重试（{rem} 秒后第 {self._consecutive_failures + 1} 次拨号）",
                        detail="若刚断线，校园网服务器可能仍在释放旧会话。",
                        adapter_label=adapter_label,
                        adapter_disabled=adapter_disabled,
                        adapter_link_up=adapter_link_up,
                        adapter_found=adapter_found,
                        matched_game_proc=matched_game,
                        creds_ok=creds_ok,
                        creds_hint=creds_hint,
                        redial_attempts_total=self._redial_attempts_total,
                        redial_success_total=self._redial_success_total,
                        consecutive_failures=self._consecutive_failures,
                        last_event_time=self._last_event_time,
                        countdown_sec=rem,
                        is_admin=self._is_admin,
                    )
                )
                self._sleep_interruptible(min(0.25, self._next_retry_mono - now_mono))
                continue

            snap = self._attempt_dial(cfg, is_manual=False)
            snap.adapter_label = adapter_label
            snap.adapter_disabled = adapter_disabled
            snap.adapter_link_up = adapter_link_up
            snap.adapter_found = adapter_found
            snap.matched_game_proc = matched_game
            self._emit_snapshot(snap)
            self._sleep_interruptible(min(0.5, cfg.poll_interval_sec))
