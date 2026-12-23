"""Win32 RAS (PPPoE), adapter status, zombie-drop detection, and Apex launch helpers.

Uses native Windows APIs (rasapi32.dll, iphlpapi.dll) and pywin32 EvtSubscribe so:
- Unicode connection/adapter names work cleanly without GBK/UTF-8 garbling.
- Saved Windows dial-up credentials are read strictly in memory and zeroed immediately.
- Zero plaintext passwords are ever logged or persisted to disk.
- Active probes bind both local IP and IP_UNICAST_IF to prevent leakage to Wi-Fi.
"""

from __future__ import annotations

import ctypes
import errno
import locale
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import winreg
import xml.etree.ElementTree as ET
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Tuple

rasapi32 = ctypes.WinDLL("rasapi32.dll")
iphlpapi = ctypes.WinDLL("iphlpapi.dll")
shell32 = ctypes.WinDLL("shell32.dll")
kernel32 = ctypes.WinDLL("kernel32.dll")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
RAS_MaxEntryName = 256
RAS_MaxPhoneNumber = 128
RAS_MaxCallbackNumber = 128
RAS_MaxDeviceType = 16
RAS_MaxDeviceName = 128
MAX_PATH = 260
UNLEN = 256
PWLEN = 256
DNLEN = 15

ERROR_SUCCESS = 0
ERROR_BUFFER_TOO_SMALL = 603
ERROR_PORT_ALREADY_OPEN = 602
ERROR_AUTHENTICATION_FAILURE = 691
ERROR_PORT_OR_DEVICE = 633
ERROR_ALREADY_DIALING = 756

RASCM_UserName = 0x00000001
RASCM_Password = 0x00000002
RASCM_Domain = 0x00000004
RASP_PppIp = 0x8021
RASCN_Connection = 0x00000001
RASCN_Disconnection = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1)

IF_TYPE_ETHERNET_CSMACD = 6
MIB_IF_FLAG_HARDWARE = 0x01
MIB_IF_FLAG_FILTER = 0x02

IF_OPER_STATUS_UP = 1
IF_OPER_STATUS_DOWN = 2
IF_OPER_STATUS_DORMANT = 5
IF_OPER_STATUS_NOT_PRESENT = 6
IF_OPER_STATUS_LOWER_LAYER_DOWN = 7

IF_ADMIN_STATUS_UP = 1
IF_ADMIN_STATUS_DOWN = 2

MEDIA_CONNECT_DISCONNECTED = 2
CREATE_NO_WINDOW = 0x08000000

IP_UNICAST_IF = 31
DEFAULT_PROBE_TARGETS: Tuple[Tuple[str, int], ...] = (
    ("223.5.5.5", 53),       # AliDNS
    ("114.114.114.114", 53), # 114DNS
    ("223.6.6.6", 53),       # AliDNS backup
)

APEX_STEAM_APPID = "1172470"


# ---------------------------------------------------------------------------
# Win32 Structures (pack=4 required for RAS structs on Windows x64)
# ---------------------------------------------------------------------------
class RASENTRYNAMEW(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("szEntryName", wintypes.WCHAR * (RAS_MaxEntryName + 1)),
        ("dwFlags", wintypes.DWORD),
        ("szPhonebookPath", wintypes.WCHAR * (MAX_PATH + 1)),
    ]


class RASDIALPARAMSW(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("szEntryName", wintypes.WCHAR * (RAS_MaxEntryName + 1)),
        ("szPhoneNumber", wintypes.WCHAR * (RAS_MaxPhoneNumber + 1)),
        ("szCallbackNumber", wintypes.WCHAR * (RAS_MaxCallbackNumber + 1)),
        ("szUserName", wintypes.WCHAR * (UNLEN + 1)),
        ("szPassword", wintypes.WCHAR * (PWLEN + 1)),
        ("szDomain", wintypes.WCHAR * (DNLEN + 1)),
        ("dwSubEntry", wintypes.DWORD),
        ("dwCallbackId", ctypes.c_size_t),
        ("dwIfIndex", wintypes.DWORD),
        ("szEncPassword", wintypes.LPWSTR),
    ]


class RASCREDENTIALSW(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("dwMask", wintypes.DWORD),
        ("szUserName", wintypes.WCHAR * (UNLEN + 1)),
        ("szPassword", wintypes.WCHAR * (PWLEN + 1)),
        ("szDomain", wintypes.WCHAR * (DNLEN + 1)),
    ]


class RASCONNW(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("hrasconn", ctypes.c_void_p),
        ("szEntryName", wintypes.WCHAR * (RAS_MaxEntryName + 1)),
        ("szDeviceType", wintypes.WCHAR * (RAS_MaxDeviceType + 1)),
        ("szDeviceName", wintypes.WCHAR * (RAS_MaxDeviceName + 1)),
        ("szPhonebook", wintypes.WCHAR * MAX_PATH),
        ("dwSubEntry", wintypes.DWORD),
        ("guidEntry", ctypes.c_byte * 16),
        ("dwFlags", wintypes.DWORD),
        ("luid", ctypes.c_uint64),
        ("guidCorrelationId", ctypes.c_byte * 16),
    ]


class RASPPPIPW(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("dwError", wintypes.DWORD),
        ("szIpAddress", wintypes.WCHAR * 16),
        ("szServerIpAddress", wintypes.WCHAR * 16),
        ("dwOptions", wintypes.DWORD),
        ("dwServerOptions", wintypes.DWORD),
    ]


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.DWORD),
        ("InterfaceGuid", GUID),
        ("Alias", wintypes.WCHAR * 257),
        ("Description", wintypes.WCHAR * 257),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TunnelType", ctypes.c_int),
        ("MediaType", ctypes.c_int),
        ("PhysicalMediumType", ctypes.c_int),
        ("AccessType", ctypes.c_int),
        ("DirectionType", ctypes.c_int),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_int),
        ("AdminStatus", ctypes.c_int),
        ("MediaConnectState", ctypes.c_int),
        ("NetworkGuid", GUID),
        ("ConnectionType", ctypes.c_int),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


# Explicit Win32 signatures (prevents 64-bit pointer truncation)
rasapi32.RasEnumEntriesW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    ctypes.POINTER(RASENTRYNAMEW),
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD),
]
rasapi32.RasEnumEntriesW.restype = wintypes.DWORD

rasapi32.RasGetEntryDialParamsW.argtypes = [
    wintypes.LPCWSTR,
    ctypes.POINTER(RASDIALPARAMSW),
    ctypes.POINTER(wintypes.BOOL),
]
rasapi32.RasGetEntryDialParamsW.restype = wintypes.DWORD

rasapi32.RasGetCredentialsW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    ctypes.POINTER(RASCREDENTIALSW),
]
rasapi32.RasGetCredentialsW.restype = wintypes.DWORD

rasapi32.RasEnumConnectionsW.argtypes = [
    ctypes.POINTER(RASCONNW),
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD),
]
rasapi32.RasEnumConnectionsW.restype = wintypes.DWORD

rasapi32.RasDialW.argtypes = [
    ctypes.c_void_p,
    wintypes.LPCWSTR,
    ctypes.POINTER(RASDIALPARAMSW),
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_void_p),
]
rasapi32.RasDialW.restype = wintypes.DWORD

rasapi32.RasHangUpW.argtypes = [ctypes.c_void_p]
rasapi32.RasHangUpW.restype = wintypes.DWORD

rasapi32.RasGetErrorStringW.argtypes = [wintypes.UINT, wintypes.LPWSTR, wintypes.DWORD]
rasapi32.RasGetErrorStringW.restype = wintypes.DWORD

rasapi32.RasGetProjectionInfoW.argtypes = [
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
]
rasapi32.RasGetProjectionInfoW.restype = wintypes.DWORD

rasapi32.RasConnectionNotificationW.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
]
rasapi32.RasConnectionNotificationW.restype = wintypes.DWORD

iphlpapi.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
iphlpapi.GetIfTable2.restype = wintypes.DWORD
iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]
iphlpapi.FreeMibTable.restype = None

shell32.IsUserAnAdmin.argtypes = []
shell32.IsUserAnAdmin.restype = wintypes.BOOL

kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateEventW.restype = ctypes.c_void_p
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


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RasEntryInfo:
    name: str
    phonebook: str


@dataclass(frozen=True)
class ActiveRasConnection:
    name: str
    hrasconn: int
    device_type: str
    device_name: str
    phonebook: str
    ip_address: str = ""
    luid: int = 0


@dataclass(frozen=True)
class EthernetAdapterInfo:
    alias: str
    description: str
    index: int
    admin_status: int
    oper_status: int
    media_connect_state: int
    link_speed_mbps: int

    @property
    def is_disabled(self) -> bool:
        return self.admin_status == IF_ADMIN_STATUS_DOWN

    @property
    def is_link_up(self) -> bool:
        return self.admin_status == IF_ADMIN_STATUS_UP and self.oper_status == IF_OPER_STATUS_UP

    @property
    def status_label(self) -> str:
        if self.is_disabled:
            return "已禁用"
        if self.oper_status == IF_OPER_STATUS_UP:
            if self.link_speed_mbps >= 1000:
                return f"已连接 ({self.link_speed_mbps / 1000:.1f} Gbps)"
            if self.link_speed_mbps > 0:
                return f"已连接 ({self.link_speed_mbps} Mbps)"
            return "已连接"
        if self.media_connect_state == MEDIA_CONNECT_DISCONNECTED or self.oper_status == IF_OPER_STATUS_DOWN:
            return "链路断开/未插网线"
        if self.oper_status == IF_OPER_STATUS_NOT_PRESENT:
            return "设备未就绪"
        if self.oper_status == IF_OPER_STATUS_DORMANT:
            return "等待中"
        if self.oper_status == IF_OPER_STATUS_LOWER_LAYER_DOWN:
            return "底层链路断开"
        return f"未知状态 ({self.oper_status})"


# ---------------------------------------------------------------------------
# RAS Helpers
# ---------------------------------------------------------------------------
def _zero_struct(obj: ctypes.Structure) -> None:
    ctypes.memset(ctypes.byref(obj), 0, ctypes.sizeof(obj))


def get_ras_error_text(code: int) -> str:
    if code == 0:
        return "成功"
    buf = ctypes.create_unicode_buffer(512)
    if rasapi32.RasGetErrorStringW(wintypes.UINT(code), buf, wintypes.DWORD(len(buf))) == 0:
        text = buf.value.strip()
        if text:
            return text
    fallbacks = {
        602: "端口已打开",
        623: "未找到指定的宽带连接配置",
        631: "连接已断开",
        633: "端口或设备正在使用中",
        651: "设备报告错误（常见于网卡刚重置或网线断开）",
        678: "远程服务器无响应（BRAS 未回应）",
        691: "用户名/密码错误，或上次会话尚未在服务器释放",
        756: "正在拨号中",
        829: "链路中断导致连接断开",
    }
    return fallbacks.get(code, f"RAS 错误码 {code}")


def get_user_phonebook_path() -> str:
    appdata = os.environ.get("APPDATA", "")
    if not appdata:
        return ""
    return os.path.join(appdata, "Microsoft", "Network", "Connections", "Pbk", "rasphone.pbk")


def list_dialup_entries() -> List[RasEntryInfo]:
    results: List[RasEntryInfo] = []
    seen = set()
    count_alloc = 16
    for _ in range(4):
        entries = (RASENTRYNAMEW * count_alloc)()
        for item in entries:
            item.dwSize = ctypes.sizeof(RASENTRYNAMEW)
        buf_size = wintypes.DWORD(ctypes.sizeof(entries))
        count = wintypes.DWORD(0)
        ret = rasapi32.RasEnumEntriesW(None, None, entries, ctypes.byref(buf_size), ctypes.byref(count))
        if ret == ERROR_BUFFER_TOO_SMALL:
            count_alloc = max(count_alloc * 2, (buf_size.value // ctypes.sizeof(RASENTRYNAMEW)) + 1)
            continue
        if ret != ERROR_SUCCESS:
            break
        for i in range(count.value):
            name = entries[i].szEntryName
            pbk = entries[i].szPhonebookPath or ""
            key = (name, pbk.lower())
            if name and key not in seen:
                seen.add(key)
                results.append(RasEntryInfo(name=name, phonebook=pbk))
        break
    return results


def find_phonebook_for_entry(entry_name: str) -> str:
    for entry in list_dialup_entries():
        if entry.name == entry_name:
            return entry.phonebook
    user_pbk = get_user_phonebook_path()
    if user_pbk and os.path.exists(user_pbk):
        return user_pbk
    return ""


def get_connection_ipv4(hrasconn: int) -> str:
    if not hrasconn:
        return ""
    ppp_ip = RASPPPIPW()
    ppp_ip.dwSize = ctypes.sizeof(RASPPPIPW)
    cb = wintypes.DWORD(ctypes.sizeof(RASPPPIPW))
    ret = rasapi32.RasGetProjectionInfoW(
        ctypes.c_void_p(hrasconn),
        wintypes.DWORD(RASP_PppIp),
        ctypes.byref(ppp_ip),
        ctypes.byref(cb),
    )
    if ret == ERROR_SUCCESS and ppp_ip.dwError == 0:
        return ppp_ip.szIpAddress.strip()
    return ""


def get_active_connections() -> List[ActiveRasConnection]:
    results: List[ActiveRasConnection] = []
    count_alloc = 8
    for _ in range(4):
        conns = (RASCONNW * count_alloc)()
        for item in conns:
            item.dwSize = ctypes.sizeof(RASCONNW)
        cb = wintypes.DWORD(ctypes.sizeof(conns))
        cnt = wintypes.DWORD(0)
        ret = rasapi32.RasEnumConnectionsW(conns, ctypes.byref(cb), ctypes.byref(cnt))
        if ret == ERROR_BUFFER_TOO_SMALL:
            count_alloc = max(count_alloc * 2, (cb.value // ctypes.sizeof(RASCONNW)) + 1)
            continue
        if ret != ERROR_SUCCESS:
            break
        for i in range(cnt.value):
            c = conns[i]
            handle_val = int(c.hrasconn or 0)
            results.append(
                ActiveRasConnection(
                    name=c.szEntryName,
                    hrasconn=handle_val,
                    device_type=c.szDeviceType,
                    device_name=c.szDeviceName,
                    phonebook=c.szPhonebook,
                    ip_address=get_connection_ipv4(handle_val),
                    luid=int(c.luid),
                )
            )
        break
    return results


def _load_dial_params(entry_name: str, phonebook: str) -> Tuple[int, Optional[RASDIALPARAMSW], bool]:
    """Load saved credentials strictly in memory. Caller MUST call _zero_struct(dp)."""
    pbk_arg = phonebook if phonebook else None
    dp = RASDIALPARAMSW()
    dp.dwSize = ctypes.sizeof(RASDIALPARAMSW)
    dp.szEntryName = entry_name
    got_pw = wintypes.BOOL(False)

    ret = rasapi32.RasGetEntryDialParamsW(pbk_arg, ctypes.byref(dp), ctypes.byref(got_pw))
    if ret != ERROR_SUCCESS:
        _zero_struct(dp)
        return int(ret), None, False

    has_creds = bool(dp.szUserName) and (bool(got_pw.value) or bool(dp.szPassword))
    if not has_creds:
        cred = RASCREDENTIALSW()
        cred.dwSize = ctypes.sizeof(RASCREDENTIALSW)
        cred.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain
        try:
            r2 = rasapi32.RasGetCredentialsW(pbk_arg, entry_name, ctypes.byref(cred))
            if r2 == ERROR_SUCCESS and cred.szUserName and cred.szPassword:
                dp.szUserName = cred.szUserName
                dp.szPassword = cred.szPassword
                dp.szDomain = cred.szDomain
                has_creds = True
        finally:
            _zero_struct(cred)

    return ERROR_SUCCESS, dp, has_creds


def check_saved_credentials(entry_name: str, phonebook: str = "") -> Tuple[bool, str]:
    pbk = phonebook or find_phonebook_for_entry(entry_name)
    ret, dp, has_creds = _load_dial_params(entry_name, pbk)
    if dp is not None:
        _zero_struct(dp)
    if ret != ERROR_SUCCESS:
        return False, get_ras_error_text(ret)
    if not has_creds:
        return False, "Windows 尚未保存该宽带连接的账号或密码，请先在系统拨号界面勾选“记住密码”并成功连接一次。"
    return True, "已检测到系统保存的拨号凭据（仅在内存中调用，不会明文保存）"


def hangup_connection(hrasconn: int, wait_sec: float = 0.6) -> int:
    if not hrasconn:
        return ERROR_SUCCESS
    ret = int(rasapi32.RasHangUpW(ctypes.c_void_p(hrasconn)))
    if wait_sec > 0:
        time.sleep(wait_sec)
    return ret


def dial_entry(entry_name: str, phonebook: str = "", timeout_sec: float = 25.0) -> Tuple[int, str, int]:
    """Dial a RAS entry synchronously using Windows saved credentials."""
    pbk = phonebook or find_phonebook_for_entry(entry_name)
    ret_param, dp, has_creds = _load_dial_params(entry_name, pbk)
    if ret_param != ERROR_SUCCESS or dp is None:
        return ret_param, get_ras_error_text(ret_param), 0
    if not has_creds:
        _zero_struct(dp)
        return -2, "未检测到已保存的账号或密码，请先在 Windows 中勾选“记住密码”。", 0

    result_holder: dict = {"ret": -1, "hrasconn": 0, "done": False}
    lock = threading.Lock()
    cancelled = threading.Event()

    def _worker() -> None:
        hconn = ctypes.c_void_p(0)
        try:
            r = int(
                rasapi32.RasDialW(
                    None,
                    pbk if pbk else None,
                    ctypes.byref(dp),
                    0,
                    None,
                    ctypes.byref(hconn),
                )
            )
            h_val = int(hconn.value or 0)
            with lock:
                result_holder["ret"] = r
                result_holder["hrasconn"] = h_val
                result_holder["done"] = True
            # MSDN requirement: hang up partial handle on error or post-timeout completion.
            if h_val and (r != ERROR_SUCCESS or cancelled.is_set()):
                rasapi32.RasHangUpW(ctypes.c_void_p(h_val))
                time.sleep(0.4)
        finally:
            _zero_struct(dp)

    t = threading.Thread(target=_worker, daemon=True, name="RasDialWorker")
    t.start()
    t.join(timeout=timeout_sec)

    with lock:
        if not result_holder["done"]:
            cancelled.set()
            return -1, f"拨号超时（超过 {int(timeout_sec)} 秒）", 0
        code = int(result_holder["ret"])
        h_val = int(result_holder["hrasconn"])
    if code == ERROR_SUCCESS:
        return ERROR_SUCCESS, "连接成功", h_val
    return code, get_ras_error_text(code), 0


# ---------------------------------------------------------------------------
# Ethernet Adapter & Bound Connectivity Probe
# ---------------------------------------------------------------------------
def list_ethernet_adapters() -> List[EthernetAdapterInfo]:
    table_ptr = ctypes.c_void_p()
    ret = iphlpapi.GetIfTable2(ctypes.byref(table_ptr))
    if ret != ERROR_SUCCESS or not table_ptr.value:
        return []

    adapters: List[EthernetAdapterInfo] = []
    try:
        num = ctypes.cast(table_ptr, ctypes.POINTER(wintypes.ULONG)).contents.value
        base = table_ptr.value + 8
        row_size = ctypes.sizeof(MIB_IF_ROW2)
        for i in range(num):
            row = MIB_IF_ROW2.from_address(base + i * row_size)
            flags = int(row.InterfaceAndOperStatusFlags)
            if row.Type == IF_TYPE_ETHERNET_CSMACD and (flags & MIB_IF_FLAG_HARDWARE) and not (flags & MIB_IF_FLAG_FILTER):
                speed_bps = int(row.TransmitLinkSpeed or row.ReceiveLinkSpeed or 0)
                speed_mbps = 0 if speed_bps >= 10**15 else speed_bps // 1_000_000
                adapters.append(
                    EthernetAdapterInfo(
                        alias=row.Alias,
                        description=row.Description,
                        index=int(row.InterfaceIndex),
                        admin_status=int(row.AdminStatus),
                        oper_status=int(row.OperStatus),
                        media_connect_state=int(row.MediaConnectState),
                        link_speed_mbps=speed_mbps,
                    )
                )
    finally:
        iphlpapi.FreeMibTable(table_ptr)
    adapters.sort(key=lambda a: a.alias)
    return adapters


def get_adapter_status(alias: str) -> Optional[EthernetAdapterInfo]:
    if not alias:
        return None
    for adapter in list_ethernet_adapters():
        if adapter.alias == alias:
            return adapter
    return None


def get_interface_info_by_luid(luid: int) -> Optional[Tuple[int, int]]:
    """Return (InterfaceIndex, OperStatus) for an interface matching NET_LUID."""
    if not luid:
        return None
    table_ptr = ctypes.c_void_p()
    ret = iphlpapi.GetIfTable2(ctypes.byref(table_ptr))
    if ret != ERROR_SUCCESS or not table_ptr.value:
        return None
    try:
        num = ctypes.cast(table_ptr, ctypes.POINTER(wintypes.ULONG)).contents.value
        base = table_ptr.value + 8
        row_size = ctypes.sizeof(MIB_IF_ROW2)
        for i in range(num):
            row = MIB_IF_ROW2.from_address(base + i * row_size)
            if int(row.InterfaceLuid) == int(luid):
                return int(row.InterfaceIndex), int(row.OperStatus)
    finally:
        iphlpapi.FreeMibTable(table_ptr)
    return None


def probe_pppoe_connectivity(
    local_ip: str,
    iface_index: int = 0,
    targets: Tuple[Tuple[str, int], ...] = DEFAULT_PROBE_TARGETS,
    timeout_sec: float = 0.6,
) -> Tuple[bool, str, float]:
    """Non-blocking TCP handshake probe strictly pinned to PPPoE IP & IP_UNICAST_IF."""
    if not local_ip:
        return False, "missing ip", 0.0
    t0 = time.perf_counter()
    socks: List[Tuple[socket.socket, str]] = []
    try:
        for host, port in targets:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setblocking(False)
                if iface_index:
                    s.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", iface_index))
                s.bind((local_ip, 0))
                err = s.connect_ex((host, port))
                if err == 0:
                    return True, f"{host}:{port}", (time.perf_counter() - t0) * 1000.0
                if err in (errno.EWOULDBLOCK, errno.EINPROGRESS, 10035, 10036):
                    socks.append((s, f"{host}:{port}"))
                else:
                    s.close()
            except OSError:
                try:
                    s.close()
                except Exception:
                    pass

        if not socks:
            return False, "interface bind failed", (time.perf_counter() - t0) * 1000.0

        deadline = t0 + max(0.2, timeout_sec)
        pending = list(socks)
        while pending:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            rlist = [item[0] for item in pending]
            try:
                _, writable, exceptional = select.select([], rlist, rlist, rem)
            except OSError:
                break
            done = set(writable) | set(exceptional)
            next_pending = []
            for s, label in pending:
                if s in done:
                    try:
                        so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    except OSError:
                        so_err = -1
                    if so_err in (0, 10061):  # connected or RST (host reachable)
                        return True, label, (time.perf_counter() - t0) * 1000.0
                else:
                    next_pending.append((s, label))
            pending = next_pending

        return False, "timeout", (time.perf_counter() - t0) * 1000.0
    finally:
        for s, _ in socks:
            try:
                s.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Event-Driven Watchers
# ---------------------------------------------------------------------------
def _parse_event_xml_disconnect(xml_text: str) -> Tuple[Optional[str], Optional[float]]:
    """Parse NetworkProfile Event 10001 XML -> (network_name, unix_timestamp_utc)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None, None
    ns = root.tag.split("}", 1)[0] + "}" if root.tag.startswith("{") else ""
    tc = root.find(f".//{ns}TimeCreated")
    ts: Optional[float] = None
    if tc is not None:
        raw_time = tc.attrib.get("SystemTime", "")
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?Z?$", raw_time)
        if m:
            base_str = m.group(1)
            frac = float(m.group(2)) if m.group(2) else 0.0
            dt = datetime.strptime(base_str, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            ts = dt.timestamp() + frac
    name: Optional[str] = None
    for data in root.findall(f".//{ns}EventData/{ns}Data"):
        if data.attrib.get("Name") == "Name" and data.text:
            name = data.text.strip()
            break
    return name, ts


class RasConnectionWatcher:
    """Kernel event-driven watcher via RasConnectionNotificationW."""

    def __init__(self, on_change) -> None:
        self._on_change = on_change
        self._stop_event = None
        self._ras_event = None
        self._thread: Optional[threading.Thread] = None
        self.active = False

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self.active
        stop_ev = kernel32.CreateEventW(None, True, False, None)
        ras_ev = kernel32.CreateEventW(None, False, False, None)
        if not stop_ev or not ras_ev:
            if stop_ev:
                kernel32.CloseHandle(stop_ev)
            if ras_ev:
                kernel32.CloseHandle(ras_ev)
            return False

        ret = int(
            rasapi32.RasConnectionNotificationW(
                INVALID_HANDLE_VALUE,
                ras_ev,
                wintypes.DWORD(RASCN_Connection | RASCN_Disconnection),
            )
        )
        if ret != ERROR_SUCCESS:
            kernel32.CloseHandle(stop_ev)
            kernel32.CloseHandle(ras_ev)
            return False

        self._stop_event = stop_ev
        self._ras_event = ras_ev
        self.active = True
        self._thread = threading.Thread(target=self._wait_loop, daemon=True, name="RasNotifyWatcher")
        self._thread.start()
        return True

    def _wait_loop(self) -> None:
        arr = (ctypes.c_void_p * 2)(self._stop_event, self._ras_event)
        while self.active:
            rc = kernel32.WaitForMultipleObjects(2, arr, False, 0xFFFFFFFF)
            if rc == 0:
                break
            if rc == 1:
                try:
                    self._on_change()
                except Exception:
                    pass
            else:
                break

    def stop(self) -> None:
        self.active = False
        if self._stop_event:
            kernel32.SetEvent(self._stop_event)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        if self._stop_event:
            kernel32.CloseHandle(self._stop_event)
            self._stop_event = None
        if self._ras_event:
            kernel32.CloseHandle(self._ras_event)
            self._ras_event = None


class NetworkProfileDisconnectWatcher:
    """Subscribes to Microsoft-Windows-NetworkProfile/Operational Event 10001."""

    def __init__(self, on_disconnect) -> None:
        self._on_disconnect = on_disconnect
        self._stop_event = None
        self._evt_handle = None
        self._sub = None
        self._thread: Optional[threading.Thread] = None
        self.active = False

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self.active
        try:
            import win32event
            import win32evtlog

            stop_ev = win32event.CreateEvent(None, True, False, None)
            evt_ev = win32event.CreateEvent(None, False, False, None)
            sub = win32evtlog.EvtSubscribe(
                "Microsoft-Windows-NetworkProfile/Operational",
                win32evtlog.EvtSubscribeToFutureEvents,
                SignalEvent=evt_ev,
                Query="*[System[(EventID=10001)]]",
            )
            self._stop_event = stop_ev
            self._evt_handle = evt_ev
            self._sub = sub
            self.active = True
            self._thread = threading.Thread(target=self._wait_loop, daemon=True, name="NetProfileWatcher")
            self._thread.start()
            return True
        except Exception:
            self.stop()
            return False

    def _wait_loop(self) -> None:
        import win32event
        import win32evtlog

        handles = [self._stop_event, self._evt_handle]
        while self.active:
            rc = win32event.WaitForMultipleObjects(handles, False, win32event.INFINITE)
            if rc == win32event.WAIT_OBJECT_0:
                break
            if rc == win32event.WAIT_OBJECT_0 + 1:
                try:
                    while self.active:
                        evts = win32evtlog.EvtNext(self._sub, 16, 0)
                        if not evts:
                            break
                        for e in evts:
                            xml_text = win32evtlog.EvtRender(e, win32evtlog.EvtRenderEventXml)
                            name, ts = _parse_event_xml_disconnect(xml_text)
                            if name:
                                self._on_disconnect(name, ts or time.time())
                except Exception:
                    pass
            else:
                break

    def stop(self) -> None:
        self.active = False
        if self._stop_event is not None:
            try:
                import win32event

                win32event.SetEvent(self._stop_event)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        if self._sub is not None:
            try:
                self._sub.Close()
            except Exception:
                pass
            self._sub = None
        for h_attr in ("_evt_handle", "_stop_event"):
            h = getattr(self, h_attr)
            if h is not None:
                try:
                    h.Close()
                except Exception:
                    pass
                setattr(self, h_attr, None)


# ---------------------------------------------------------------------------
# Privilege & System Helpers
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def _decode_cmd_output(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", locale.getpreferredencoding(False) or "mbcs", "gbk"):
        try:
            return raw.decode(enc).strip()
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace").strip()


def enable_adapter(alias: str) -> Tuple[bool, str]:
    if not alias:
        return False, "未指定网卡名称"
    if not is_admin():
        return False, "需要管理员权限才能启用网卡，请点击“以管理员重启”。"

    err_msg = ""
    try:
        proc = subprocess.run(
            ["netsh", "interface", "set", "interface", f"name={alias}", "admin=enabled"],
            capture_output=True,
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, f"已向系统发送启用网卡命令：{alias}"
        err_msg = _decode_cmd_output(proc.stderr or proc.stdout)
    except Exception as exc:
        err_msg = str(exc)

    try:
        env = os.environ.copy()
        env["TARGET_NIC_ALIAS"] = alias
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Enable-NetAdapter -Name $env:TARGET_NIC_ALIAS -Confirm:$false -ErrorAction Stop",
            ],
            capture_output=True,
            timeout=20,
            env=env,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, f"已通过 PowerShell 启用网卡：{alias}"
        return False, _decode_cmd_output(proc.stderr or proc.stdout) or err_msg or "启用网卡失败"
    except Exception as exc:
        return False, f"启用网卡失败：{exc}"


def enable_adapter_elevated(alias: str) -> Tuple[bool, str]:
    if not alias:
        return False, "未指定网卡名称"
    if is_admin():
        return enable_adapter(alias)
    escaped = alias.replace("'", "''")
    params = f"-NoProfile -NonInteractive -WindowStyle Hidden -Command \"Enable-NetAdapter -Name '{escaped}' -Confirm:$false\""
    rc = shell32.ShellExecuteW(None, "runas", "powershell.exe", params, None, 0)
    if rc > 32:
        return True, "已请求管理员权限启用网卡，请留意 UAC 弹窗。"
    return False, "未能拉起管理员授权（可能被取消）。"


def restart_script_as_admin(script_path: str, extra_args: Optional[List[str]] = None) -> bool:
    if getattr(sys, "frozen", False):
        launcher = os.path.abspath(sys.executable)
        args = ["--wait-mutex"]
        work_dir = os.path.dirname(launcher)
    else:
        exe = sys.executable
        pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
        launcher = pyw if os.path.exists(pyw) else exe
        args = [f'"{os.path.abspath(script_path)}"', "--wait-mutex"]
        work_dir = os.path.dirname(os.path.abspath(script_path))
    if extra_args:
        args.extend(extra_args)
    rc = shell32.ShellExecuteW(None, "runas", launcher, " ".join(args), work_dir, 1)
    return rc > 32


def open_dialup_dialog(entry_name: str) -> None:
    if entry_name:
        try:
            subprocess.Popen(["rasphone.exe", "-d", entry_name])
        except Exception:
            pass


def open_network_connections() -> None:
    try:
        subprocess.Popen(["control.exe", "ncpa.cpl"])
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Apex Legends Discovery, Launch & Shortcut Helpers
# ---------------------------------------------------------------------------
def _read_url_shortcut_fields(path: str) -> dict:
    data = {}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if "=" in line:
                    k, v = line.split("=", 1)
                    data[k.strip().lower()] = v.strip()
    except OSError:
        pass
    return data


def _find_steam_path() -> str:
    for root, subkey, value_name in (
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
    ):
        try:
            with winreg.OpenKey(root, subkey) as key:
                val, _ = winreg.QueryValueEx(key, value_name)
                if val and os.path.isdir(val):
                    return os.path.normpath(val)
        except OSError:
            continue
    return ""


def _steam_has_apex(steam_path: str) -> bool:
    if not steam_path:
        return False
    vdf_path = os.path.join(steam_path, "steamapps", "libraryfolders.vdf")
    if os.path.exists(vdf_path):
        try:
            with open(vdf_path, "r", encoding="utf-8", errors="ignore") as fh:
                if f'"{APEX_STEAM_APPID}"' in fh.read():
                    return True
        except OSError:
            pass
    return os.path.exists(os.path.join(steam_path, "steamapps", f"appmanifest_{APEX_STEAM_APPID}.acf"))


def detect_apex_launch_target() -> Tuple[str, str]:
    target = ""
    icon_path = ""

    candidates = []
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        candidates.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Steam\Apex Legends.url"))
    userprofile = os.environ.get("USERPROFILE", "")
    if userprofile:
        candidates.append(os.path.join(userprofile, "Desktop", "Apex Legends.url"))

    for path in candidates:
        if os.path.exists(path):
            fields = _read_url_shortcut_fields(path)
            if fields.get("url"):
                target = fields["url"]
            if fields.get("iconfile") and os.path.exists(fields["iconfile"]):
                icon_path = fields["iconfile"]
            if target:
                break

    steam_path = _find_steam_path()
    if not target and _steam_has_apex(steam_path):
        target = f"steam://rungameid/{APEX_STEAM_APPID}"

    if not icon_path:
        for root, subkey in (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ):
            try:
                with winreg.OpenKey(root, subkey) as base:
                    i = 0
                    while True:
                        try:
                            name = winreg.EnumKey(base, i)
                        except OSError:
                            break
                        i += 1
                        try:
                            with winreg.OpenKey(base, name) as item:
                                disp, _ = winreg.QueryValueEx(item, "DisplayName")
                                if "apex legends" in str(disp).lower():
                                    try:
                                        d_icon, _ = winreg.QueryValueEx(item, "DisplayIcon")
                                        d_icon_clean = str(d_icon).split(",")[0].strip().strip('"')
                                        if d_icon_clean and os.path.exists(d_icon_clean):
                                            icon_path = d_icon_clean
                                    except OSError:
                                        pass
                                    if not target:
                                        try:
                                            loc, _ = winreg.QueryValueEx(item, "InstallLocation")
                                            for exe_name in (
                                                "r5apex_dx12.exe",
                                                "r5apex.exe",
                                                "EAAntiCheat.GameServiceLauncher.exe",
                                            ):
                                                cand_exe = os.path.join(str(loc), exe_name)
                                                if os.path.exists(cand_exe):
                                                    target = cand_exe
                                                    if not icon_path:
                                                        icon_path = cand_exe
                                                    break
                                        except OSError:
                                            pass
                        except OSError:
                            continue
            except OSError:
                continue

    return target, icon_path


def launch_game_target(target: str) -> Tuple[bool, str]:
    target = (target or "").strip()
    if not target:
        return False, "未配置 Apex 启动目标，请点击“自动检测”或手动选择游戏程序。"

    is_url = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", target))
    if not is_url and not os.path.exists(target):
        return False, f"找不到启动目标文件：{target}"

    try:
        if is_url:
            if is_admin():
                subprocess.Popen(["explorer.exe", target])
            else:
                os.startfile(target)
        else:
            work_dir = os.path.dirname(target) or None
            if is_admin():
                subprocess.Popen(["explorer.exe", target], cwd=work_dir)
            else:
                subprocess.Popen([target], cwd=work_dir)
        return True, f"已发起启动：{target}"
    except Exception as exc:
        return False, f"启动失败：{exc}"


def create_apex_shortcut(shortcut_path: str, script_path: str, icon_path: str = "") -> Tuple[bool, str]:
    if getattr(sys, "frozen", False):
        launcher = os.path.abspath(sys.executable)
        work_dir = os.path.dirname(launcher)
        arguments = "--launch-apex"
        if not icon_path:
            icon_path = launcher
    else:
        exe = sys.executable
        pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
        launcher = pyw if os.path.exists(pyw) else exe
        work_dir = os.path.dirname(os.path.abspath(script_path))
        arguments = f'"{os.path.abspath(script_path)}" --launch-apex'

    env = os.environ.copy()
    env["SC_PATH"] = shortcut_path
    env["SC_TARGET"] = launcher
    env["SC_ARGS"] = arguments
    env["SC_WORKDIR"] = work_dir
    env["SC_ICON"] = icon_path if (icon_path and os.path.exists(icon_path)) else ""
    env["SC_DESC"] = "启动 Apex Legends 并自动守护校园网宽带重连"

    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut($env:SC_PATH); "
        "$sc.TargetPath = $env:SC_TARGET; "
        "$sc.Arguments = $env:SC_ARGS; "
        "$sc.WorkingDirectory = $env:SC_WORKDIR; "
        "$sc.Description = $env:SC_DESC; "
        "if ($env:SC_ICON) { $sc.IconLocation = $env:SC_ICON + ',0' }; "
        "$sc.Save()"
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            timeout=15,
            env=env,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0 and os.path.exists(shortcut_path):
            return True, f"已创建快捷方式：{shortcut_path}"
        return False, _decode_cmd_output(proc.stderr or proc.stdout) or "创建快捷方式失败"
    except Exception as exc:
        return False, f"创建快捷方式失败：{exc}"
