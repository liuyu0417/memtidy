#!/usr/bin/env python3
"""memstats — 读取 Windows 内存与缓存计数器（纯 ctypes，无外部依赖）。

提供 clearance 前后可对比的四个真实数字：
  total / available   物理内存总量与可用量（GlobalMemoryStatusEx）
  standby             备用列表（Standby Cache Normal Priority）
  cache               系统缓存（Cache Bytes）

计数器走 PDH（pdh.dll），首次打开约 100ms，之后每次采样 <10ms。
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass

_pdh = ctypes.WinDLL("pdh.dll")
_kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)

PDH_FMT_DOUBLE = 0x00000200
PDH_MORE_DATA = 0x800007D2
PDH_CSTATUS_VALID_DATA = 0x00000000
PDH_CSTATUS_NEW_DATA = 0x00000001


class PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [
        ("CStatus", wintypes.DWORD),
        ("doubleValue", ctypes.c_double),
    ]


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


@dataclass
class MemorySnapshot:
    total: int          # bytes
    available: int      # bytes
    standby: int        # bytes
    cache: int          # bytes

    @property
    def used(self) -> int:
        return self.total - self.available

    @property
    def used_pct(self) -> float:
        return (self.used / self.total * 100.0) if self.total else 0.0


COUNTERS = {
    "standby": r"\Memory\Standby Cache Normal Priority Bytes",
    "cache": r"\Memory\Cache Bytes",
}


class _PdhQuery:
    """一个可复用的 PDH 查询句柄；collect() 前需两次采样才有值。"""

    def __init__(self) -> None:
        self.query = wintypes.HANDLE()
        self.handles: dict[str, wintypes.HANDLE] = {}
        self.ok = False
        try:
            if _pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.query)) != 0:
                return
            for key, path in COUNTERS.items():
                h = wintypes.HANDLE()
                rc = _pdh.PdhAddEnglishCounterW(
                    self.query, path, 0, ctypes.byref(h))
                if rc != 0:
                    return
                self.handles[key] = h
            self.ok = True
        except Exception:
            self.ok = False

    def collect(self) -> dict[str, int]:
        out: dict[str, int] = {}
        if not self.ok:
            return out
        try:
            _pdh.PdhCollectQueryData(self.query)
            for key, h in self.handles.items():
                val = PDH_FMT_COUNTERVALUE()
                rc = _pdh.PdhGetFormattedCounterValue(
                    h, PDH_FMT_DOUBLE, None, ctypes.byref(val))
                if rc == 0 and val.CStatus in (
                        PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA):
                    out[key] = int(val.doubleValue)
        except Exception:
            pass
        return out

    def close(self) -> None:
        if self.query:
            try:
                _pdh.PdhCloseQuery(self.query)
            except Exception:
                pass
            self.query = wintypes.HANDLE()

    def __del__(self):
        self.close()


_query: _PdhQuery | None = None


def _global_memory() -> tuple[int, int]:
    st = MEMORYSTATUSEX()
    st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not _kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
        return 0, 0
    return st.ullTotalPhys, st.ullAvailPhys


def snapshot(warm: bool = True) -> MemorySnapshot:
    """读一次快照。warm=True 时复用已经建立的查询句柄。

    首次调用会额外做一次采样让 PDH 计数器进入有效状态，
    因此返回的数字始终是当前值，不是第一帧空值。
    """
    global _query
    if _query is None or not _query.ok:
        _query = _PdhQuery()
        if _query.ok:
            _query.collect()          # 首帧：只用来让计数器就绪
    vals = _query.collect() if (_query and _query.ok) else {}
    total, avail = _global_memory()
    return MemorySnapshot(
        total=total,
        available=avail,
        standby=vals.get("standby", 0),
        cache=vals.get("cache", 0),
    )


def fmt_bytes(n: int) -> str:
    if n <= 0:
        return "—"
    gb = n / (1024 ** 3)
    if gb >= 1:
        return f"{gb:.2f} GB"
    return f"{n / (1024 ** 2):.0f} MB"


if __name__ == "__main__":
    s1 = snapshot()
    print(f"total      {fmt_bytes(s1.total)}")
    print(f"available  {fmt_bytes(s1.available)}")
    print(f"used       {fmt_bytes(s1.used)}   ({s1.used_pct:.1f}%)")
    print(f"standby    {fmt_bytes(s1.standby)}")
    print(f"cache      {fmt_bytes(s1.cache)}")
