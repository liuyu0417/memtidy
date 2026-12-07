#!/usr/bin/env python3
"""memtidy - Windows 内存工作集 / 缓存 / 页面链表清理工具（单文件、零依赖）。

底层统一走 ntdll!NtSetSystemInformation：
  SystemMemoryListInformation(80) + SYSTEM_MEMORY_LIST_COMMAND:
      MemoryEmptyWorkingSets(2)            清空系统工作集（所有进程）
      MemoryFlushModifiedList(3)           清空修改页面列表
      MemoryPurgeStandbyList(4)            清空备用列表
      MemoryPurgeLowPriorityStandbyList(5) 清空优先级 0 备用列表
  SystemFileCacheInformation(21) + SYSTEM_FILECACHE_INFORMATION  清空系统文件缓存
  kernel32!EmptyWorkingSet(GetCurrentProcess())                  清空当前进程工作集

命令：
  W  working-set     清空当前进程工作集（无需管理员）
  S  system-ws       清空系统工作集
  M  modified-page   清空修改页面列表
  B  standby         清空备用列表
  L  standby-low     清空优先级 0 备用列表
  F  file-cache      清空系统文件缓存

用法：
  python memtidy.py                 # 列出动作
  python memtidy.py --info          # 环境/权限探测
  python memtidy.py W S M B L --yes # 执行指定动作
  python memtidy.py --all --yes     # 执行全部
  python memtidy.py standby --json  # JSON 输出
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import subprocess
import sys
from ctypes import wintypes
from dataclasses import asdict, dataclass

IS_WIN = os.name == "nt"

# ---------- NT 常量 ----------
STATUS_SUCCESS = 0
SystemFileCacheInformation = 21
SystemMemoryListInformation = 80

CMD_MEMORY_EMPTY_WORKING_SETS = 2
CMD_MEMORY_FLUSH_MODIFIED_LIST = 3
CMD_MEMORY_PURGE_STANDBY_LIST = 4
CMD_MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST = 5

SE_PROFILE = "SeProfileSingleProcessPrivilege"
SE_QUOTA = "SeIncreaseQuotaPrivilege"

NTSTATUS_TEXT = {
    0xC0000061: "权限不足（需 SeProfileSingleProcessPrivilege / 管理员）",
    0xC000000D: "参数无效",
    0xC00000BB: "系统不支持该操作",
}


def nt_success(status: int) -> bool:
    """NT_SUCCESS：NTSTATUS 为 32 位有符号 LONG，>= 0 即成功。"""
    return (status & 0x80000000) == 0


def ntstatus_str(status: int) -> str:
    u = status & 0xFFFFFFFF
    if u == STATUS_SUCCESS:
        return "成功"
    return NTSTATUS_TEXT.get(u, f"NTSTATUS 0x{u:08X}")


# ---------- Win32 结构 ----------
class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD),
                ("Privileges", LUID_AND_ATTRIBUTES * 1)]


class SYSTEM_FILECACHE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("CurrentSize", ctypes.c_size_t),
        ("PeakSize", ctypes.c_size_t),
        ("PageFaultCount", wintypes.ULONG),
        ("MinimumWorkingSet", ctypes.c_size_t),
        ("MaximumWorkingSet", ctypes.c_size_t),
        ("CurrentSizeIncludingTransitionInPages", ctypes.c_size_t),
        ("PeakSizeIncludingTransitionInPages", ctypes.c_size_t),
        ("TransitionRePurposeCount", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


if IS_WIN:
    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi")  # EmptyWorkingSet 实际导出自 psapi.dll

    # 关键：GetCurrentProcess 返回伪句柄 -1，64 位下必须按指针宽度声明，否则 OpenProcessToken 拿到截断值而失败
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    advapi32.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    ntdll.NtSetSystemInformation.argtypes = [wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG]
    ntdll.NtSetSystemInformation.restype = wintypes.LONG
    psapi.EmptyWorkingSet.argtypes = [ctypes.c_void_p]
    psapi.EmptyWorkingSet.restype = wintypes.BOOL
else:
    ntdll = kernel32 = advapi32 = psapi = None


# ---------- 权限 ----------
def is_admin() -> bool:
    if not IS_WIN:
        return False
    try:
        return subprocess.run(
            ["net", "session"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=0x08000000,
        ).returncode == 0
    except Exception:
        return False


def enable_privilege(name: str) -> bool:
    if not IS_WIN:
        return False
    try:
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x28, ctypes.byref(token)):
            return False
        ctypes.set_last_error(0)
        luid = LUID()
        ok = bool(advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)))
        if ok:
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = 0x00000002  # SE_PRIVILEGE_ENABLED
            ok = bool(advapi32.AdjustTokenPrivileges(
                token, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None))
            ok = ok and ctypes.get_last_error() == 0  # ERROR_NOT_ALL_ASSIGNED 检查
        kernel32.CloseHandle(token)
        return ok
    except Exception:
        return False


# ---------- 底层调用 ----------
def nt_set_memory_command(command: int) -> int:
    value = ctypes.c_ulong(command)
    return ntdll.NtSetSystemInformation(
        SystemMemoryListInformation, ctypes.byref(value), ctypes.sizeof(value))


def nt_set_file_cache() -> int:
    size_t_max = ctypes.c_size_t(-1).value  # 无符号最大值，等价于 -1
    info = SYSTEM_FILECACHE_INFORMATION()
    info.MinimumWorkingSet = size_t_max
    info.MaximumWorkingSet = size_t_max
    return ntdll.NtSetSystemInformation(
        SystemFileCacheInformation, ctypes.byref(info), ctypes.sizeof(info))


def empty_current_working_set() -> int:
    ok = psapi.EmptyWorkingSet(kernel32.GetCurrentProcess())
    return STATUS_SUCCESS if ok else kernel32.GetLastError()


# ---------- 动作表 ----------
@dataclass(frozen=True)
class Action:
    code: str
    short: str
    name: str
    privilege: str | None

    def run(self) -> int:
        if self.code == "working-set":
            return empty_current_working_set()
        if self.code == "file-cache":
            return nt_set_file_cache()
        return nt_set_memory_command({
            "system-ws": CMD_MEMORY_EMPTY_WORKING_SETS,
            "modified-page": CMD_MEMORY_FLUSH_MODIFIED_LIST,
            "standby": CMD_MEMORY_PURGE_STANDBY_LIST,
            "standby-low": CMD_MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST,
        }[self.code])


ACTIONS = (
    Action("working-set", "W", "清空当前进程工作集", None),
    Action("system-ws", "S", "清空系统工作集（所有进程）", SE_PROFILE),
    Action("modified-page", "M", "清空修改页面列表", SE_PROFILE),
    Action("standby", "B", "清空备用列表", SE_PROFILE),
    Action("standby-low", "L", "清空优先级 0 备用列表", SE_PROFILE),
    Action("file-cache", "F", "清空系统文件缓存", SE_QUOTA),
)

CODE_MAP = {}
for _a in ACTIONS:
    CODE_MAP[_a.code] = _a
    CODE_MAP[_a.short.lower()] = _a


@dataclass
class Result:
    code: str
    name: str
    status: str
    ntstatus: int | None = None
    detail: str = ""


def run_action(action: Action, dry_run: bool, admin: bool) -> Result:
    if action.privilege:
        if not admin:
            return Result(action.code, action.name, "skipped",
                          detail="需要管理员权限（右键 -> 以管理员身份运行）")
        if not enable_privilege(action.privilege):
            return Result(action.code, action.name, "skipped",
                          detail=f"无法取得 {action.privilege}")
    if dry_run:
        return Result(action.code, action.name, "dry-run")
    try:
        status = action.run()
    except Exception as exc:
        return Result(action.code, action.name, "error", detail=str(exc))
    ok = nt_success(status) if action.code != "working-set" else status == STATUS_SUCCESS
    return Result(action.code, action.name, "ok" if ok else "failed",
                  status, ntstatus_str(status))


def environment() -> dict:
    return {
        "platform": platform.platform(),
        "is_windows": IS_WIN,
        "is_admin": is_admin(),
        "privileges": {p: enable_privilege(p) for p in (SE_PROFILE, SE_QUOTA)},
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="memtidy",
        description="Windows 内存工作集 / 缓存 / 页面链表清理工具",
        epilog="示例：memtidy --all --yes   /   memtidy B L --json")
    p.add_argument("actions", nargs="*", help="动作代码或简写：W S M B L F")
    p.add_argument("--all", action="store_true", help="执行全部动作")
    p.add_argument("--dry-run", action="store_true", help="只探测权限，不真正清理")
    p.add_argument("--json", action="store_true", help="JSON 输出")
    p.add_argument("--yes", action="store_true", help="跳过交互确认")
    p.add_argument("--info", action="store_true", help="仅输出环境信息")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.info:
        info = environment()
        print(json.dumps(info, ensure_ascii=False, indent=2) if args.json else
              "\n".join([
                  f"系统: {info['platform']}",
                  f"管理员令牌: {'是' if info['is_admin'] else '否'}",
              ] + [f"{k}: {'已启用' if v else '未启用'}"
                   for k, v in info["privileges"].items()]))
        return 0

    if args.all:
        selected = list(ACTIONS)
    elif args.actions:
        selected, unknown = [], [a for a in args.actions if a.lower() not in CODE_MAP]
        if unknown:
            print(f"未知动作: {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = list(dict.fromkeys(CODE_MAP[a.lower()] for a in args.actions))
    else:
        if args.json:
            print(json.dumps([asdict(a) for a in ACTIONS], ensure_ascii=False, indent=2))
        else:
            print("可用动作：")
            for a in ACTIONS:
                print(f"  {a.short}  {a.code:<14} {a.name}")
            print("\n用法：memtidy <动作...> [--all] [--dry-run] [--json] [--yes] [--info]")
        return 0

    if not args.yes and not args.dry_run and sys.stdin.isatty():
        if input("即将清理内存缓存，继续？(y/N): ").strip().lower() not in {"y", "yes"}:
            print("已取消")
            return 1

    admin = is_admin()
    results = [run_action(a, args.dry_run, admin) for a in selected]
    if args.json:
        print(json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2))
    else:
        for r in results:
            extra = f" - {r.detail}" if r.detail else ""
            print(f"[{r.status.upper():>8}] {r.code:<14} {r.name}{extra}")
    return 0 if all(r.status in ("ok", "dry-run") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
