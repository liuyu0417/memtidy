// memtidy - Windows 内存工作集 / 缓存 / 页面链表清理工具（C# 版）
// 单文件，零 NuGet 依赖；底层统一调用 ntdll!NtSetSystemInformation。
// 编译：dotnet build -c Release && 运行 bin/Release/net8.0/memtidy.exe
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace MemTidy;

[StructLayout(LayoutKind.Sequential)]
struct LUID { public uint LowPart; public int HighPart; }
[StructLayout(LayoutKind.Sequential)]
struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }
[StructLayout(LayoutKind.Sequential)]
struct TOKEN_PRIVILEGES {
    public uint PrivilegeCount;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 1)]
    public LUID_AND_ATTRIBUTES[] Privileges;
}
[StructLayout(LayoutKind.Sequential)]
struct SYSTEM_FILECACHE_INFORMATION {
    public UIntPtr CurrentSize, PeakSize;
    public uint PageFaultCount;
    public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
    public UIntPtr CurrentSizeIncludingTransitionInPages, PeakSizeIncludingTransitionInPages;
    public uint TransitionRePurposeCount, Flags;
}

static class Native {
    const int SystemFileCacheInformation = 21;
    const int SystemMemoryListInformation = 80;
    const int ERROR_NOT_ALL_ASSIGNED = 1300;
    const uint TOKEN_ADJUST_PRIVILEGES = 0x20, TOKEN_QUERY = 0x08;

    [DllImport("ntdll.dll")] internal static extern int NtSetSystemInformation(int cls, IntPtr buf, uint len);
    [DllImport("psapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool EmptyWorkingSet(IntPtr h);
    [DllImport("kernel32.dll")] internal static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool OpenProcessToken(IntPtr h, uint desired, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES newState,
        uint bufLen, IntPtr prev, IntPtr retLen);

    internal static bool NtSuccess(int s) => (s & unchecked((int)0x80000000)) == 0;

    internal static bool EnablePrivilege(string name) {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var token)) return false;
        try {
            if (!LookupPrivilegeValueW(null, name, out var luid)) return false;
            var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Privileges = new LUID_AND_ATTRIBUTES[1] };
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = 0x00000002; // SE_PRIVILEGE_ENABLED
            Marshal.SetLastSystemError(0);
            bool ok = AdjustTokenPrivileges(token, false, ref tp, (uint)Marshal.SizeOf<TOKEN_PRIVILEGES>(), IntPtr.Zero, IntPtr.Zero);
            return ok && Marshal.GetLastSystemError() != ERROR_NOT_ALL_ASSIGNED;
        } finally { CloseHandle(token); }
    }

    internal static int MemoryCommand(int cmd) {
        var buf = Marshal.AllocHGlobal(4);
        try { Marshal.WriteInt32(buf, cmd); return NtSetSystemInformation(SystemMemoryListInformation, buf, 4); }
        finally { Marshal.FreeHGlobal(buf); }
    }
    internal static int FileCache() {
        var info = new SYSTEM_FILECACHE_INFORMATION();
        var max = UIntPtr.MaxValue;
        info.MinimumWorkingSet = max; info.MaximumWorkingSet = max;
        int size = Marshal.SizeOf<SYSTEM_FILECACHE_INFORMATION>();
        var buf = Marshal.AllocHGlobal(size);
        try { Marshal.StructureToPtr(info, buf, false); return NtSetSystemInformation(SystemFileCacheInformation, buf, (uint)size); }
        finally { Marshal.FreeHGlobal(buf); }
    }
}

record Action(string Code, string Short, string Name, string Privilege, int Cmd);
record Result(string Code, string Name, string Status, long? NtStatus, string Detail);

static class Program {
    static readonly List<Action> ACTIONS = new() {
        new("working-set",   "W", "清空当前进程工作集",        null, 0),
        new("system-ws",     "S", "清空系统工作集（所有进程）", "SeProfileSingleProcessPrivilege", 2),
        new("modified-page", "M", "清空修改页面列表",          "SeProfileSingleProcessPrivilege", 3),
        new("standby",       "B", "清空备用列表",              "SeProfileSingleProcessPrivilege", 4),
        new("standby-low",   "L", "清空优先级 0 备用列表",     "SeProfileSingleProcessPrivilege", 5),
        new("file-cache",    "F", "清空系统文件缓存",          "SeIncreaseQuotaPrivilege", 0),
    };

    static bool IsAdmin() {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id)
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    static Result Run(Action a, bool admin, bool dryRun) {
        if (a.Privilege != null) {
            if (!admin) return new(a.Code, a.Name, "skipped", null, "需要管理员权限（右键 -> 以管理员身份运行）");
            if (!Native.EnablePrivilege(a.Privilege)) return new(a.Code, a.Name, "skipped", null, $"无法取得 {a.Privilege}");
        }
        if (dryRun) return new(a.Code, a.Name, "dry-run", null, "");
        int status;
        try {
            status = a.Code switch {
                "working-set" => Native.EmptyWorkingSet(Native.GetCurrentProcess()) ? 0 : Marshal.GetLastWin32Error(),
                "file-cache"  => Native.FileCache(),
                _             => Native.MemoryCommand(a.Cmd),
            };
        } catch (Exception e) { return new(a.Code, a.Name, "error", null, e.Message); }
        bool ok = a.Code == "working-set" ? status == 0 : Native.NtSuccess(status);
        string detail = ok ? "成功" : (((uint)status) == 0xC0000061 ? "权限不足（需管理员）" : $"NTSTATUS 0x{(uint)status:X8}");
        return new(a.Code, a.Name, ok ? "ok" : "failed", status, detail);
    }

    static string ToJson(IEnumerable<object> rows) =>
        "[" + string.Join(",\n", rows.Select(EscapeObj)) + "]";
    static string EscapeObj(object o) {
        var t = o.GetType();
        var props = t.GetProperties();
        return "{" + string.Join(",", props.Select(p => {
            var v = p.GetValue(o);
            string pn = p.Name;
            string key = pn switch {
                "NtStatus" => "ntstatus",
                _ => char.ToLowerInvariant(pn[0]) + pn.Substring(1),
            };
            key = "\"" + key + "\"";
            string val = v switch {
                null => "null",
                bool b => b ? "true" : "false",
                string s => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"",
                long or int or uint => v.ToString(),
                _ => "\"" + v.ToString().Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"",
            };
            return key + ":" + val;
        })) + "}";
    }

    static int Main(string[] args) {
        bool all = false, dry = false, yes = false, info = false, json = false;
        var acts = new List<string>();
        for (int i = 0; i < args.Length; i++) {
            switch (args[i]) {
                case "-a": case "--action": case "-Action":
                    if (i + 1 < args.Length) acts.AddRange(args[++i].Split(',', ' '));
                    break;
                case "--all": case "-All": all = true; break;
                case "--dry-run": case "-DryRun": dry = true; break;
                case "--yes": case "-Yes": yes = true; break;
                case "--info": case "-Info": info = true; break;
                case "--json": case "-Json": json = true; break;
                case "-h": case "--help":
                    Console.WriteLine("memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]");
                    return 0;
            }
        }
        if (info) {
            var adminNow = IsAdmin();
            var rows = new object[] {
                new { platform = RuntimeInformation.OSDescription, is_admin = adminNow,
                      privileges = new {
                          SeProfileSingleProcessPrivilege = Native.EnablePrivilege("SeProfileSingleProcessPrivilege"),
                          SeIncreaseQuotaPrivilege = Native.EnablePrivilege("SeIncreaseQuotaPrivilege")
                      } }
            };
            var p = rows[0].GetType().GetProperty("privileges").GetValue(rows[0]);
            if (json) {
                var pv = p.GetType().GetProperties();
                var parts = new List<string>();
                foreach (var x in pv) {
                    string vn = (bool)x.GetValue(p) ? "true" : "false";
                    parts.Add("\"" + x.Name + "\":" + vn);
                }
                string privJson = "{" + string.Join(",", parts) + "}";
                string adminJson = adminNow ? "true" : "false";
                Console.WriteLine("{\"platform\":\"" + RuntimeInformation.OSDescription + "\",\"is_admin\":" + adminJson + ",\"privileges\":" + privJson + "}");
            } else {
                Console.WriteLine($"系统: {RuntimeInformation.OSDescription}");
                Console.WriteLine($"管理员令牌: {(adminNow ? "是" : "否")}");
                foreach (var x in p.GetType().GetProperties()) Console.WriteLine($"{x.Name}: {((bool)x.GetValue(p) ? "已启用" : "未启用")}");
            }
            return 0;
        }
        List<Action> selected;
        if (all) selected = ACTIONS;
        else if (acts.Count > 0) {
            var map = new Dictionary<string, Action>(StringComparer.OrdinalIgnoreCase);
            foreach (var a in ACTIONS) { map[a.Code] = a; map[a.Short] = a; }
            var unknown = acts.Where(x => !map.ContainsKey(x)).ToList();
            if (unknown.Count > 0) { Console.Error.WriteLine("未知动作: " + string.Join(", ", unknown)); return 2; }
            selected = acts.Select(x => map[x]).Distinct().ToList();
        } else {
            if (json) Console.WriteLine(ToJson(ACTIONS.Cast<object>()));
            else {
                Console.WriteLine("可用动作：");
                foreach (var a in ACTIONS) Console.WriteLine($"  {a.Short}  {a.Code,-14} {a.Name}");
                Console.WriteLine("\n用法: memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]");
            }
            return 0;
        }
        if (!yes && !dry) {
            Console.Write("即将清理内存缓存，继续？(y/N) ");
            var c = Console.ReadLine();
            if (c is not ("y" or "Y" or "yes" or "YES")) { Console.WriteLine("已取消"); return 0; }
        }
        bool admin = IsAdmin();
        var results = selected.Select(a => Run(a, admin, dry)).ToList();
        if (json) Console.WriteLine(ToJson(results.Cast<object>()));
        else foreach (var r in results) Console.WriteLine($"[{r.Status.ToUpperInvariant(),8}] {r.Code,-14} {r.Name}{(r.Detail.Length > 0 ? " - " + r.Detail : "")}");
        return results.Any(r => r.Status is not ("ok" or "dry-run")) ? 1 : 0;
    }
}
