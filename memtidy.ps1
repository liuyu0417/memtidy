<#
.SYNOPSIS
    memtidy - Windows 内存工作集 / 缓存 / 页面链表清理工具（PowerShell 版）

.DESCRIPTION
    底层统一调用 ntdll!NtSetSystemInformation：
      SystemMemoryListInformation(80) + SYSTEM_MEMORY_LIST_COMMAND:
        2 = MemoryEmptyWorkingSets            清空系统工作集（所有进程）
        3 = MemoryFlushModifiedList           清空修改页面列表
        4 = MemoryPurgeStandbyList            清空备用列表
        5 = MemoryPurgeLowPriorityStandbyList 清空优先级 0 备用列表
      SystemFileCacheInformation(21) + SYSTEM_FILECACHE_INFORMATION  清空系统文件缓存
      psapi!EmptyWorkingSet(GetCurrentProcess())                     清空当前进程工作集

.EXAMPLE
    .\memtidy.ps1                     # 列出动作
    .\memtidy.ps1 -Info               # 环境与权限探测
    .\memtidy.ps1 -Action B,L         # 清空备用列表 + 优先级 0 备用列表
    .\memtidy.ps1 -All -Yes           # 执行全部动作
    .\memtidy.ps1 -Action standby -Json
#>
[CmdletBinding()]
param(
    [string[]]$Action,
    [switch]$All,
    [switch]$DryRun,
    [switch]$Yes,
    [switch]$Info,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---- 内联 C# P/Invoke（编译一次，零外部依赖）----
if (-not ('MemTidy.Native' -as [type])) {
Add-Type @'
using System;
using System.Runtime.InteropServices;

namespace MemTidy {
    [StructLayout(LayoutKind.Sequential)]
    public struct LUID { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)]
    public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES {
        public uint PrivilegeCount;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 1)]
        public LUID_AND_ATTRIBUTES[] Privileges;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_FILECACHE_INFORMATION {
        public UIntPtr CurrentSize, PeakSize;
        public uint PageFaultCount;
        public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
        public UIntPtr CurrentSizeIncludingTransitionInPages;
        public UIntPtr PeakSizeIncludingTransitionInPages;
        public uint TransitionRePurposeCount, Flags;
    }
    public static class Native {
        public const int SystemFileCacheInformation = 21;
        public const int SystemMemoryListInformation = 80;
        public const int ERROR_NOT_ALL_ASSIGNED = 1300;

        [DllImport("ntdll.dll")]
        public static extern int NtSetSystemInformation(int infoClass, IntPtr buffer, uint length);

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EmptyWorkingSet(IntPtr hProcess);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr h);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(IntPtr hProcess, uint desired, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
            ref TOKEN_PRIVILEGES newState, uint bufferLength, IntPtr previous, IntPtr returnLength);

        public static bool NtSuccess(int status) { return (status & unchecked((int)0x80000000)) == 0; }

        public static bool EnablePrivilege(string name) {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return false;
            try {
                LUID luid;
                if (!LookupPrivilegeValueW(null, name, out luid)) return false;
                var tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Privileges = new LUID_AND_ATTRIBUTES[1];
                tp.Privileges[0].Luid = luid;
                tp.Privileges[0].Attributes = 0x00000002;
                Marshal.SetLastSystemError(0);
                bool ok = AdjustTokenPrivileges(token, false, ref tp,
                    (uint)Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, IntPtr.Zero);
                return ok && Marshal.GetLastSystemError() != ERROR_NOT_ALL_ASSIGNED;
            } finally { CloseHandle(token); }
        }

        public static int MemoryCommand(int command) {
            IntPtr buf = Marshal.AllocHGlobal(4);
            try {
                Marshal.WriteInt32(buf, command);
                return NtSetSystemInformation(SystemMemoryListInformation, buf, 4);
            } finally { Marshal.FreeHGlobal(buf); }
        }

        public static int FileCache() {
            var info = new SYSTEM_FILECACHE_INFORMATION();
            UIntPtr max = UIntPtr.MaxValue;
            info.MinimumWorkingSet = max; info.MaximumWorkingSet = max;
            int size = Marshal.SizeOf(typeof(SYSTEM_FILECACHE_INFORMATION));
            IntPtr buf = Marshal.AllocHGlobal(size);
            try {
                Marshal.StructureToPtr(info, buf, false);
                return NtSetSystemInformation(SystemFileCacheInformation, buf, (uint)size);
            } finally { Marshal.FreeHGlobal(buf); }
        }
    }
}
'@ -Language CSharp
}

$ACTIONS = @(
    @{ code='working-set';   short='W'; name='清空当前进程工作集';        priv=$null; cmd=0 },
    @{ code='system-ws';     short='S'; name='清空系统工作集（所有进程）'; priv='SeProfileSingleProcessPrivilege'; cmd=2 },
    @{ code='modified-page'; short='M'; name='清空修改页面列表';          priv='SeProfileSingleProcessPrivilege'; cmd=3 },
    @{ code='standby';       short='B'; name='清空备用列表';              priv='SeProfileSingleProcessPrivilege'; cmd=4 },
    @{ code='standby-low';   short='L'; name='清空优先级 0 备用列表';     priv='SeProfileSingleProcessPrivilege'; cmd=5 },
    @{ code='file-cache';    short='F'; name='清空系统文件缓存';          priv='SeIncreaseQuotaPrivilege'; cmd=0 }
)

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-MemtidyAction {
    param($a, [bool]$admin)
    $result = [ordered]@{ code=$a.code; name=$a.name; status=''; ntstatus=$null; detail='' }
    if ($a.priv) {
        if (-not $admin) { $result.status='skipped'; $result.detail='需要管理员权限（右键 -> 以管理员身份运行）'; return $result }
        if (-not [MemTidy.Native]::EnablePrivilege($a.priv)) { $result.status='skipped'; $result.detail="无法取得 $($a.priv)"; return $result }
    }
    if ($DryRun) { $result.status='dry-run'; return $result }
    try {
        switch ($a.code) {
            'working-set' { $ok = [MemTidy.Native]::EmptyWorkingSet([MemTidy.Native]::GetCurrentProcess()); $status = if ($ok) {0} else {[Runtime.InteropServices.Marshal]::GetLastWin32Error()} }
            'file-cache'  { $status = [MemTidy.Native]::FileCache() }
            default       { $status = [MemTidy.Native]::MemoryCommand([int]$a.cmd) }
        }
    } catch { $result.status='error'; $result.detail=$_.Exception.Message; return $result }

    $ok = if ($a.code -eq 'working-set') { $status -eq 0 } else { [MemTidy.Native]::NtSuccess([int]$status) }
    $result.status = if ($ok) {'ok'} else {'failed'}
    $result.ntstatus = [long]$status
    if (-not $ok) {
        $u = [uint32]([long]$status -band 0xFFFFFFFFL)
        $result.detail = if ($u -eq 0xC0000061) {'权限不足（需管理员）'} else { ('NTSTATUS 0x{0:X8}' -f $u) }
    } else { $result.detail = '成功' }
    return $result
}

if ($Info) {
    # 注意：PowerShell 变量大小写不敏感，$info 会与 [switch]$Info 参数冲突，故用 $infoOut
    $adminNow = Test-IsAdmin
    $p1 = [MemTidy.Native]::EnablePrivilege('SeProfileSingleProcessPrivilege')
    $p2 = [MemTidy.Native]::EnablePrivilege('SeIncreaseQuotaPrivilege')
    $infoOut = [ordered]@{
        platform   = [Environment]::OSVersion.VersionString
        is_admin   = $adminNow
        privileges = [ordered]@{
            'SeProfileSingleProcessPrivilege' = $p1
            'SeIncreaseQuotaPrivilege'        = $p2
        }
    }
    if ($Json) { $infoOut | ConvertTo-Json -Depth 5 } else {
        Write-Host "系统: $($infoOut['platform'])"
        Write-Host "管理员令牌: $(if($adminNow){'是'}else{'否'})"
        Write-Host "SeProfileSingleProcessPrivilege: $(if($p1){'已启用'}else{'未启用'})"
        Write-Host "SeIncreaseQuotaPrivilege: $(if($p2){'已启用'}else{'未启用'})"
    }
    return
}

$selected = if ($All) {
    $ACTIONS
} elseif ($Action -and $Action.Count -gt 0) {
    $map = @{}; foreach ($a in $ACTIONS) { $map[$a.code]=$a; $map[$a.short.ToLower()]=$a }
    $unknown = @($Action | Where-Object { -not $map.ContainsKey($_) })
    if ($unknown.Count -gt 0) { Write-Error "未知动作: $($unknown -join ', ')"; return }
    @($Action | ForEach-Object { $map[$_] } | Sort-Object -Unique)
} else {
    if ($Json) { $ACTIONS | ConvertTo-Json -Depth 4 } else {
        Write-Host '可用动作：'
        foreach ($a in $ACTIONS) { Write-Host ('  {0}  {1,-14} {2}' -f $a.short,$a.code,$a.name) }
        Write-Host ''
        Write-Host '用法：.\memtidy.ps1 [-Action W,S,M,B,L,F] [-All] [-DryRun] [-Json] [-Yes] [-Info]'
    }
    return
}

if (-not $Yes -and -not $DryRun) {
    $confirm = Read-Host '即将清理内存缓存，继续？(y/N)'
    if ($confirm -notin @('y','Y','yes','YES')) { Write-Host '已取消'; return }
}

$admin = Test-IsAdmin
$results = @($selected | ForEach-Object { Invoke-MemtidyAction -a $_ -admin $admin })
if ($Json) { $results | ConvertTo-Json -Depth 5 } else {
    foreach ($r in $results) { Write-Host ('[{0,8}] {1,-14} {2}{3}' -f $r.status.ToUpper(),$r.code,$r.name,$(if($r.detail){" - $($r.detail)"}else{''})) }
}
if ($results | Where-Object { $_.status -notin @('ok','dry-run') }) { exit 1 }
