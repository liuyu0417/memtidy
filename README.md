# memtidy

Windows 内存 / 缓存 / 页面链表清理工具。六个动作，全部走 `ntdll!NtSetSystemInformation` 系统调用，无驱动、无服务、无后台常驻。

- **GUI**：双击 `memtidy.exe` 即可，深色 Mica 外框，六张卡片各带执行按钮 + 试运行。
- **CLI**：`memtidy.py` / `memtidy.ps1`，一条命令清一项，可脚本化、可计划任务。
- **多语言实现**：C++ / C# / Go / Node.js / Python / PowerShell，同一套语义，方便嵌进你自己的工具链。

## 为什么不是"内存优化大师"

市面上多数"内存清理"软件做的是三件事：调 `EmptyWorkingSet`（只清自己）、弹窗广告、常驻后台吃内存。memtidy 只做操作系统自己提供的六个真实动作，做完就退出，不加壳、不联网、不留驻留进程。

## 六个动作

| 短码 | 动作 | 权限 | 底层调用 |
|---|---|---|---|
| `W` | 清空当前进程工作集 | 普通用户 | `EmptyWorkingSet` |
| `S` | 清空系统工作集（所有进程） | 管理员 | `NtSetSystemInformation` / `SystemMemoryListInformation` / `MemoryEmptyWorkingSets` |
| `M` | 清空修改页面列表 | 管理员 | 同上 / `MemoryFlushModifiedList` |
| `B` | 清空备用列表 | 管理员 | 同上 / `MemoryPurgeStandbyList` |
| `L` | 清空优先级 0 备用列表 | 管理员 | 同上 / `MemoryPurgeLowPriorityStandbyList` |
| `F` | 清空系统文件缓存 | 管理员 | `NtSetSystemInformation` / `SystemFileCacheInformation` |

管理员权限通过 `SeProfileSingleProcessPrivilege`（S/M/B/L）与 `SeIncreaseQuotaPrivilege`（F）取得，运行时动态启用，不改注册表、不改组策略。

## 用法

### GUI

```
memtidy.exe
```

管理员权限：右键 → 以管理员身份运行。未提权时 S/M/B/L/F 会显示"跳过"并说明原因，不会静默失败。

点"试运行"只探权限、不实际执行，适合先确认哪些动作可用。

### 清理前后对比

界面顶部四格实时读数（可用内存 / 备用缓存 / 文件缓存 / 已用），执行前自动记基线，执行后重新采样并显示差值：

```
可用内存   3.07 GB  →  11.69 GB   ↑ 8.62 GB
备用缓存   1.63 GB  →  37 MB      ↓ 1.60 GB
文件缓存   107 MB   →  1 MB       ↓ 107 MB
已用       28.64 GB →  20.02 GB   ↓ 8.62 GB
```

数字来自 `GlobalMemoryStatusEx` 与 PDH 计数器（`\Memory\Standby Cache Normal Priority Bytes`、`\Memory\Cache Bytes`），不是估算。差值小于 32 MB 时显示"≈ 无变化"，避免噪声当成果。

### CLI

```powershell
python memtidy.py              # 列出全部动作与当前权限状态
python memtidy.py all          # 依次执行全部（需管理员）
python memtidy.py standby      # 只清备用列表
python memtidy.py S M B        # 短码批量
python memtidy.py --dry-run all
python memtidy.py --json all   # 机器可读输出
```

### 预编译二进制

`bin/memtidy-cpp-x64.exe`（478 KB，无运行时依赖）
`bin/memtidy-csharp-x64.exe`（148 KB，需 .NET 8）

## 验收

仓库内三份自检记录，都是真实执行输出，不是"应该可以"：

- `VERIFICATION-gui.txt` —— GUI 源码直接跑的界面树 + 六动作执行结果
- `VERIFICATION-exe.txt` —— 打包后 exe 的自检结果
- `VERIFICATION.txt` —— CLI 层 NTSTATUS 逐项记录

自检命令：

```powershell
memtidy.exe --selftest out.txt
python memtidy.py --json all
```

判定标准：六项 `status=ok`、`NTSTATUS 0x00000000`。

实测（32 GB 内存机器，管理员执行"全部清理"）：

```
before  available=3.07 GB  standby=1.63 GB  cache=107 MB  used=28.64 GB
after   available=11.69 GB standby=37 MB    cache=1 MB    used=20.02 GB
                          → 释放 8.62 GB
```

第二次不同负载下的记录：`available 6.36 GB → 10.74 GB`，释放 `4.39 GB`。释放量取决于清理前备用列表里堆了多少，不是固定值。

## 边界

- 清备用列表会让系统重新从磁盘读回被缓存的文件，**刚清完那几分钟磁盘 IO 会升高**。这是缓存换内存的正常代价，不是 bug。
- 不要做定时高频清理。备用列表的作用就是缓存，清得太勤只会让系统变慢。
- 无网络请求、无遥测、无自动更新。

## 许可

MIT
