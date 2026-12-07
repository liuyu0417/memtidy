// memtidy - Windows 内存工作集 / 缓存 / 页面链表清理工具（Go 版）
// 仅用标准库 syscall，零第三方依赖。
// 编译：go build -o memtidy.exe memtidy.go
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// ---- 常量：SYSTEM_INFORMATION_CLASS ----
const (
	SystemFileCacheInformation    = 21
	SystemMemoryListInformation   = 80
	STATUS_PRIVILEGE_NOT_HELD     = uint32(0xC0000061)
	TOKEN_ADJUST_PRIVILEGES       = 0x20
	TOKEN_QUERY                   = 0x08
	SE_PRIVILEGE_ENABLED          = 0x00000002
	ERROR_NOT_ALL_ASSIGNED        = 1300
)

// ---- DLL / 过程 ----
var (
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
	psapi    = syscall.NewLazyDLL("psapi.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procNtSetSystemInformation = ntdll.NewProc("NtSetSystemInformation")
	procEmptyWorkingSet       = psapi.NewProc("EmptyWorkingSet")
	procGetCurrentProcess     = kernel32.NewProc("GetCurrentProcess")
	procCloseHandle           = kernel32.NewProc("CloseHandle")
	procOpenProcessToken      = advapi32.NewProc("OpenProcessToken")
	procLookupPrivilegeValueW = advapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges = advapi32.NewProc("AdjustTokenPrivileges")
	procGetTokenInformation   = advapi32.NewProc("GetTokenInformation")
	procSetLastError          = kernel32.NewProc("SetLastError")
)

// syscall.GetLastError() 在新版 Go 返回 error 接口，其底层是 syscall.Errno；转回 uint32。
func lastError() uint32 {
	e, _ := syscall.GetLastError().(syscall.Errno)
	return uint32(e)
}

type luid struct {
	LowPart  uint32
	HighPart int32
}

// TOKEN_PRIVILEGES 在 64 位下是 16 字节、4 字节对齐：
// PrivilegeCount(uint32) + LUID(8) + Attributes(uint32)，LUID 紧跟 count，中间无 padding。
type tokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]luidAndAttributes
}

type luidAndAttributes struct {
	Luid       luid
	Attributes uint32
}

func ntSuccess(status uint32) bool { return status&0x80000000 == 0 }

func enablePrivilege(name string) bool {
	h, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	r, _, _ := procOpenProcessToken.Call(h, TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY, uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return false
	}
	defer procCloseHandle.Call(uintptr(token))

	namePtr, _ := syscall.UTF16PtrFromString(name)
	var luidVal luid
	r, _, _ = procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&luidVal)))
	if r == 0 {
		return false
	}

	var tp tokenPrivileges
	tp.PrivilegeCount = 1
	tp.Privileges[0].Luid = luidVal
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

	// AdjustTokenPrivileges 成功但未赋值全部权限时，GetLastError=ERROR_NOT_ALL_ASSIGNED
	procSetLastError.Call(0)
	r, _, _ = procAdjustTokenPrivileges.Call(
		uintptr(token), 0, uintptr(unsafe.Pointer(&tp)),
		uintptr(unsafe.Sizeof(tp)), 0, 0)
	errno := lastError()
	return r != 0 && errno != ERROR_NOT_ALL_ASSIGNED
}

// memoryCommand: SystemMemoryListInformation(80) + 4 字节命令
func memoryCommand(cmd uint32) uint32 {
	status, _, _ := procNtSetSystemInformation.Call(
		SystemMemoryListInformation,
		uintptr(unsafe.Pointer(&cmd)), 4)
	return uint32(status)
}

// fileCache: SystemFileCacheInformation(21) + SYSTEM_FILECACHE_INFORMATION(64 字节)
// 关键：MinimumWorkingSet / MaximumWorkingSet 设为 SIZE_T 最大值触发清空
func fileCache() uint32 {
	buf := make([]byte, 64)
	max := uint64(^uintptr(0)) // SIZE_T(-1)，64 位
	binary.LittleEndian.PutUint64(buf[24:], max) // MinimumWorkingSet @ 偏移 24
	binary.LittleEndian.PutUint64(buf[32:], max) // MaximumWorkingSet @ 偏移 32
	status, _, _ := procNtSetSystemInformation.Call(
		SystemFileCacheInformation,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return uint32(status)
}

type Action struct {
	Code      string `json:"code"`
	Short     string `json:"short,omitempty"`
	Name      string `json:"name"`
	Privilege string `json:"-"`
	Cmd       uint32 `json:"-"`
}

type Result struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	NtStatus *uint64 `json:"ntstatus"`
	Detail   string `json:"detail"`
}

var ACTIONS = []Action{
	{"working-set", "W", "清空当前进程工作集", "", 0},
	{"system-ws", "S", "清空系统工作集（所有进程）", "SeProfileSingleProcessPrivilege", 2},
	{"modified-page", "M", "清空修改页面列表", "SeProfileSingleProcessPrivilege", 3},
	{"standby", "B", "清空备用列表", "SeProfileSingleProcessPrivilege", 4},
	{"standby-low", "L", "清空优先级 0 备用列表", "SeProfileSingleProcessPrivilege", 5},
	{"file-cache", "F", "清空系统文件缓存", "SeIncreaseQuotaPrivilege", 0},
}

func isAdmin() bool {
	h, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	r, _, _ := procOpenProcessToken.Call(h, TOKEN_QUERY, uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return false
	}
	defer procCloseHandle.Call(uintptr(token))
	var elev uint32
	var retLen uint32
	r, _, _ = procGetTokenInformation.Call(uintptr(token), 20 /*TokenElevation*/,
		uintptr(unsafe.Pointer(&elev)), uintptr(unsafe.Sizeof(elev)), uintptr(unsafe.Pointer(&retLen)))
	return r != 0 && elev != 0
}

func runAction(a Action, admin, dry bool) Result {
	if a.Privilege != "" {
		if !admin {
			return Result{a.Code, a.Name, "skipped", nil, "需要管理员权限（右键 -> 以管理员身份运行）"}
		}
		if !enablePrivilege(a.Privilege) {
			return Result{a.Code, a.Name, "skipped", nil, "无法取得 " + a.Privilege}
		}
	}
	if dry {
		return Result{a.Code, a.Name, "dry-run", nil, ""}
	}
	var status uint32
	var ok bool
	switch a.Code {
	case "working-set":
		h, _, _ := procGetCurrentProcess.Call()
		r, _, _ := procEmptyWorkingSet.Call(h)
		ok = r != 0
		status = 0
		if !ok {
			status = lastError()
		}
	case "file-cache":
		status = fileCache()
		ok = ntSuccess(status)
	default:
		status = memoryCommand(a.Cmd)
		ok = ntSuccess(status)
	}
	detail := "成功"
	if !ok {
		if status == STATUS_PRIVILEGE_NOT_HELD {
			detail = "权限不足（需管理员）"
		} else {
			detail = fmt.Sprintf("NTSTATUS 0x%08X", status)
		}
	}
	s := uint64(status)
	return Result{a.Code, a.Name, map[bool]string{true: "ok", false: "failed"}[ok], &s, detail}
}

func printResults(results []Result, asJSON bool) {
	if asJSON {
		b, _ := json.MarshalIndent(results, "", "  ")
		fmt.Println(string(b))
		return
	}
	for _, r := range results {
		s := "null"
		if r.NtStatus != nil {
			s = fmt.Sprintf("%d", *r.NtStatus)
		}
		fmt.Printf("[%8s] %-14s %s", r.Status, r.Code, r.Name)
		if s != "null" {
			fmt.Printf(" - ntstatus=%s", s)
		}
		if r.Detail != "" {
			fmt.Printf(" - %s", r.Detail)
		}
		fmt.Println()
	}
}

func main() {
	var all, dry, yes, info, jsonOut bool
	var acts []string
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-a", "--action", "-Action":
			if i+1 < len(os.Args) {
				i++
				acts = append(acts, strings.FieldsFunc(os.Args[i], func(r rune) bool { return r == ',' || r == ' ' })...)
			}
		case "--all", "-All":
			all = true
		case "--dry-run", "-DryRun":
			dry = true
		case "--yes", "-Yes":
			yes = true
		case "--info", "-Info":
			info = true
		case "--json", "-Json":
			jsonOut = true
		case "-h", "--help":
			fmt.Println("memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]")
			return
		}
	}

	if info {
		adm := isAdmin()
		p1 := enablePrivilege("SeProfileSingleProcessPrivilege")
		p2 := enablePrivilege("SeIncreaseQuotaPrivilege")
		if jsonOut {
			b, _ := json.Marshal(map[string]interface{}{
				"platform": "Windows", "is_admin": adm,
				"privileges": map[string]bool{
					"SeProfileSingleProcessPrivilege": p1,
					"SeIncreaseQuotaPrivilege":        p2,
				},
			})
			fmt.Println(string(b))
		} else {
			fmt.Printf("管理员令牌: %s\n", yn(adm))
			fmt.Printf("SeProfileSingleProcessPrivilege: %s\n", yesNo(p1))
			fmt.Printf("SeIncreaseQuotaPrivilege: %s\n", yesNo(p2))
		}
		return
	}

	var selected []Action
	if all {
		selected = ACTIONS
	} else if len(acts) > 0 {
		for _, key := range acts {
			found := false
			for _, a := range ACTIONS {
				if strings.EqualFold(key, a.Code) || strings.EqualFold(key, a.Short) {
					dup := false
					for _, s := range selected {
						if s.Code == a.Code {
							dup = true
						}
					}
					if !dup {
						selected = append(selected, a)
					}
					found = true
					break
				}
			}
			if !found {
				fmt.Printf("未知动作: %s\n", key)
				os.Exit(2)
			}
		}
	} else {
		if jsonOut {
			b, _ := json.MarshalIndent(ACTIONS, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Println("可用动作：")
			for _, a := range ACTIONS {
				fmt.Printf("  %s  %-14s %s\n", a.Short, a.Code, a.Name)
			}
			fmt.Println("\n用法: memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]")
		}
		return
	}

	if !yes && !dry {
		fmt.Print("即将清理内存缓存，继续？(y/N) ")
		var ans string
		fmt.Scanln(&ans)
		if ans != "y" && ans != "Y" && ans != "yes" {
			fmt.Println("已取消")
			return
		}
	}

	adm := isAdmin()
	results := make([]Result, 0, len(selected))
	fail := false
	for _, a := range selected {
		r := runAction(a, adm, dry)
		results = append(results, r)
		if r.Status != "ok" && r.Status != "dry-run" {
			fail = true
		}
	}
	printResults(results, jsonOut)
	if fail {
		os.Exit(1)
	}
}

func yesNo(b bool) string {
	if b {
		return "已启用"
	}
	return "未启用"
}

func yn(b bool) string {
	if b {
		return "是"
	}
	return "否"
}
