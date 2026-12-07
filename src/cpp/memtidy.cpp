// memtidy - Windows 内存工作集 / 缓存 / 页面链表清理工具（C++ 版）
// 单文件、原生 Win32 API、零第三方依赖。
// 编译(MSVC):    cl /EHsc /std:c++17 /utf-8 /O2 memtidy.cpp /link psapi.lib advapi32.lib
// 编译(MinGW):   g++ -std=c++17 -O2 memtidy.cpp -lpsapi -ladvapi32 -o memtidy.exe
// 编译(clang++): clang++ -std=c++17 -O2 -static memtidy.cpp -lpsapi -ladvapi32 -o memtidy.exe
//                （-static 避免依赖 clang64 的 libc++.dll，单文件可直接运行）
#include <windows.h>
#include <psapi.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")

// NTSTATUS 判定：32 位有符号 LONG，最高位为 0 即成功（wdm.h 的 NT_SUCCESS 宏未随用户态 SDK 分发）
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

// WinNT 未公开该结构，按官方布局自述（MinWorkingSet/MaxWorkingSet 设为 SIZE_MAX 触发清空）
typedef struct _SYSTEM_FILECACHE_INFORMATION {
    SIZE_T CurrentSize, PeakSize;
    ULONG  PageFaultCount;
    SIZE_T MinimumWorkingSet, MaximumWorkingSet;
    SIZE_T CurrentSizeIncludingTransitionInPages, PeakSizeIncludingTransitionInPages;
    ULONG  TransitionRePurposeCount, Flags;
} SYSTEM_FILECACHE_INFORMATION, *PSYSTEM_FILECACHE_INFORMATION;

// NtSetSystemInformation 由 ntdll 动态导出，避免依赖未随 SDK 分发的 ntdll.lib
typedef NTSTATUS(NTAPI *PFN_NtSetSystemInformation)(ULONG, PVOID, ULONG);
static PFN_NtSetSystemInformation pNtSetSystemInformation = nullptr;

static void init_native() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) ntdll = LoadLibraryW(L"ntdll.dll");
    pNtSetSystemInformation = reinterpret_cast<PFN_NtSetSystemInformation>(
        GetProcAddress(ntdll, "NtSetSystemInformation"));
}

static bool enable_privilege(const wchar_t *name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    bool ok = false;
    do {
        LUID luid;
        if (!LookupPrivilegeValueW(nullptr, name, &luid)) break;
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(0);
        if (!AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr)) break;
        ok = (GetLastError() != ERROR_NOT_ALL_ASSIGNED);
    } while (false);
    CloseHandle(token);
    return ok;
}

static LONG memory_command(ULONG cmd) {
    if (!pNtSetSystemInformation) return (LONG)0xC0000002; // STATUS_INVALID_HANDLE 占位
    return (LONG)pNtSetSystemInformation(80 /* SystemMemoryListInformation */, &cmd, sizeof(cmd));
}

static LONG file_cache() {
    SYSTEM_FILECACHE_INFORMATION info{};
    info.MinimumWorkingSet = SIZE_MAX;
    info.MaximumWorkingSet = SIZE_MAX;
    if (!pNtSetSystemInformation) return (LONG)0xC0000002;
    return (LONG)pNtSetSystemInformation(21 /* SystemFileCacheInformation */, &info, sizeof(info));
}

struct Action { const char *code, *shortName; const wchar_t *name; const wchar_t *priv; ULONG cmd; };
static const Action ACTIONS[] = {
    {"working-set",   "W", L"清空当前进程工作集",        nullptr, 0},
    {"system-ws",     "S", L"清空系统工作集（所有进程）", L"SeProfileSingleProcessPrivilege", 2},
    {"modified-page", "M", L"清空修改页面列表",          L"SeProfileSingleProcessPrivilege", 3},
    {"standby",       "B", L"清空备用列表",              L"SeProfileSingleProcessPrivilege", 4},
    {"standby-low",   "L", L"清空优先级 0 备用列表",     L"SeProfileSingleProcessPrivilege", 5},
    {"file-cache",    "F", L"清空系统文件缓存",          L"SeIncreaseQuotaPrivilege", 0},
};
static const int NACTION = sizeof(ACTIONS) / sizeof(ACTIONS[0]);

struct Result { std::string code, status; std::wstring name; bool hasNtStatus; LONG ntstatus; std::string detail; };

static bool is_admin() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD len = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &len);
    CloseHandle(token);
    return ok && elev.TokenIsElevated;
}

static std::string narrow(const std::wstring &s) {
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], n, nullptr, nullptr);
    return out;
}
static std::string json_escape(const std::string &s) {
    std::string o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            default: o += (char)c;
        }
    }
    return o;
}

static Result run_action(const Action &a, bool admin, bool dry) {
    if (a.priv) {
        if (!admin) return {a.code, "skipped", a.name, false, 0, "需要管理员权限（右键 -> 以管理员身份运行）"};
        if (!enable_privilege(a.priv)) {
            std::string d = "无法取得 ";
            d += narrow(a.priv);
            return {a.code, "skipped", a.name, false, 0, d};
        }
    }
    if (dry) return {a.code, "dry-run", a.name, false, 0, ""};
    LONG st = 0;
    bool ok;
    if (std::strcmp(a.code, "working-set") == 0) ok = EmptyWorkingSet(GetCurrentProcess());
    else {
        st = (std::strcmp(a.code, "file-cache") == 0) ? file_cache() : memory_command(a.cmd);
        ok = NT_SUCCESS(st);
    }
    std::string detail = ok ? "成功" : (st == (LONG)0xC0000061 ? "权限不足（需管理员）" : "NTSTATUS");
    if (ok) detail = "成功";
    else {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "NTSTATUS 0x%08X", (uint32_t)st);
        detail = (st == (LONG)0xC0000061) ? "权限不足（需管理员）" : buf;
    }
    return {a.code, ok ? "ok" : "failed", a.name, true, st, detail};
}

static void print_result(const Result &r, bool json, bool first) {
    std::string name = narrow(r.name);
    if (json) {
        if (!first) std::printf(",\n");
        std::printf("{\"code\":\"%s\",\"name\":\"%s\",\"status\":\"%s\",\"ntstatus\":",
            r.code.c_str(), json_escape(name).c_str(), r.status.c_str());
        if (r.hasNtStatus) std::printf("%ld", (long)r.ntstatus); else std::printf("null");
        std::printf(",\"detail\":\"%s\"}", json_escape(r.detail).c_str());
    } else {
        std::printf("[%8s] %-14s %s", r.status.c_str(), r.code.c_str(), name.c_str());
        if (!r.detail.empty()) std::printf(" - %s", r.detail.c_str());
        std::printf("\n");
    }
}

int main(int argc, char **argv) {
    SetConsoleOutputCP(CP_UTF8);
    init_native();
    bool all = false, dry = false, yes = false, info = false, json = false;
    std::vector<std::string> acts;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-a" || a == "--action" || a == "-Action") {
            if (++i < argc) {
                std::string s = argv[i];
                for (char &c : s) if (c == ',') c = ' ';
                char buf[512]; std::snprintf(buf, sizeof(buf), "%s", s.c_str());
                char *tok = std::strtok(buf, " ");
                while (tok) { acts.push_back(tok); tok = std::strtok(nullptr, " "); }
            }
        } else if (a == "--all" || a == "-All") all = true;
        else if (a == "--dry-run" || a == "-DryRun") dry = true;
        else if (a == "--yes" || a == "-Yes") yes = true;
        else if (a == "--info" || a == "-Info") info = true;
        else if (a == "--json" || a == "-Json") json = true;
        else if (a == "-h" || a == "--help") {
            std::printf("memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]\n");
            return 0;
        }
    }

    if (info) {
        bool adm = is_admin();
        bool p1 = enable_privilege(L"SeProfileSingleProcessPrivilege");
        bool p2 = enable_privilege(L"SeIncreaseQuotaPrivilege");
        if (json) {
            std::printf("{\"platform\":\"Windows\",\"is_admin\":%s,\"privileges\":{"
                "\"SeProfileSingleProcessPrivilege\":%s,\"SeIncreaseQuotaPrivilege\":%s}}\n",
                adm ? "true" : "false", p1 ? "true" : "false", p2 ? "true" : "false");
        } else {
            std::printf("管理员令牌: %s\nSeProfileSingleProcessPrivilege: %s\nSeIncreaseQuotaPrivilege: %s\n",
                adm ? "是" : "否", p1 ? "已启用" : "未启用", p2 ? "已启用" : "未启用");
        }
        return 0;
    }

    std::vector<const Action*> selected;
    if (all) {
        for (const auto &a : ACTIONS) selected.push_back(&a);
    } else if (!acts.empty()) {
        for (const auto &key : acts) {
            const Action *found = nullptr;
            for (const auto &a : ACTIONS) {
                if (_stricmp(key.c_str(), a.code) == 0 || _stricmp(key.c_str(), a.shortName) == 0) { found = &a; break; }
            }
            if (!found) { std::printf("未知动作: %s\n", key.c_str()); return 2; }
            bool dup = false;
            for (auto *p : selected) if (p == found) dup = true;
            if (!dup) selected.push_back(found);
        }
    } else {
        if (json) {
            std::printf("[");
            for (int i = 0; i < NACTION; ++i) {
                if (i) std::printf(",\n");
                std::printf("{\"code\":\"%s\",\"short\":\"%s\",\"name\":\"%s\"}",
                    ACTIONS[i].code, ACTIONS[i].shortName, json_escape(narrow(ACTIONS[i].name)).c_str());
            }
            std::printf("]\n");
        } else {
            std::printf("可用动作：\n");
            for (const auto &a : ACTIONS) std::printf("  %s  %-14s %s\n", a.shortName, a.code, narrow(a.name).c_str());
            std::printf("\n用法: memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]\n");
        }
        return 0;
    }

    if (!yes && !dry) {
        std::printf("即将清理内存缓存，继续？(y/N) ");
        char ans[32] = {};
        if (!std::fgets(ans, sizeof(ans), stdin) || (ans[0] != 'y' && ans[0] != 'Y')) {
            std::printf("已取消\n");
            return 0;
        }
    }

    bool adm = is_admin();
    bool fail = false;
    if (json) std::printf("[");
    for (size_t i = 0; i < selected.size(); ++i) {
        Result r = run_action(*selected[i], adm, dry);
        if (r.status != "ok" && r.status != "dry-run") fail = true;
        print_result(r, json, i == 0);
    }
    if (json) std::printf("]\n");
    return fail ? 1 : 0;
}
