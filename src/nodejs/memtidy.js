#!/usr/bin/env node
/**
 * memtidy - Windows 内存工作集 / 缓存 / 页面链表清理工具（Node.js 版）
 * 底层统一调用 ntdll!NtSetSystemInformation；FFI 用 koffi（纯 JS，无需编译原生模块）。
 *
 * 安装：npm install
 * 运行：node memtidy.js --all --yes --json
 */
'use strict';

let koffi;
try {
  koffi = require('koffi');
} catch (e) {
  console.error('缺少依赖 koffi，请先运行: npm install');
  process.exit(2);
}

// ---- 绑定系统 DLL ----
const ntdll = koffi.load('ntdll.dll');
const psapi = koffi.load('psapi.dll');
const advapi32 = koffi.load('advapi32.dll');
const kernel32 = koffi.load('kernel32.dll');

const NtSetSystemInformation = ntdll.func('int NtSetSystemInformation(int, void*, uint32_t)');
const EmptyWorkingSet = psapi.func('bool EmptyWorkingSet(void*)');
const GetCurrentProcess = kernel32.func('void* GetCurrentProcess()');
const CloseHandle = kernel32.func('bool CloseHandle(void*)');
const OpenProcessToken = advapi32.func('bool OpenProcessToken(void*, uint32_t, void*)');
const LookupPrivilegeValueW = koffi.alias('LookupPrivilegeValueW', 'bool');
const _LookupPrivilegeValueW = advapi32.func('bool LookupPrivilegeValueW(const char16_t*, const char16_t*, void*)');
const AdjustTokenPrivileges = advapi32.func('bool AdjustTokenPrivileges(void*, bool, void*, uint32_t, void*, void*)');
const GetLastErrorFn = kernel32.func('uint32_t GetLastError()');

const SystemFileCacheInformation = 21;
const SystemMemoryListInformation = 80;
const SE_PRIVILEGE_ENABLED = 0x00000002;
const ERROR_NOT_ALL_ASSIGNED = 1300;

const ntSuccess = s => (s & 0x80000000) === 0;

function enablePrivilege(name) {
  const hProc = GetCurrentProcess();
  const tokenBuf = Buffer.alloc(8);
  if (!OpenProcessToken(hProc, 0x20 | 0x08, tokenBuf)) return false;
  const token = tokenBuf.readBigUInt64LE(0);
  try {
    const luidBuf = Buffer.alloc(8);
    const nameW = Buffer.from(name + '\0', 'utf16le');
    if (!_LookupPrivilegeValueW(null, nameW, luidBuf)) return false;
    // TOKEN_PRIVILEGES: PrivilegeCount(uint32) + LUID(8) + Attributes(uint32) = 16 字节，4 字节对齐
    // 注意 LUID 紧跟 count，中间没有 padding；错误的 padding 会导致 ERROR_NOT_ALL_ASSIGNED(1300)
    const tp = Buffer.alloc(16);
    tp.writeUInt32LE(1, 0);
    luidBuf.copy(tp, 4);
    tp.writeUInt32LE(SE_PRIVILEGE_ENABLED, 12);
    GetLastErrorFn(); // clear
    const ok = AdjustTokenPrivileges(token, false, tp, tp.length, null, null);
    return ok && GetLastErrorFn() !== ERROR_NOT_ALL_ASSIGNED;
  } finally {
    CloseHandle(token);
  }
}

function memoryCommand(cmd) {
  const buf = Buffer.alloc(4);
  buf.writeInt32LE(cmd, 0);
  return NtSetSystemInformation(SystemMemoryListInformation, buf, 4) >>> 0;
}

function fileCache() {
  // SYSTEM_FILECACHE_INFORMATION: 64 字节，偏移 24/32 是 Minimum/MaximumWorkingSet (SIZE_T)
  const info = Buffer.alloc(64);
  const max = 0xFFFFFFFFFFFFFFFFn;
  info.writeBigUInt64LE(max, 24);
  info.writeBigUInt64LE(max, 32);
  return NtSetSystemInformation(SystemFileCacheInformation, info, info.length) >>> 0;
}

const ACTIONS = [
  { code: 'working-set', short: 'W', name: '清空当前进程工作集', priv: null, cmd: 0 },
  { code: 'system-ws', short: 'S', name: '清空系统工作集（所有进程）', priv: 'SeProfileSingleProcessPrivilege', cmd: 2 },
  { code: 'modified-page', short: 'M', name: '清空修改页面列表', priv: 'SeProfileSingleProcessPrivilege', cmd: 3 },
  { code: 'standby', short: 'B', name: '清空备用列表', priv: 'SeProfileSingleProcessPrivilege', cmd: 4 },
  { code: 'standby-low', short: 'L', name: '清空优先级 0 备用列表', priv: 'SeProfileSingleProcessPrivilege', cmd: 5 },
  { code: 'file-cache', short: 'F', name: '清空系统文件缓存', priv: 'SeIncreaseQuotaPrivilege', cmd: 0 },
];

function isAdmin() {
  const h = GetCurrentProcess();
  const tokBuf = Buffer.alloc(8);
  if (!OpenProcessToken(h, 0x08, tokBuf)) return false;
  const token = tokBuf.readBigUInt64LE(0);
  try {
    const elev = Buffer.alloc(4);
    const ret = Buffer.alloc(4);
    // TokenElevation=20
    const ok = AdvGetTokenInformation(token, 20, elev, 4, ret);
    return ok && elev.readUInt32LE(0) !== 0;
  } finally {
    CloseHandle(token);
  }
}
const AdvGetTokenInformation = advapi32.func('bool GetTokenInformation(void*, int, void*, uint32_t, void*)');

function runAction(a, admin, dry) {
  if (a.priv) {
    if (!admin) return { code: a.code, name: a.name, status: 'skipped', ntstatus: null, detail: '需要管理员权限（右键 -> 以管理员身份运行）' };
    if (!enablePrivilege(a.priv)) return { code: a.code, name: a.name, status: 'skipped', ntstatus: null, detail: `无法取得 ${a.priv}` };
  }
  if (dry) return { code: a.code, name: a.name, status: 'dry-run', ntstatus: null, detail: '' };
  let status = 0, ok;
  if (a.code === 'working-set') {
    ok = !!EmptyWorkingSet(GetCurrentProcess());
  } else if (a.code === 'file-cache') {
    status = fileCache();
    ok = ntSuccess(status);
  } else {
    status = memoryCommand(a.cmd);
    ok = ntSuccess(status);
  }
  let detail = '成功';
  if (!ok) {
    detail = status === 0xC0000061 ? '权限不足（需管理员）' : `NTSTATUS 0x${status.toString(16).toUpperCase().padStart(8, '0')}`;
  }
  return { code: a.code, name: a.name, status: ok ? 'ok' : 'failed', ntstatus: status, detail };
}

// ---- CLI ----
const argv = process.argv.slice(2);
const opts = { all: false, dry: false, yes: false, info: false, json: false, acts: [] };
for (let i = 0; i < argv.length; i++) {
  switch (argv[i]) {
    case '-a': case '--action': case '-Action':
      if (i + 1 < argv.length) opts.acts.push(...argv[++i].split(/[\s,]+/).filter(Boolean));
      break;
    case '--all': case '-All': opts.all = true; break;
    case '--dry-run': case '-DryRun': opts.dry = true; break;
    case '--yes': case '-Yes': opts.yes = true; break;
    case '--info': case '-Info': opts.info = true; break;
    case '--json': case '-Json': opts.json = true; break;
    case '-h': case '--help':
      console.log('memtidy [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]');
      process.exit(0);
  }
}

if (opts.info) {
  const adm = isAdmin();
  const p1 = enablePrivilege('SeProfileSingleProcessPrivilege');
  const p2 = enablePrivilege('SeIncreaseQuotaPrivilege');
  if (opts.json) {
    console.log(JSON.stringify({ platform: 'Windows', is_admin: adm, privileges: {
      SeProfileSingleProcessPrivilege: p1, SeIncreaseQuotaPrivilege: p2 } }, null, 2));
  } else {
    console.log(`管理员令牌: ${adm ? '是' : '否'}`);
    console.log(`SeProfileSingleProcessPrivilege: ${p1 ? '已启用' : '未启用'}`);
    console.log(`SeIncreaseQuotaPrivilege: ${p2 ? '已启用' : '未启用'}`);
  }
  process.exit(0);
}

let selected;
if (opts.all) selected = ACTIONS;
else if (opts.acts.length) {
  const map = new Map();
  for (const a of ACTIONS) { map.set(a.code.toLowerCase(), a); map.set(a.short.toLowerCase(), a); }
  const unknown = opts.acts.filter(x => !map.has(x.toLowerCase()));
  if (unknown.length) { console.error('未知动作: ' + unknown.join(', ')); process.exit(2); }
  selected = [...new Set(opts.acts.map(x => map.get(x.toLowerCase())))];
} else {
  if (opts.json) console.log(JSON.stringify(ACTIONS, null, 2));
  else {
    console.log('可用动作：');
    for (const a of ACTIONS) console.log(`  ${a.short}  ${a.code.padEnd(14)} ${a.name}`);
    console.log('\n用法: node memtidy.js [-a W,S,M,B,L,F | --all] [--dry-run] [--json] [--yes] [--info]');
  }
  process.exit(0);
}

if (!opts.yes && !opts.dry) {
  process.stdout.write('即将清理内存缓存，继续？(y/N) ');
  const ans = require('fs').readSync(0, Buffer.alloc(16)).toString().trim();
  if (!/^(y|yes)$/i.test(ans)) { console.log('已取消'); process.exit(0); }
}

const admin = isAdmin();
const results = selected.map(a => runAction(a, admin, opts.dry));
if (opts.json) console.log(JSON.stringify(results, null, 2));
else for (const r of results) {
  console.log(`[${r.status.toUpperCase().padStart(8)}] ${r.code.padEnd(14)} ${r.name}${r.detail ? ' - ' + r.detail : ''}`);
}
process.exit(results.some(r => r.status !== 'ok' && r.status !== 'dry-run') ? 1 : 0);
