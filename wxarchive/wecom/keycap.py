"""企业微信本地归档密钥提取模块（macOS 5.x，与个人微信一致仅用于本人本机备份）。

说明：
- 企业微信每个账号目录采用 wxSQLite3 风格 AES-128-CBC 加密，16 字节 raw_key 仅存在于
  已登录运行的客户端进程内存中。
- 首次提取时需临时关闭 SIP，由系统 ``lldb`` 只读导出客户端可写内存段到受保护临时目录，
  再调用基于 macOS ``CommonCrypto`` 的多线程校验器同时匹配本机各企业账号数据库第 1 页，
  提取完成后立即销毁临时文件并缓存至 ``keys.json``（权限 0600）。
- 缓存完成后即可重新开启 SIP，后续增量同步无需再次提取。
"""
from __future__ import annotations

import glob
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from .. import keycap as wx_keycap
from . import crypto, paths

# 使用 macOS 系统自带 CommonCrypto + pthread 的多线程第 1 页校验器（零第三方头文件依赖）
_SCANNER_C = r"""
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonDigest.h>
#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TARGETS 64

typedef struct {
    char label[64];
    uint8_t frag[8];
    uint8_t ct0[16];
    atomic_int found;
    uint8_t key[16];
} target_t;

static target_t g_targets[MAX_TARGETS];
static int g_ntargets = 0;
static uint8_t g_iv1[16];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    const uint8_t *buf;
    size_t len;
} slice_t;

static int all_found(void) {
    for (int i = 0; i < g_ntargets; i++) {
        if (!atomic_load_explicit(&g_targets[i].found, memory_order_acquire)) return 0;
    }
    return 1;
}

static void check_candidate(const uint8_t raw[16]) {
    uint64_t a = 0, b = 0;
    memcpy(&a, raw, 8);
    memcpy(&b, raw + 8, 8);
    if (a == 0 && b == 0) return;

    uint8_t mat[24];
    memcpy(mat, raw, 16);
    mat[16] = 1; mat[17] = 0; mat[18] = 0; mat[19] = 0;
    mat[20] = 's'; mat[21] = 'A'; mat[22] = 'l'; mat[23] = 'T';

    uint8_t pk[16];
    CC_MD5(mat, 24, pk);

    CCCryptorRef cryptor = NULL;
    if (CCCryptorCreate(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode,
                        pk, 16, NULL, &cryptor) != kCCSuccess || !cryptor) {
        return;
    }

    for (int t = 0; t < g_ntargets; t++) {
        if (atomic_load_explicit(&g_targets[t].found, memory_order_acquire)) continue;
        uint8_t pt[16];
        size_t moved = 0;
        if (CCCryptorUpdate(cryptor, g_targets[t].ct0, 16, pt, 16, &moved) != kCCSuccess) {
            continue;
        }
        int match = 1;
        for (int k = 0; k < 8; k++) {
            if ((pt[k] ^ g_iv1[k]) != g_targets[t].frag[k]) {
                match = 0;
                break;
            }
        }
        if (match) {
            pthread_mutex_lock(&g_mu);
            if (!atomic_load_explicit(&g_targets[t].found, memory_order_acquire)) {
                memcpy(g_targets[t].key, raw, 16);
                atomic_store_explicit(&g_targets[t].found, 1, memory_order_release);
                printf("HIT\t%s\t", g_targets[t].label);
                for (int k = 0; k < 16; k++) printf("%02x", raw[k]);
                printf("\n");
                fflush(stdout);
            }
            pthread_mutex_unlock(&g_mu);
        }
    }
    CCCryptorRelease(cryptor);
}

static int hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void *worker_fn(void *arg) {
    slice_t *s = (slice_t *)arg;
    const uint8_t *d = s->buf;
    size_t n = s->len;
    if (n < 16) return NULL;

    for (size_t i = 0; i + 16 <= n; i++) {
        if ((i & 0x3FFFF) == 0 && all_found()) return NULL;
        check_candidate(d + i);

        if (i + 32 <= n && hex_val(d[i]) >= 0 && hex_val(d[i + 1]) >= 0) {
            uint8_t decoded[16];
            int ok = 1;
            for (int k = 0; k < 16; k++) {
                int hi = hex_val(d[i + k * 2]);
                int lo = hex_val(d[i + k * 2 + 1]);
                if (hi < 0 || lo < 0) { ok = 0; break; }
                decoded[k] = (uint8_t)((hi << 4) | lo);
            }
            if (ok) check_candidate(decoded);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <spec.txt> <region1.bin> [...]\n", argv[0]);
        return 2;
    }
    FILE *sf = fopen(argv[1], "r");
    if (!sf) { perror("spec"); return 1; }
    char iv_hex[64];
    if (fscanf(sf, "%63s", iv_hex) != 1 || strlen(iv_hex) != 32) {
        fclose(sf); return 1;
    }
    for (int i = 0; i < 16; i++) {
        g_iv1[i] = (uint8_t)((hex_val((uint8_t)iv_hex[i*2]) << 4) | hex_val((uint8_t)iv_hex[i*2+1]));
    }
    char lbl[64], fhex[32], chex[64];
    while (g_ntargets < MAX_TARGETS && fscanf(sf, "%63s %31s %63s", lbl, fhex, chex) == 3) {
        if (strlen(fhex) != 16 || strlen(chex) != 32) continue;
        target_t *t = &g_targets[g_ntargets++];
        strncpy(t->label, lbl, sizeof(t->label) - 1);
        for (int i = 0; i < 8; i++)
            t->frag[i] = (uint8_t)((hex_val((uint8_t)fhex[i*2]) << 4) | hex_val((uint8_t)fhex[i*2+1]));
        for (int i = 0; i < 16; i++)
            t->ct0[i] = (uint8_t)((hex_val((uint8_t)chex[i*2]) << 4) | hex_val((uint8_t)chex[i*2+1]));
        atomic_init(&t->found, 0);
    }
    fclose(sf);
    if (g_ntargets == 0) return 1;

    for (int a = 2; a < argc && !all_found(); a++) {
        FILE *f = fopen(argv[a], "rb");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz < 16) { fclose(f); continue; }
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (!buf) { fclose(f); continue; }
        if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
            free(buf); fclose(f); continue;
        }
        fclose(f);

        int nth = 8;
        pthread_t th[8];
        slice_t sl[8];
        size_t chunk = (size_t)sz / (size_t)nth + 1;
        for (int i = 0; i < nth; i++) {
            size_t st = (size_t)i * chunk;
            if (st >= (size_t)sz) {
                sl[i].buf = buf; sl[i].len = 0;
            } else {
                size_t ed = st + chunk + 31;
                if (ed > (size_t)sz) ed = (size_t)sz;
                sl[i].buf = buf + st;
                sl[i].len = ed - st;
            }
            pthread_create(&th[i], NULL, worker_fn, &sl[i]);
        }
        for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
        free(buf);
    }
    return 0;
}
"""

_LLDB_DUMP_SCRIPT = r"""
import lldb, os, time

OUTDIR = {outdir!r}
MAX_BYTES = {max_mb} * 1024 * 1024

@lldb.command("wecom_dump")
def wecom_dump(debugger, command, exe_ctx, result, internal_dict):
    process = exe_ctx.GetProcess()
    if not process or not process.IsValid():
        print("WECOM_ERR invalid_process")
        return
    process.Stop()
    time.sleep(0.15)
    info = lldb.SBMemoryRegionInfo()
    addr, idx, total = 0, 0, 0
    while MAX_BYTES <= 0 or total < MAX_BYTES:
        err = process.GetMemoryRegionInfo(addr, info)
        if err.Fail():
            break
        base, end = info.GetRegionBase(), info.GetRegionEnd()
        if end <= base:
            break
        size = end - base
        if info.IsWritable() and not info.IsExecutable() and 0 < size <= 256 * 1024 * 1024:
            rerr = lldb.SBError()
            data = process.ReadMemory(base, size, rerr)
            if rerr.Success() and data:
                p = os.path.join(OUTDIR, "rw_%04d_%x.bin" % (idx, base))
                with open(p, "wb") as fh:
                    fh.write(data)
                total += len(data)
                idx += 1
        addr = end
    print("WECOM_DUMP_DONE regions=%d mb=%.1f" % (idx, total / 1e6))
    try:
        process.Detach()
    except Exception:
        pass
"""


def wecom_pid() -> Optional[int]:
    """返回企业微信主进程 PID（过滤 CEF Helper 与 Agent 子进程）。"""
    env = os.environ.copy()
    env["LC_ALL"] = "en_US.UTF-8"
    for cmd in (
        ["pgrep", "-x", "企业微信"],
        ["pgrep", "-x", "WeCom"],
        ["pgrep", "-f", r"Contents/MacOS/企业微信$"],
        ["pgrep", "-f", r"Contents/MacOS/WeCom$"],
    ):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=10).stdout.split()
        except Exception:  # noqa: BLE001
            out = []
        if out:
            return int(out[0])
    return None


def compile_scanner(out_bin: str) -> str:
    if shutil.which("clang") is None:
        raise SystemExit("找不到 clang，请先安装 Xcode Command Line Tools：xcode-select --install")
    src_path = out_bin + ".c"
    with open(src_path, "w", encoding="utf-8") as f:
        f.write(_SCANNER_C)
    proc = subprocess.run(
        ["clang", "-O3", "-Wno-deprecated-declarations", "-lpthread", "-o", out_bin, src_path],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not os.path.isfile(out_bin):
        raise SystemExit("编译密钥校验器失败：\n%s" % proc.stderr)
    return out_bin


def build_scan_targets(accounts: List[paths.WeComAccount]) -> Tuple[List[Tuple[str, str, bytes]], str]:
    """为所有企业账号构造待匹配的 page1 目标列表：[(label, db_path, page1), ...]。"""
    targets: List[Tuple[str, str, bytes]] = []
    lines = [crypto.page_iv(1).hex()]
    for acc in accounts:
        for role, dbp in (("db", acc.message_db), ("prof", acc.profile_info_db)):
            if not dbp or not os.path.isfile(dbp):
                continue
            try:
                with open(dbp, "rb") as f:
                    p1 = f.read(crypto.PAGE_SIZE)
            except OSError:
                continue
            if len(p1) == crypto.PAGE_SIZE and crypto.has_wecom_shape(p1):
                label = "%s:%s" % (acc.vid, role)
                frag_hex = p1[16:24].hex()
                ct0_hex = (p1[8:16] + p1[24:32]).hex()
                targets.append((label, dbp, p1))
                lines.append("%s %s %s" % (label, frag_hex, ct0_hex))
    return targets, "\n".join(lines) + "\n"


def scan_blobs_for_keys(accounts: List[paths.WeComAccount],
                        blob_files: List[str],
                        work_tmp: str) -> Dict[str, Dict[str, str]]:
    """在内存切片文件中同时扫描匹配全部账号的密钥，返回 {vid: {"db_key": ..., "profile_key": ...}}。"""
    targets, spec_text = build_scan_targets(accounts)
    if not targets or not blob_files:
        return {}
    spec_path = os.path.join(work_tmp, "spec.txt")
    with open(spec_path, "w", encoding="utf-8") as f:
        f.write(spec_text)

    scanner_bin = compile_scanner(os.path.join(work_tmp, "wecom_scan"))
    target_map = {lbl: (dbp, p1) for lbl, dbp, p1 in targets}

    proc = subprocess.run(
        [scanner_bin, spec_path] + blob_files,
        capture_output=True,
        text=True,
    )
    found: Dict[str, Dict[str, str]] = {}
    for ln in proc.stdout.splitlines():
        if not ln.startswith("HIT\t"):
            continue
        parts = ln.strip().split("\t")
        if len(parts) != 3:
            continue
        lbl, key_hex = parts[1], parts[2]
        if lbl not in target_map or len(key_hex) != 32:
            continue
        kb = bytes.fromhex(key_hex)
        _dbp, p1 = target_map[lbl]
        if not crypto.verify_key_bytes(kb, p1):
            continue
        vid, role = lbl.split(":", 1)
        slot = found.setdefault(vid, {})
        if role == "db":
            slot["db_key"] = key_hex
        elif role == "prof":
            slot["profile_key"] = key_hex

    # 用已命中的全部 key 交叉补验同一账号的另一套库（若两套库恰好同 key）
    all_keys = {bytes.fromhex(hx) for rec in found.values() for hx in rec.values()}
    for acc in accounts:
        for role, field, dbp in (("db", "db_key", acc.message_db),
                                 ("prof", "profile_key", acc.profile_info_db)):
            if not dbp or not os.path.isfile(dbp):
                continue
            if found.get(acc.vid, {}).get(field):
                continue
            for kb in all_keys:
                if crypto.test_key(dbp, kb):
                    found.setdefault(acc.vid, {})[field] = kb.hex()
                    break

    return found


def capture_all(accounts: Optional[List[paths.WeComAccount]] = None,
                max_mb: int = 1536) -> Dict[str, Dict[str, str]]:
    """附加当前运行的原版企业微信主进程，一次扫描提取内存中所有已加载账号的 16 字节密钥。"""
    if shutil.which("lldb") is None:
        raise SystemExit("找不到 lldb，请先安装 Xcode Command Line Tools：xcode-select --install")

    if not wx_keycap.sip_disabled():
        print("!" * 68)
        print("SIP 当前处于开启状态，lldb 无法附加原版企业微信进程。")
        print("请先在恢复模式执行 `csrutil disable`，抓完密钥缓存后即可重新 `csrutil enable`。")
        print("!" * 68)
        return {}

    pid = wecom_pid()
    if not pid:
        raise SystemExit("企业微信当前未在运行。请先打开并登录企业微信（如有多个企业建议左侧点选切换一遍），再运行本命令。")

    accts = accounts or paths.find_accounts()
    if not accts:
        raise SystemExit("未找到任何本地企业微信账号数据库。")

    tmp_dir = tempfile.mkdtemp(prefix="wecom-cap-")
    os.chmod(tmp_dir, 0o700)
    try:
        dump_dir = os.path.join(tmp_dir, "regions")
        os.makedirs(dump_dir, exist_ok=True)
        lldb_py = os.path.join(tmp_dir, "dump_helper.py")
        with open(lldb_py, "w", encoding="utf-8") as f:
            f.write(_LLDB_DUMP_SCRIPT.format(outdir=dump_dir, max_mb=int(max_mb)))

        print("[1/3] 附加企业微信主进程 (PID=%d) 导出可写内存段…" % pid)
        t0 = time.time()
        cmd = [
            "lldb", "-p", str(pid), "-b",
            "-o", "command script import %s" % shlex.quote(lldb_py),
            "-o", "wecom_dump",
            "-o", "quit",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        for ln in proc.stdout.splitlines():
            if "WECOM_" in ln or "error:" in ln.lower():
                print("      " + ln.strip())

        blobs = sorted(glob.glob(os.path.join(dump_dir, "rw_*.bin")))
        total_mb = sum(os.path.getsize(b) for b in blobs) / 1e6
        if not blobs:
            print("      未能导出任何内存区域（请确认 SIP 已关闭且终端拥有调试权限）。")
            return {}

        print("[2/3] 已导出 %d 个内存段（共 %.1f MB，耗时 %.1fs），启动 8 线程校验本机 %d 个企业账号…"
              % (len(blobs), total_mb, time.time() - t0, len(accts)))
        t1 = time.time()
        found = scan_blobs_for_keys(accts, blobs, tmp_dir)
        print("[3/3] 扫描完成（耗时 %.1fs），成功匹配 %d 个企业账号。" % (time.time() - t1, len(found)))
        return found
    finally:
        # 无论成功或异常，确保物理清除临时内存切片
        shutil.rmtree(tmp_dir, ignore_errors=True)
