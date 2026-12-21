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
from typing import Any, Dict, List, Optional, Tuple

from .. import keycap as wx_keycap
from . import crypto, paths

# 使用 macOS 系统自带 CommonCrypto + pthread 的多线程第 1 页校验器（零第三方头文件依赖）
_SCANNER_C = r"""
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonDigest.h>
#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TARGETS_LIMIT 65536u
#define SPEC_LINE_BUF 1024u
#define LIST_LINE_BUF 4096u

typedef struct {
    char label[64];
    uint8_t frag[8];
    uint8_t ct0[16];
    atomic_int found;
    uint8_t key[16];
} target_t;

static target_t *g_targets = NULL;
static size_t g_ntargets = 0;
static size_t g_cap_targets = 0;
static uint8_t g_iv1[16];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    const uint8_t *buf;
    size_t len;
} slice_t;

static int all_found(void) {
    for (size_t i = 0; i < g_ntargets; i++) {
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

    for (size_t t = 0; t < g_ntargets; t++) {
        if (atomic_load_explicit(&g_targets[t].found, memory_order_acquire)) continue;
        uint8_t pt[16];
        size_t moved = 0;
        if (CCCryptorUpdate(cryptor, g_targets[t].ct0, 16, pt, 16, &moved) != kCCSuccess || moved != 16) {
            continue;
        }
        int match = 1;
        for (size_t k = 0; k < 8; k++) {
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
                for (size_t k = 0; k < 16; k++) printf("%02x", raw[k]);
                printf("\n");
                fflush(stdout);
            }
            pthread_mutex_unlock(&g_mu);
        }
    }
    CCCryptorRelease(cryptor);
}

static int hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t nbytes) {
    if (!hex || strlen(hex) != nbytes * 2u) return -1;
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hex_val((uint8_t)hex[i * 2u]);
        int lo = hex_val((uint8_t)hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(((unsigned int)hi << 4u) | (unsigned int)lo);
    }
    return 0;
}

static void drain_line(FILE *fp) {
    int ch;
    while ((ch = fgetc(fp)) != EOF && ch != '\n') {
    }
}

static void *worker_fn(void *arg) {
    slice_t *s = (slice_t *)arg;
    const uint8_t *d = s->buf;
    size_t n = s->len;
    if (n < 16u) return NULL;

    for (size_t i = 0; i + 16u <= n; i++) {
        if ((i & 0x3FFFFu) == 0u && all_found()) return NULL;
        check_candidate(d + i);

        if (i + 32u <= n && hex_val(d[i]) >= 0 && hex_val(d[i + 1u]) >= 0) {
            uint8_t decoded[16];
            int ok = 1;
            for (size_t k = 0; k < 16u; k++) {
                int hi = hex_val(d[i + k * 2u]);
                int lo = hex_val(d[i + k * 2u + 1u]);
                if (hi < 0 || lo < 0) { ok = 0; break; }
                decoded[k] = (uint8_t)(((unsigned int)hi << 4u) | (unsigned int)lo);
            }
            if (ok) check_candidate(decoded);
        }
    }
    return NULL;
}

static int parse_spec_file(const char *spec_path) {
    FILE *sf = fopen(spec_path, "r");
    if (!sf) {
        fprintf(stderr, "spec: open %s failed: %s\n", spec_path, strerror(errno));
        return -1;
    }

    char line[SPEC_LINE_BUF];
    int got_iv = 0;
    size_t lineno = 0;
    while (fgets(line, (int)sizeof(line), sf) != NULL) {
        lineno++;
        size_t len = strlen(line);
        int truncated = (len > 0u && line[len - 1u] != '\n' && !feof(sf));
        if (truncated) {
            drain_line(sf);
            if (!got_iv) {
                fprintf(stderr, "spec:%zu: IV line too long\n", lineno);
                fclose(sf);
                return -1;
            }
            fprintf(stderr, "spec:%zu: line too long, skipping\n", lineno);
            continue;
        }

        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') continue;

        if (!got_iv) {
            char *tok = strtok(p, " \t\r\n");
            char *extra = strtok(NULL, " \t\r\n");
            if (!tok || extra || parse_hex_bytes(tok, g_iv1, 16u) != 0) {
                fprintf(stderr, "spec:%zu: invalid IV hex\n", lineno);
                fclose(sf);
                return -1;
            }
            got_iv = 1;
            continue;
        }

        char *lbl = strtok(p, " \t\r\n");
        char *fhex = strtok(NULL, " \t\r\n");
        char *chex = strtok(NULL, " \t\r\n");
        char *extra = strtok(NULL, " \t\r\n");
        if (!lbl || !fhex || !chex || extra) {
            fprintf(stderr, "spec:%zu: invalid target fields\n", lineno);
            fclose(sf);
            return -1;
        }
        size_t lbl_len = strlen(lbl);
        if (lbl_len == 0u || lbl_len >= sizeof(g_targets[0].label)) {
            fprintf(stderr, "spec:%zu: label too long (%zu bytes), skipping\n", lineno, lbl_len);
            continue;
        }

        uint8_t frag[8];
        uint8_t ct0[16];
        if (parse_hex_bytes(fhex, frag, 8u) != 0) {
            fprintf(stderr, "spec:%zu: invalid frag hex for %s\n", lineno, lbl);
            fclose(sf);
            return -1;
        }
        if (parse_hex_bytes(chex, ct0, 16u) != 0) {
            fprintf(stderr, "spec:%zu: invalid ct0 hex for %s\n", lineno, lbl);
            fclose(sf);
            return -1;
        }

        if (g_ntargets >= MAX_TARGETS_LIMIT) {
            fprintf(stderr, "spec:%zu: target count exceeds limit (%u)\n", lineno, MAX_TARGETS_LIMIT);
            fclose(sf);
            return -1;
        }
        if (g_ntargets == g_cap_targets) {
            size_t new_cap = g_cap_targets ? g_cap_targets * 2u : 64u;
            if (new_cap > MAX_TARGETS_LIMIT) new_cap = MAX_TARGETS_LIMIT;
            target_t *grown = (target_t *)realloc(g_targets, new_cap * sizeof(target_t));
            if (!grown) {
                fprintf(stderr, "spec: out of memory allocating targets\n");
                fclose(sf);
                return -1;
            }
            g_targets = grown;
            g_cap_targets = new_cap;
        }

        target_t *t = &g_targets[g_ntargets++];
        memcpy(t->label, lbl, lbl_len + 1u);
        memcpy(t->frag, frag, sizeof(frag));
        memcpy(t->ct0, ct0, sizeof(ct0));
        memset(t->key, 0, sizeof(t->key));
        atomic_init(&t->found, 0);
    }

    int read_err = ferror(sf);
    fclose(sf);
    if (read_err) {
        fprintf(stderr, "spec: read error on %s\n", spec_path);
        return -1;
    }
    if (!got_iv || g_ntargets == 0u) {
        fprintf(stderr, "spec: no valid targets in %s\n", spec_path);
        return -1;
    }
    return 0;
}

static int scan_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "scan: open %s failed: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "scan: fseek %s failed: %s\n", path, strerror(errno));
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fprintf(stderr, "scan: ftell %s failed: %s\n", path, strerror(errno));
        fclose(f);
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "scan: rewind %s failed: %s\n", path, strerror(errno));
        fclose(f);
        return -1;
    }
    size_t file_sz = (size_t)sz;
    if (file_sz < 16u) {
        fclose(f);
        return 0;
    }

    uint8_t *buf = (uint8_t *)malloc(file_sz);
    if (!buf) {
        fprintf(stderr, "scan: malloc(%zu) for %s failed\n", file_sz, path);
        fclose(f);
        return -1;
    }
    if (fread(buf, 1u, file_sz, f) != file_sz) {
        fprintf(stderr, "scan: fread %s failed\n", path);
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);

    const size_t max_threads = 8u;
    size_t nth = (file_sz < 4096u) ? 1u : max_threads;
    pthread_t th[8];
    int created[8] = {0};
    slice_t sl[8];
    size_t chunk = file_sz / nth + (file_sz % nth != 0u ? 1u : 0u);
    size_t active = 0u;

    for (size_t i = 0; i < nth; i++) {
        if (i > file_sz / chunk) break;
        size_t st = i * chunk;
        if (st >= file_sz) break;
        size_t rem = file_sz - st;
        size_t take = (chunk <= rem) ? chunk : rem;
        size_t extra = (rem - take >= 31u) ? 31u : (rem - take);
        sl[active].buf = buf + st;
        sl[active].len = take + extra;
        int rc = pthread_create(&th[active], NULL, worker_fn, &sl[active]);
        if (rc == 0) {
            created[active] = 1;
        } else {
            fprintf(stderr, "scan: pthread_create failed (%d), running synchronously\n", rc);
            worker_fn(&sl[active]);
        }
        active++;
    }
    for (size_t i = 0; i < active; i++) {
        if (created[i]) {
            pthread_join(th[i], NULL);
        }
    }
    free(buf);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <spec.txt> (--list <manifest.txt> | <region1.bin> [...])\n", argv[0]);
        return 2;
    }
    int use_list = (strcmp(argv[2], "--list") == 0);
    if (use_list && argc != 4) {
        fprintf(stderr, "usage: %s <spec.txt> --list <manifest.txt>\n", argv[0]);
        return 2;
    }

    if (parse_spec_file(argv[1]) != 0) {
        free(g_targets);
        return 1;
    }

    int io_errors = 0;
    if (use_list) {
        FILE *lf = fopen(argv[3], "r");
        if (!lf) {
            fprintf(stderr, "list: open %s failed: %s\n", argv[3], strerror(errno));
            free(g_targets);
            return 1;
        }
        char pbuf[LIST_LINE_BUF];
        while (!all_found() && fgets(pbuf, (int)sizeof(pbuf), lf) != NULL) {
            size_t len = strlen(pbuf);
            if (len > 0u && pbuf[len - 1u] != '\n' && !feof(lf)) {
                drain_line(lf);
                fprintf(stderr, "list: path line too long, skipping\n");
                io_errors++;
                continue;
            }
            while (len > 0u && (pbuf[len - 1u] == '\n' || pbuf[len - 1u] == '\r')) {
                pbuf[--len] = '\0';
            }
            if (len == 0u) continue;
            if (scan_file(pbuf) != 0) io_errors++;
        }
        if (ferror(lf)) {
            fprintf(stderr, "list: read error on %s\n", argv[3]);
            io_errors++;
        }
        fclose(lf);
    } else {
        for (int a = 2; a < argc && !all_found(); a++) {
            if (scan_file(argv[a]) != 0) io_errors++;
        }
    }

    free(g_targets);
    return io_errors ? 1 : 0;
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
    try:
        time.sleep(0.15)
        info = lldb.SBMemoryRegionInfo()
        addr, idx, total = 0, 0, 0
        rw_total, skipped_large, read_fail, truncated = 0, 0, 0, 0
        first_read_err = ""
        while MAX_BYTES <= 0 or total < MAX_BYTES:
            err = process.GetMemoryRegionInfo(addr, info)
            if err.Fail():
                break
            base, end = info.GetRegionBase(), info.GetRegionEnd()
            if end <= base or end <= addr:
                break
            size = end - base
            if info.IsWritable() and not info.IsExecutable() and size > 0:
                rw_total += 1
                if size > 256 * 1024 * 1024:
                    skipped_large += 1
                else:
                    read_size = size if MAX_BYTES <= 0 else min(size, MAX_BYTES - total)
                    if read_size <= 0:
                        truncated = 1
                        break
                    if MAX_BYTES > 0 and read_size < size:
                        truncated = 1
                    rerr = lldb.SBError()
                    data = process.ReadMemory(base, read_size, rerr)
                    if rerr.Success() and data:
                        if len(data) < read_size:
                            print("WECOM_WARN short_read base=0x%x want=%d got=%d" % (base, read_size, len(data)))
                        p = os.path.join(OUTDIR, "rw_%04d_%x.bin" % (idx, base))
                        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
                        try:
                            os.fchmod(fd, 0o600)
                            with os.fdopen(fd, "wb") as fh:
                                fd = -1
                                fh.write(data)
                        finally:
                            if fd >= 0:
                                os.close(fd)
                        total += len(data)
                        idx += 1
                        if MAX_BYTES > 0 and total >= MAX_BYTES:
                            if read_size < size:
                                truncated = 1
                            else:
                                probe = lldb.SBMemoryRegionInfo()
                                paddr = end
                                while True:
                                    perr = process.GetMemoryRegionInfo(paddr, probe)
                                    if perr.Fail():
                                        break
                                    pbase, pend = probe.GetRegionBase(), probe.GetRegionEnd()
                                    if pend <= pbase or pend <= paddr:
                                        break
                                    psize = pend - pbase
                                    if probe.IsWritable() and not probe.IsExecutable() and psize > 0:
                                        rw_total += 1
                                        if psize > 256 * 1024 * 1024:
                                            skipped_large += 1
                                        else:
                                            truncated = 1
                                    paddr = pend
                            break
                    else:
                        read_fail += 1
                        if not first_read_err:
                            msg = (rerr.GetCString() or "empty_read").replace("\n", " ").replace("\r", " ")
                            first_read_err = msg[:120]
            addr = end
        if first_read_err:
            print("WECOM_READ_ERR first=%s" % first_read_err)
        print(
            "WECOM_DUMP_DONE regions=%d rw_total=%d mb=%.1f truncated=%d skipped_large=%d read_fail=%d"
            % (idx, rw_total, total / 1e6, truncated, skipped_large, read_fail)
        )
    finally:
        try:
            process.Detach()
        except Exception:
            pass
"""


def _validate_lldb_script_path(path: str) -> str:
    if "\n" in path or "\r" in path or "\x00" in path:
        raise ValueError("LLDB 脚本路径包含非法控制字符：%r" % (path,))
    return path


def _write_text_0600(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".wecom-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def wecom_pid() -> Optional[int]:
    """返回企业微信主进程 PID（过滤 CEF Helper 与 Agent 子进程）。"""
    env = os.environ.copy()
    env["LC_ALL"] = "en_US.UTF-8"
    uid = str(os.getuid())
    for cmd in (
        ["pgrep", "-u", uid, "-x", "企业微信"],
        ["pgrep", "-u", uid, "-x", "WeCom"],
        ["pgrep", "-u", uid, "-f", r"Contents/MacOS/企业微信$"],
        ["pgrep", "-u", uid, "-f", r"Contents/MacOS/WeCom$"],
    ):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=10).stdout.split()
        except Exception:  # noqa: BLE001
            out = []
        for tok in out:
            try:
                return int(tok)
            except ValueError:
                continue
    return None


def compile_scanner(out_bin: str) -> str:
    if shutil.which("clang") is None:
        raise SystemExit("找不到 clang，请先安装 Xcode Command Line Tools：xcode-select --install")
    if os.path.islink(out_bin) or os.path.islink(out_bin + ".c"):
        raise SystemExit("拒绝向符号链接路径写入密钥校验器：%s" % out_bin)
    parent = os.path.dirname(os.path.abspath(out_bin))
    src_path = out_bin + ".c"
    _write_text_0600(src_path, _SCANNER_C)

    fd, tmp_bin = tempfile.mkstemp(dir=parent, prefix=".wecom-scan-", suffix=".bin")
    os.close(fd)
    try:
        try:
            proc = subprocess.run(
                ["clang", "-O3", "-Wno-deprecated-declarations", "-lpthread", "-o", tmp_bin, src_path],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            raise SystemExit("编译密钥校验器超时（超过 60s），请检查本机 clang 工具链状态。") from None
        if proc.returncode != 0 or not os.path.isfile(tmp_bin):
            raise SystemExit("编译密钥校验器失败：\n%s" % proc.stderr)
        os.chmod(tmp_bin, 0o700)
        os.replace(tmp_bin, out_bin)
    except BaseException:
        try:
            os.unlink(tmp_bin)
        except OSError:
            pass
        raise
    return out_bin


_SCAN_ROLE_ATTRS: Tuple[Tuple[str, str], ...] = (
    ("db", "message_db"),
    ("prof", "profile_info_db"),
    ("voice", "profile_voice_db"),
    ("psess", "profile_session_db"),
    ("pcont", "profile_contact_db"),
)
_PROFILE_SCAN_ROLES: Tuple[str, ...] = ("prof", "voice", "psess", "pcont")


def _account_scan_candidates(acc) -> List[Tuple[str, str]]:
    """安全探测单个账号待扫描的常规 .db 路径（兼容部分属性的测试桩，去重路径）。"""
    out: List[Tuple[str, str]] = []
    seen_paths = set()
    for role, attr in _SCAN_ROLE_ATTRS:
        dbp = getattr(acc, attr, None)
        if not isinstance(dbp, str) or not dbp:
            continue
        if not paths._is_safe_regular_file(dbp):
            continue
        abs_p = os.path.abspath(dbp)
        if abs_p in seen_paths:
            continue
        seen_paths.add(abs_p)
        out.append((role, dbp))
    return out


def _parse_lldb_dump_stats(stdout: str) -> Dict[str, Any]:
    """解析 LLDB wecom_dump 输出的脱敏统计指标。"""
    stats: Dict[str, Any] = {
        "has_done": False,
        "regions": None,
        "rw_total": None,
        "mb": None,
        "truncated": None,
        "skipped_large": None,
        "read_fail": None,
        "first_read_err": "",
        "short_reads": 0,
    }
    for raw_ln in (stdout or "").splitlines():
        ln = raw_ln.strip()
        if ln.startswith("WECOM_WARN short_read"):
            stats["short_reads"] += 1
        elif ln.startswith("WECOM_READ_ERR "):
            idx = ln.find("first=")
            if idx >= 0 and not stats["first_read_err"]:
                stats["first_read_err"] = ln[idx + 6 :].strip()
        elif ln.startswith("WECOM_DUMP_DONE "):
            stats["has_done"] = True
            for tok in ln.split()[1:]:
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
                if k in ("regions", "rw_total", "truncated", "skipped_large", "read_fail"):
                    try:
                        stats[k] = int(v)
                    except ValueError:
                        pass
                elif k == "mb":
                    try:
                        stats[k] = float(v)
                    except ValueError:
                        pass
    return stats


def build_scan_targets(
    accounts: List[paths.WeComAccount],
    verbose: bool = False,
) -> Tuple[List[Tuple[str, str, bytes]], str]:
    """为所有企业账号构造待匹配的 page1 目标列表：[(label, db_path, page1), ...]。"""
    targets: List[Tuple[str, str, bytes]] = []
    lines = [crypto.page_iv(1).hex()]
    for acc in accounts:
        if not acc.vid or any(ch.isspace() or ch == "\x00" for ch in acc.vid):
            raise ValueError("账号 vid 包含空白或非法控制字符：%r" % (acc.vid,))
        seen_paths = set()
        for role, attr in _SCAN_ROLE_ATTRS:
            label = "%s:%s" % (acc.vid, role)
            dbp = getattr(acc, attr, None)
            if not isinstance(dbp, str) or not dbp:
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（路径未配置）" % label)
                continue
            if os.path.islink(dbp):
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（软链接）" % label)
                continue
            if not os.path.exists(dbp):
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（文件不存在）" % label)
                continue
            if not paths._is_safe_regular_file(dbp):
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（非常规文件）" % label)
                continue
            abs_p = os.path.abspath(dbp)
            if abs_p in seen_paths:
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（重复路径）" % label)
                continue
            seen_paths.add(abs_p)
            if len(label.encode("utf-8")) >= 64:
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（标签超长 >=64B）" % label)
                continue
            try:
                f, st = crypto._open_regular_readonly(dbp)
                with f:
                    p1 = f.read(crypto.PAGE_SIZE)
            except OSError as exc:
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（读取失败：%s）" % (label, exc.strerror or exc.__class__.__name__))
                continue
            if len(p1) < crypto.PAGE_SIZE:
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（文件不足 4096B，实际 %dB）" % (label, st.st_size))
                continue
            if crypto.is_plain_sqlite(p1):
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（明文 SQLite，无需密钥）" % label)
                continue
            if not crypto.has_wecom_shape(p1):
                if verbose:
                    print("      [诊断] 目标 %-28s 跳过（非企业微信加密页头，大小 %dB）" % (label, st.st_size))
                continue
            frag_hex = p1[16:24].hex()
            ct0_hex = (p1[8:16] + p1[24:32]).hex()
            targets.append((label, dbp, p1))
            lines.append("%s %s %s" % (label, frag_hex, ct0_hex))
            if verbose:
                print("      [诊断] 目标 %-28s 已加入扫描表（大小 %dB）" % (label, st.st_size))
    return targets, "\n".join(lines) + "\n"


def scan_blobs_for_keys(accounts: List[paths.WeComAccount],
                        blob_files: List[str],
                        work_tmp: str,
                        verbose: bool = False) -> Dict[str, Dict[str, Any]]:
    """在内存切片文件中同时扫描匹配全部账号的密钥，返回 {vid: {"db_key": ..., "profile_key": ..., ...}}。"""
    targets, spec_text = build_scan_targets(accounts, verbose=verbose)
    if not targets or not blob_files:
        if verbose:
            print("      [诊断] 跳过扫描：待扫目标库 %d 个，内存切片 %d 个。" % (len(targets), len(blob_files)))
        return {}
    for bf in blob_files:
        if "\n" in bf or "\r" in bf or "\x00" in bf:
            raise ValueError("内存切片路径包含非法控制字符：%r" % (bf,))

    spec_path = os.path.join(work_tmp, "spec.txt")
    _write_text_0600(spec_path, spec_text)

    manifest_path = os.path.join(work_tmp, "blobs.list")
    _write_text_0600(manifest_path, "\n".join(blob_files) + "\n")

    scanner_bin = compile_scanner(os.path.join(work_tmp, "wecom_scan"))
    target_map = {lbl: (dbp, p1) for lbl, dbp, p1 in targets}

    try:
        proc = subprocess.run(
            [scanner_bin, spec_path, "--list", manifest_path],
            capture_output=True,
            text=True,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        print("      [警告] 密钥扫描器运行超时（超过 600s），已中止扫描。")
        return {}

    if proc.returncode != 0:
        err_msg = (proc.stderr or "").strip()
        print("      [警告] 密钥扫描器异常退出（rc=%d）%s" % (
            proc.returncode,
            "：%s" % err_msg if err_msg else "。",
        ))

    role_hits: Dict[str, Dict[str, str]] = {}
    raw_hit_count = 0
    direct_hits: List[str] = []
    rejected_by_verify: Dict[str, int] = {}
    for ln in proc.stdout.splitlines():
        if not ln.startswith("HIT\t"):
            continue
        parts = ln.strip().split("\t")
        if len(parts) != 3:
            continue
        lbl, key_hex = parts[1], parts[2]
        if lbl not in target_map or len(key_hex) != 32:
            continue
        try:
            kb = bytes.fromhex(key_hex)
        except ValueError:
            continue
        raw_hit_count += 1
        _dbp, p1 = target_map[lbl]
        if not crypto.verify_key_bytes(kb, p1):
            rejected_by_verify[lbl] = rejected_by_verify.get(lbl, 0) + 1
            continue
        vid, role = lbl.split(":", 1)
        role_hits.setdefault(vid, {})[role] = kb.hex()
        if lbl not in direct_hits:
            direct_hits.append(lbl)

    # 用已命中的全部 key 交叉补验同一/其他账号的全部待扫核心库（含 Profile 语音/会话/联系人库）
    all_keys: List[bytes] = []
    seen_kb = set()
    for rmap in role_hits.values():
        for hx in rmap.values():
            kb = bytes.fromhex(hx)
            if kb not in seen_kb:
                seen_kb.add(kb)
                all_keys.append(kb)

    cross_hits: List[str] = []
    if all_keys:
        for acc in accounts:
            for role, dbp in _account_scan_candidates(acc):
                if role_hits.get(acc.vid, {}).get(role):
                    continue
                for kb in all_keys:
                    if crypto.test_key(dbp, kb):
                        role_hits.setdefault(acc.vid, {})[role] = kb.hex()
                        cross_hits.append("%s:%s" % (acc.vid, role))
                        break

    missed_targets = [
        (lbl, dbp)
        for lbl, dbp, _p1 in targets
        if not role_hits.get(lbl.split(":", 1)[0], {}).get(lbl.split(":", 1)[1])
    ]
    if missed_targets:
        missed_labels = [lbl for lbl, _ in missed_targets]
        print("      [告警] 以下待扫目标库未在进程内存中命中密钥：%s" % ", ".join(missed_labels))

    if verbose:
        rej_total = sum(rejected_by_verify.values())
        print(
            "      [诊断] 扫描统计：待扫目标 %d 个，内存切片 %d 个，首块 HIT %d 次，整页校验通过 %d 个，verify_key_bytes 拒收 %d 次"
            % (len(targets), len(blob_files), raw_hit_count, len(direct_hits), rej_total)
        )
        if rej_total > 0:
            rej_detail = ", ".join("%s x%d" % (lbl, cnt) for lbl, cnt in sorted(rejected_by_verify.items()))
            print("      [诊断] 整页校验拒收明细（verify_key_bytes）：%s" % rej_detail)
        if cross_hits:
            print("      [诊断] 交叉补验新增命中 %d 个：%s" % (len(cross_hits), ", ".join(cross_hits)))
        else:
            print("      [诊断] 交叉补验：未新增命中")
        if missed_targets:
            print("      [诊断] 未命中目标库明细（共 %d 个）：" % len(missed_targets))
            for lbl, dbp in missed_targets:
                diag = crypto.diagnose_db_file(dbp, all_keys)
                wal_tag = "有(%dB)" % diag["wal_size"] if diag["has_wal"] else "无"
                print(
                    "        · %-26s 格式=%s 大小=%dB 页大小=%s WAL=%s 已试候选=%d 失败阶段=%s"
                    % (
                        lbl,
                        diag["format"],
                        diag["size"],
                        diag["page_size"] if diag["page_size"] is not None else "未知",
                        wal_tag,
                        diag["candidates_tried"],
                        diag["fail_stage"] or "未命中",
                    )
                )

    found: Dict[str, Dict[str, Any]] = {}
    for vid, rmap in role_hits.items():
        slot: Dict[str, Any] = {}
        db_key = rmap.get("db", "")
        if db_key:
            slot["db_key"] = db_key
        prof_key = rmap.get("prof", "")
        if not prof_key:
            for role in _PROFILE_SCAN_ROLES:
                if rmap.get(role):
                    prof_key = rmap[role]
                    break
        if prof_key:
            slot["profile_key"] = prof_key
        known = {k for k in (db_key, prof_key) if k}
        extras: List[str] = []
        for role in _PROFILE_SCAN_ROLES:
            kh = rmap.get(role, "")
            if kh and kh not in known and kh not in extras:
                extras.append(kh)
        if extras:
            slot["extra_keys"] = extras
        if slot:
            found[vid] = slot

    return found


def capture_all(accounts: Optional[List[paths.WeComAccount]] = None,
                max_mb: int = 1536,
                verbose: bool = False) -> Dict[str, Dict[str, Any]]:
    """附加当前运行的原版企业微信主进程，一次扫描提取内存中所有已加载账号的 16 字节密钥。"""
    if isinstance(max_mb, bool) or not isinstance(max_mb, int) or max_mb < 0:
        raise ValueError("max_mb 必须为 >= 0 的整数：%r" % (max_mb,))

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
        os.makedirs(dump_dir, mode=0o700, exist_ok=True)
        os.chmod(dump_dir, 0o700)
        lldb_py = _validate_lldb_script_path(os.path.join(tmp_dir, "dump_helper.py"))
        _write_text_0600(lldb_py, _LLDB_DUMP_SCRIPT.format(outdir=dump_dir, max_mb=int(max_mb)))

        print("[1/3] 附加企业微信主进程 (PID=%d) 导出可写内存段…" % pid)
        t0 = time.time()
        cmd = [
            "lldb", "-p", str(pid), "-b",
            "-o", "command script import %s" % shlex.quote(lldb_py),
            "-o", "wecom_dump",
            "-o", "quit",
        ]
        dump_stats: Dict[str, Any] = {}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired as exc:
            print("      [警告] lldb 导出内存超时（超过 300s）。")
            err_raw = exc.stderr
            if isinstance(err_raw, bytes):
                err_text = err_raw.decode("utf-8", errors="replace").strip()
            else:
                err_text = (err_raw or "").strip()
            if err_text:
                print("      lldb stderr: %s" % err_text.splitlines()[-1])
        else:
            dump_stats = _parse_lldb_dump_stats(proc.stdout)
            for ln in proc.stdout.splitlines():
                if "WECOM_" in ln or "error:" in ln.lower():
                    print("      " + ln.strip())
            if proc.stderr and (proc.returncode != 0 or "error:" in proc.stderr.lower()):
                err_lines = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip()]
                if err_lines:
                    print("      lldb stderr: %s" % err_lines[-1])

        blobs = sorted(glob.glob(os.path.join(dump_dir, "rw_*.bin")))
        total_bytes = sum(os.path.getsize(b) for b in blobs)
        total_mb = total_bytes / 1e6

        is_truncated = (
            dump_stats.get("truncated") == 1
            or (
                max_mb > 0
                and dump_stats.get("truncated") is None
                and total_bytes >= max_mb * 1024 * 1024
            )
        )
        if is_truncated:
            print(
                "      [告警] 内存导出已触顶上限（max_dump_mb=%d MB），后续可写内存段已被截断，可能导致部分库密钥遗漏；可重试并加上 --max-dump-mb 0 取消上限。"
                % max_mb
            )
        if verbose and dump_stats:
            rw_total_s = str(dump_stats["rw_total"]) if dump_stats.get("rw_total") is not None else "未知"
            regions_s = str(dump_stats["regions"]) if dump_stats.get("regions") is not None else str(len(blobs))
            skip_large_s = str(dump_stats["skipped_large"]) if dump_stats.get("skipped_large") is not None else "未知"
            read_fail_s = str(dump_stats["read_fail"]) if dump_stats.get("read_fail") is not None else "未知"
            trunc_s = "是" if is_truncated else "否"
            print(
                "      [诊断] LLDB 导出统计：可写段总数=%s，已导出=%s（%.1f MB），是否截断=%s，跳过超256MB大段=%s，ReadMemory失败=%s，短读=%d"
                % (
                    rw_total_s,
                    regions_s,
                    total_mb,
                    trunc_s,
                    skip_large_s,
                    read_fail_s,
                    int(dump_stats.get("short_reads") or 0),
                )
            )
            if dump_stats.get("first_read_err"):
                print("      [诊断] ReadMemory 首条错误：%s" % dump_stats["first_read_err"])

        if not blobs:
            print("      未能导出任何内存区域（请确认 SIP 已关闭且终端拥有调试权限）。")
            return {}

        print("[2/3] 已导出 %d 个内存段（共 %.1f MB，耗时 %.1fs），启动 8 线程校验本机 %d 个企业账号…"
              % (len(blobs), total_mb, time.time() - t0, len(accts)))
        t1 = time.time()
        found = scan_blobs_for_keys(accts, blobs, tmp_dir, verbose=verbose)
        print("[3/3] 扫描完成（耗时 %.1fs），成功匹配 %d 个企业账号。" % (time.time() - t1, len(found)))
        return found
    finally:
        # 无论成功或异常，确保物理清除临时内存切片；失败时显式告警残留路径
        try:
            shutil.rmtree(tmp_dir)
        except Exception as exc:  # noqa: BLE001
            print("      [警告] 清理临时内存切片目录失败（请手动删除敏感残留）：%s (%s)" % (tmp_dir, exc))
