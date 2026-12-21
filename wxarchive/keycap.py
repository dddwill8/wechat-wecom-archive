"""从微信进程里取 SQLCipher 数据库密钥（macOS）。

原理
----
微信用 WCDB/SQLCipher 打开本地库时，一定会在 SQLCipher 里派生密钥，
而 SQLCipher 走的是系统 CommonCrypto 的 ``CCKeyDerivationPBKDF``。
我们在这个函数上下断点，命中时读它的入参（arm64 下 x1=password 指针、
x2=长度、x6=迭代轮数），就能拿到 32 字节原始密钥——不用猜它藏在内存哪个角落。

两个必须知道的前提
------------------
1. **时机**：密钥只在「库被打开」的那一瞬间出现在内存里，之后就被释放了。
   所以必须在微信启动的瞬间挂上断点——本脚本会自动退出再拉起微信来完成这件事。
2. **权限**：读别的进程内存需要调试权限。macOS 上要求 ``csrutil status`` 为
   disabled（SIP 关闭），否则 lldb 无法 attach。

抓到的候选密钥会用真实数据库逐个验证，验证不过的不算数。
"""
from __future__ import annotations

import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import time

from . import paths, sqlcipher

# lldb 里跑的脚本：装断点、收密钥、到点自动 detach
_LLDB_SCRIPT = r'''
import lldb, os, time

OUT = {out}

class C:
    keys = []
    hits = 0
    skip_reg = 0
    skip_len = 0
    skip_mem = 0
    kdf_hit_at = None
    end_reason = "timeout"

def _dump():
    tmp_path = OUT + ".tmp.%d" % os.getpid()
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            for k in C.keys:
                f.write(k + "\n")
        os.replace(tmp_path, OUT)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

def on_kdf(frame, bp_loc, internal_dict):
    try:
        C.hits += 1
        r_x1 = frame.FindRegister("x1")
        r_x2 = frame.FindRegister("x2")
        r_w6 = frame.FindRegister("w6") or frame.FindRegister("x6")
        if not r_x1 or not r_x2 or not r_w6:
            C.skip_reg += 1
            return False
        x1 = r_x1.GetValueAsUnsigned()
        x2 = r_x2.GetValueAsUnsigned()
        rounds = r_w6.GetValueAsUnsigned() & 0xFFFFFFFF
        if not x1 or not (8 <= x2 <= 128):
            C.skip_len += 1
            return False
        process = frame.GetThread().GetProcess()
        err = lldb.SBError()
        data = process.ReadMemory(x1, x2, err)
        if not err.Success() or not data:
            C.skip_mem += 1
            return False
        hx = data.hex()
        if hx not in C.keys:
            C.keys.append(hx)
            _dump()
            print("WXCAP rounds=%d len=%d key=%s…" % (rounds, x2, hx[:8]), flush=True)
            if x2 == 32 and rounds in (256000, 64000, 4000) and C.kdf_hit_at is None:
                C.kdf_hit_at = time.time()
    except Exception as e:
        print("WXCAP err %s" % e, flush=True)
    return False

@lldb.command("wxcap")
def setup(debugger, command, exe_ctx, result, internal_dict):
    target = exe_ctx.GetTarget()
    process = exe_ctx.GetProcess()
    bp = target.BreakpointCreateByName("CCKeyDerivationPBKDF")
    bp.SetScriptCallbackFunction(__name__ + ".on_kdf")
    locs = bp.GetNumLocations()
    print("WXCAP breakpoint id=%d locs=%d" % (bp.GetID(), locs), flush=True)
    if locs == 0:
        print("WXCAP warn=no_locations symbol=CCKeyDerivationPBKDF", flush=True)
    try:
        secs = int(command.strip()) if command.strip() else 45
    except Exception:
        secs = 45
    _dump()

    try:
        debugger.SetAsync(True)
        listener = debugger.GetListener()
        process.Continue()
        deadline = time.time() + secs
        ev = lldb.SBEvent()
        while time.time() < deadline:
            if C.kdf_hit_at is not None and time.time() - C.kdf_hit_at >= 5.0:
                C.end_reason = "hit_window"
                break
            if listener.WaitForEvent(1, ev):
                if lldb.SBProcess.EventIsProcessEvent(ev):
                    st = lldb.SBProcess.GetStateFromEvent(ev)
                    if st == lldb.eStateExited:
                        C.end_reason = "exited"
                        print("WXCAP proc_event=exited status=%d" % process.GetExitStatus(), flush=True)
                        break
                    if st == lldb.eStateCrashed:
                        C.end_reason = "crashed"
                        print("WXCAP proc_event=crashed", flush=True)
                        break
                    if st == lldb.eStateDetached:
                        C.end_reason = "detached"
                        print("WXCAP proc_event=detached", flush=True)
                        break
                    if st == lldb.eStateStopped and not lldb.SBProcess.GetRestartedFromEvent(ev):
                        process.Continue()
    finally:
        try:
            if process.GetState() == lldb.eStateRunning:
                process.Stop()
                for _ in range(30):
                    if process.GetState() != lldb.eStateRunning:
                        break
                    time.sleep(0.05)
        except Exception:
            pass
        try:
            process.Detach()
        except Exception:
            pass
        print(
            "WXCAP detached hits=%d keys=%d skip_reg=%d skip_len=%d skip_mem=%d end=%s"
            % (C.hits, len(C.keys), C.skip_reg, C.skip_len, C.skip_mem, C.end_reason),
            flush=True,
        )
'''


def _validate_lldb_script_path(path: str) -> str:
    if "\n" in path or "\r" in path or "\x00" in path:
        raise ValueError("LLDB 脚本路径包含非法控制字符：%r" % (path,))
    return path


def _write_text_0600(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".wxcap-", suffix=".tmp")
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


def sip_status() -> str:
    try:
        out = subprocess.run(["csrutil", "status"], capture_output=True,
                             text=True, timeout=10).stdout
        return out.strip() or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def sip_disabled() -> bool:
    status = sip_status()
    lines = [ln.strip().lower() for ln in status.splitlines() if ln.strip()]
    if not lines:
        return False
    # Custom Configuration 模式下，仅当 Debugging Restrictions 明确为 disabled 才允许调试
    for ln in lines:
        if ln.startswith("debugging restrictions:"):
            val = ln.split(":", 1)[1].strip().rstrip(".")
            return val == "disabled"
    first = lines[0]
    if "custom configuration" in first:
        return False
    if first.startswith("system integrity protection status:"):
        val = first.split(":", 1)[1].strip().rstrip(".")
        return val == "disabled"
    return first.rstrip(".") == "disabled"


def wechat_pid() -> int | None:
    env = os.environ.copy()
    env["LC_ALL"] = "en_US.UTF-8"
    uid = str(os.getuid())
    for pat in ("MacOS/WeChat$", "MacOS/Weixin$", "MacOS/微信$"):
        try:
            out = subprocess.run(["pgrep", "-u", uid, "-f", pat], capture_output=True,
                                 text=True, env=env, timeout=10).stdout.split()
        except Exception:  # noqa: BLE001
            out = []
        for tok in out:
            try:
                return int(tok)
            except ValueError:
                continue
    return None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _quit_wechat(pid: int) -> None:
    for app_name in ("WeChat", "Weixin", "微信"):
        try:
            subprocess.run(["osascript", "-e", 'quit app "%s"' % app_name],
                           capture_output=True, timeout=30)
        except Exception:  # noqa: BLE001
            pass
        if not _pid_alive(pid):
            return
    for _ in range(100):
        if not _pid_alive(pid) or wechat_pid() is None:
            return
        time.sleep(0.2)
    try:
        os.kill(pid, 15)
    except OSError:
        return
    for _ in range(50):
        if not _pid_alive(pid):
            return
        time.sleep(0.1)


def _launch_wechat(old_pid: int | None = None) -> int | None:
    app = paths.find_app()
    targets = ([app] if app else []) + ["WeChat", "Weixin", "微信"]
    for target in targets:
        try:
            proc = subprocess.run(["open", "-a", target], capture_output=True, timeout=30)
            if proc.returncode == 0:
                break
        except Exception:  # noqa: BLE001
            continue
    for _ in range(600):          # 最多等 30s
        pid = wechat_pid()
        if pid and pid != old_pid:
            return pid
        time.sleep(0.05)
    return None


def _parse_keys(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    out: list[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for ln in f:
            s = ln.strip()
            if len(s) % 2 == 0 and re.fullmatch(r"[0-9a-f]{16,128}", s):
                out.append(s)
    return out


_KV_RE = re.compile(r"([a-zA-Z_]+)=([^\s]+)")
_DEFAULT_KDF_ROUNDS = (256000, 64000, 4000)


def _decode_stream(val) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _extract_stderr_lines(stderr_text: str, max_lines: int = 3) -> list[str]:
    lines = [ln.strip() for ln in stderr_text.splitlines() if ln.strip()]
    if not lines:
        return []
    err_lines = [ln for ln in lines if "error:" in ln.lower()]
    picked = err_lines if err_lines else lines[-max_lines:]
    return picked[:max_lines]


def _parse_wxcap_stats(wxcap_lines: list[str]) -> dict:
    stats: dict = {
        "locs": None,
        "no_locations": False,
        "proc_event": "",
        "exit_status": None,
        "hits": None,
        "keys": None,
        "skip_reg": None,
        "skip_len": None,
        "skip_mem": None,
        "end_reason": "",
    }
    for ln in wxcap_lines:
        s = ln.strip()
        kv = dict(_KV_RE.findall(s))
        if "WXCAP breakpoint " in s and "locs" in kv:
            try:
                stats["locs"] = int(kv["locs"])
            except ValueError:
                pass
            if stats["locs"] == 0:
                stats["no_locations"] = True
        if kv.get("warn") == "no_locations":
            stats["no_locations"] = True
            if stats["locs"] is None:
                stats["locs"] = 0
        if "proc_event" in kv:
            stats["proc_event"] = kv["proc_event"]
            if "status" in kv:
                try:
                    stats["exit_status"] = int(kv["status"])
                except ValueError:
                    pass
        if "WXCAP detached " in s:
            for field in ("hits", "keys", "skip_reg", "skip_len", "skip_mem"):
                if field in kv:
                    try:
                        stats[field] = int(kv[field])
                    except ValueError:
                        pass
            if "end" in kv:
                stats["end_reason"] = kv["end"]
    if not stats["proc_event"] and stats["end_reason"] in ("exited", "crashed", "detached"):
        stats["proc_event"] = stats["end_reason"]
    return stats


def _mask_hex_prefix(hx: str) -> str:
    if len(hx) >= 16:
        return hx[:8] + "…"
    return "***"


def capture(account, seconds: int = 45, restart: bool = True,
            keep_candidates: bool = True, verbose: bool = False) -> bytes | None:
    """返回 32 字节的数据库密钥；失败返回 None。

    ``keep_candidates`` 仅控制候选全部不匹配时是否打印提示语，向后兼容旧签名，
    绝不保留任何临时敏感文件。
    ``verbose`` 为 True 时输出脱敏的断点统计与逐候选校验失败细分原因。
    """
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 1:
        raise ValueError("seconds 必须为 >= 1 的整数：%r" % (seconds,))

    arch = platform.machine()
    if arch != "arm64":
        raise SystemExit("当前 CPU 架构为 %s，个人微信 lldb 寄存器断点仅支持 Apple Silicon (arm64)。" % (arch or "unknown"))

    if shutil.which("lldb") is None:
        raise SystemExit("找不到 lldb。请先安装 Xcode Command Line Tools：xcode-select --install")

    if not sip_disabled():
        print("!" * 68)
        print("SIP 当前是开启的，lldb 无法附加微信进程。")
        print("请先在恢复模式执行: csrutil disable   （取到密钥后可以再打开）")
        print("!" * 68)
        return None

    pid = wechat_pid()
    if restart:
        old_pid = pid
        if pid:
            print("[1/4] 退出微信（重新打开只为捕捉启动瞬间的密钥派生）…")
            _quit_wechat(pid)
        print("[2/4] 启动微信…")
        pid = _launch_wechat(old_pid=old_pid)
        if not pid:
            raise SystemExit("微信没能启动，请手动打开后重试。")
    elif not pid:
        raise SystemExit("微信没在运行，请先打开微信，或用 --restart 让脚本自动重启。")

    tmp = tempfile.mkdtemp(prefix="wxcap-")
    os.chmod(tmp, 0o700)
    try:
        out_path = os.path.join(tmp, "keys.txt")
        script_path = _validate_lldb_script_path(os.path.join(tmp, "wxcap_lldb.py"))
        _write_text_0600(script_path, _LLDB_SCRIPT.replace("{out}", repr(out_path)))

        print("[3/4] 附加进程 %d 并在 CCKeyDerivationPBKDF 上等 %ds（如弹出微信登录窗，请点「进入微信」）…" % (pid, seconds))
        cmd = ["lldb", "-p", str(pid), "-b",
               "-o", "command script import %s" % shlex.quote(script_path),
               "-o", "wxcap %d" % seconds,
               "-o", "quit"]
        wxcap_stats: dict = {}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 60)
        except subprocess.TimeoutExpired as exc:
            print("      lldb 等待超时（%ds），尝试解析已落盘的候选密钥…" % (seconds + 60))
            err_text = _decode_stream(getattr(exc, "stderr", ""))
            for ln in _extract_stderr_lines(err_text, max_lines=10 if verbose else 3):
                print("      lldb stderr: %s" % ln)
        else:
            stdout_text = _decode_stream(proc.stdout)
            stderr_text = _decode_stream(proc.stderr)
            hits = [ln for ln in stdout_text.splitlines() if "WXCAP" in ln]
            for ln in hits:
                print("      " + ln.strip())
            wxcap_stats = _parse_wxcap_stats(hits)

            has_stderr_error = "error:" in stderr_text.lower()
            if proc.returncode != 0:
                print("      [错误] lldb 异常退出（rc=%d）" % proc.returncode)
            if stderr_text.strip() and (proc.returncode != 0 or has_stderr_error or not hits):
                for ln in _extract_stderr_lines(stderr_text, max_lines=10 if verbose else 3):
                    print("      lldb stderr: %s" % ln)

            if wxcap_stats.get("no_locations"):
                print("      [告警] 断点 CCKeyDerivationPBKDF 未解析到任何位置（locs=0），可能缺少符号、进程未就绪或微信未调用该接口。")
            proc_event = wxcap_stats.get("proc_event") or ""
            if proc_event == "crashed":
                print("      [告警] 微信进程在抓密钥期间异常崩溃（crashed），请重试或检查调试环境。")
            elif proc_event == "exited":
                st_code = wxcap_stats.get("exit_status")
                st_suffix = ("，exit_status=%d" % st_code) if st_code is not None else ""
                print("      [告警] 微信进程在抓密钥期间提前退出（exited%s），请确认微信正常启动并保持运行。" % st_suffix)
            elif proc_event == "detached" and verbose:
                print("      [诊断] 微信进程提前分离（detached）。")

            if verbose and wxcap_stats:
                locs_s = str(wxcap_stats["locs"]) if wxcap_stats.get("locs") is not None else "未知"
                hits_s = str(wxcap_stats["hits"]) if wxcap_stats.get("hits") is not None else "未知"
                keys_s = str(wxcap_stats["keys"]) if wxcap_stats.get("keys") is not None else "未知"
                s_reg = str(wxcap_stats["skip_reg"]) if wxcap_stats.get("skip_reg") is not None else "0"
                s_len = str(wxcap_stats["skip_len"]) if wxcap_stats.get("skip_len") is not None else "0"
                s_mem = str(wxcap_stats["skip_mem"]) if wxcap_stats.get("skip_mem") is not None else "0"
                end_s = wxcap_stats.get("end_reason") or "未知"
                print(
                    "      [诊断] 断点统计：locs=%s，命中=%s，产出候选=%s，跳过(寄存器缺失=%s, 长度/指针无效=%s, 读内存失败=%s)，结束原因=%s"
                    % (locs_s, hits_s, keys_s, s_reg, s_len, s_mem, end_s)
                )

        candidates = _parse_keys(out_path)
        print("[4/4] 收到 %d 个候选，验证中…" % len(candidates))
        if verbose:
            db_diag = sqlcipher.diagnose_db_file(account.message_db)
            wal_s = ("有(%dB)" % db_diag["wal_size"]) if db_diag["has_wal"] else "无"
            shm_s = "有" if db_diag["has_shm"] else "无"
            print(
                "      [诊断] 目标验证库：格式=%s，大小=%dB，WAL=%s，SHM=%s%s"
                % (
                    db_diag["format"],
                    db_diag["size"],
                    wal_s,
                    shm_s,
                    ("，错误=%s" % db_diag["error"]) if db_diag["error"] else "",
                )
            )
            if candidates:
                len_desc = ", ".join(
                    "#%d:%dB(%s)" % (i + 1, len(hx) // 2, _mask_hex_prefix(hx))
                    for i, hx in enumerate(candidates)
                )
                print("      [诊断] 候选列表（共 %d 个，已脱敏）：%s" % (len(candidates), len_desc))

        # 用真实库验证，验证不过的不算数
        for idx, hx in enumerate(candidates, 1):
            try:
                kb = bytes.fromhex(hx)
            except ValueError:
                if verbose:
                    print("      [诊断] 候选 #%d：非合法十六进制，已跳过" % idx)
                continue
            to_try = []
            if len(kb) == 32:
                to_try.append(kb)
            elif len(kb) == 64:
                try:
                    to_try.append(bytes.fromhex(kb.decode("ascii")))
                except Exception:
                    pass
            if not to_try:
                if verbose:
                    print(
                        "      [诊断] 候选 #%d（%d B，前缀 %s）：非 32B 原始密钥或 64B ASCII hex，已跳过"
                        % (idx, len(kb), _mask_hex_prefix(hx))
                    )
                continue
            for raw in to_try:
                rounds = sqlcipher.best_rounds(account.message_db, raw)
                if rounds:
                    print("      命中：%s…（KDF 轮数 %d）" % (raw.hex()[:8], rounds))
                    return raw
                if verbose:
                    parts = []
                    for r in _DEFAULT_KDF_ROUNDS:
                        d = sqlcipher.diagnose_key(account.message_db, raw, r)
                        parts.append("%d→%s" % (r, d["reason"]))
                        if d["reason"] in ("unreadable", "plaintext", "empty", "truncated"):
                            break
                    print(
                        "      [诊断] 候选 #%d（%d B，前缀 %s）：验证未通过（%s）"
                        % (idx, len(kb), _mask_hex_prefix(raw.hex()), "，".join(parts))
                    )
        if candidates and keep_candidates:
            print("      候选都不匹配当前库，可能是别的应用的 PBKDF2 调用。")
        return None
    finally:
        try:
            shutil.rmtree(tmp)
        except Exception as exc:  # noqa: BLE001
            print("      [警告] 清理临时目录失败（请手动删除敏感残留）：%s (%s)" % (tmp, exc))
