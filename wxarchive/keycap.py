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
    kdf_hit_at = None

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
            return False
        x1 = r_x1.GetValueAsUnsigned()
        x2 = r_x2.GetValueAsUnsigned()
        rounds = r_w6.GetValueAsUnsigned() & 0xFFFFFFFF
        if not x1 or not (8 <= x2 <= 128):
            return False
        process = frame.GetThread().GetProcess()
        err = lldb.SBError()
        data = process.ReadMemory(x1, x2, err)
        if not err.Success() or not data:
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
    print("WXCAP breakpoint id=%d locs=%d" % (bp.GetID(), bp.GetNumLocations()), flush=True)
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
                break
            if listener.WaitForEvent(1, ev):
                if lldb.SBProcess.EventIsProcessEvent(ev):
                    st = lldb.SBProcess.GetStateFromEvent(ev)
                    if st in (lldb.eStateExited, lldb.eStateDetached, lldb.eStateCrashed):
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
        print("WXCAP detached hits=%d keys=%d" % (C.hits, len(C.keys)), flush=True)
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


def capture(account, seconds: int = 45, restart: bool = True,
            keep_candidates: bool = True) -> bytes | None:
    """返回 32 字节的数据库密钥；失败返回 None。

    ``keep_candidates`` 仅控制候选全部不匹配时是否打印提示语，向后兼容旧签名，
    绝不保留任何临时敏感文件。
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
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 60)
        except subprocess.TimeoutExpired:
            print("      lldb 等待超时（%ds），尝试解析已落盘的候选密钥…" % (seconds + 60))
        else:
            hits = [ln for ln in proc.stdout.splitlines() if "WXCAP" in ln]
            for ln in hits:
                print("      " + ln.strip())
            if not hits and proc.stderr.strip():
                print("      lldb stderr: %s" % proc.stderr.strip().splitlines()[-1])

        candidates = _parse_keys(out_path)
        print("[4/4] 收到 %d 个候选，验证中…" % len(candidates))

        # 用真实库验证，验证不过的不算数
        for hx in candidates:
            try:
                kb = bytes.fromhex(hx)
            except ValueError:
                continue
            to_try = []
            if len(kb) == 32:
                to_try.append(kb)
            elif len(kb) == 64:
                try:
                    to_try.append(bytes.fromhex(kb.decode("ascii")))
                except Exception:
                    pass
            for raw in to_try:
                rounds = sqlcipher.best_rounds(account.message_db, raw)
                if rounds:
                    print("      命中：%s…（KDF 轮数 %d）" % (raw.hex()[:8], rounds))
                    return raw
        if candidates and keep_candidates:
            print("      候选都不匹配当前库，可能是别的应用的 PBKDF2 调用。")
        return None
    finally:
        try:
            shutil.rmtree(tmp)
        except Exception as exc:  # noqa: BLE001
            print("      [警告] 清理临时目录失败（请手动删除敏感残留）：%s (%s)" % (tmp, exc))
