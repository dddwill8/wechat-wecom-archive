"""命令行入口：``python3 -m wxarchive [-p {wechat,wecom}] <命令>``。

个人微信（默认，保持原有习惯完全不变）：

    python3 -m wxarchive run
    python3 -m wxarchive doctor

企业微信（``-p wecom``，密钥共用 ``wecom_data/keys.json``，归档按企业账号隔离在 ``wecom_data/<vid>/``）：

    python3 -m wxarchive -p wecom doctor
    python3 -m wxarchive -p wecom key                  # 临时关一次 SIP，一次扫出所有已加载企业的密钥
    python3 -m wxarchive -p wecom run --no-capture     # 日常增量同步（默认选消息量最大的账号）
    python3 -m wxarchive -p wecom run --all --no-capture   # 一次性更新所有已缓存密钥的企业账号
    python3 -m wxarchive -p wecom --vid <账号ID> search 关键词
    python3 -m wxarchive -p wecom --vid <账号ID> md --talker "项目群"
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from typing import List, Optional, Tuple

from . import archive as archive_mod
from . import keycap, media as media_mod, paths, sqlcipher, viewer
from .wecom import builder as wecom_builder
from .wecom import crypto as wecom_crypto
from .wecom import keycap as wecom_keycap
from .wecom import paths as wecom_paths


# ------------------------------------------------------------------ 工作目录与密钥文件

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _is_safe_single_segment(name: str) -> bool:
    if not isinstance(name, str) or not name:
        return False
    if "\x00" in name or "/" in name or "\\" in name:
        return False
    if name in (".", "..") or os.path.isabs(name):
        return False
    return True


def _clean_term_line(val) -> str:
    return archive_mod.sanitize_terminal_text(val).replace("\n", " ")


def workdir(path: Optional[str]) -> str:
    raw = path or os.environ.get("WXARCHIVE_DIR") or "wxarchive_data"
    base = os.path.abspath(os.path.expanduser(raw))
    archive_mod.ensure_dir_0700(base, chmod_if_existing=False)
    for sub in ("decrypted", "media"):
        archive_mod.ensure_dir_0700(os.path.join(base, sub), chmod_if_existing=True)
    return base


def wecom_rootdir(path: Optional[str]) -> str:
    raw = path or os.environ.get("WECOM_ARCHIVE_DIR") or "wecom_data"
    base = os.path.abspath(os.path.expanduser(raw))
    archive_mod.ensure_dir_0700(base, chmod_if_existing=False)
    return base


def wecom_account_dir(root_base: str, vid: str) -> str:
    adir = os.path.join(os.path.expanduser(root_base), vid)
    archive_mod.ensure_dir_0700(adir, chmod_if_existing=False)
    for sub in ("decrypted", "media"):
        archive_mod.ensure_dir_0700(os.path.join(adir, sub), chmod_if_existing=True)
    return adir


def keys_file(base: str) -> str:
    return os.path.join(base, "keys.json")


def _backup_corrupt_keys(base: str, raw_bytes: bytes) -> str:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base_name = "keys.json.bak.%s" % stamp
    idx = 0
    while True:
        cand = os.path.join(base, base_name if idx == 0 else "%s.%d" % (base_name, idx))
        try:
            fd = os.open(cand, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            idx += 1
            continue
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(raw_bytes)
                f.flush()
                os.fsync(f.fileno())
            return cand
        except BaseException:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(cand)
            except OSError:
                pass
            raise


def load_keys(base: str) -> dict:
    p = keys_file(base)
    if os.path.islink(p):
        raise SystemExit("拒绝读取软链接密钥文件：%s" % p)
    if os.path.isdir(p):
        raise SystemExit("密钥路径是目录而非文件：%s" % p)
    if not os.path.exists(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        print("告警：密钥文件损坏或无法读取（%s）：%s，已忽略缓存。" % (p, exc))
        return {}
    if not isinstance(data, dict):
        print("告警：密钥文件顶层格式异常（%s，期望 JSON 对象），已忽略缓存。" % p)
        return {}
    return data


def _parse_wx_key_record(rec) -> Optional[Tuple[bytes, int, str]]:
    """校验个人微信单账号密钥记录；非法时打印中文告警并返回 None。"""
    if rec is None:
        return None
    if not isinstance(rec, dict):
        print("告警：keys.json 中的账号密钥记录格式异常（非 JSON 对象），已忽略。")
        return None
    raw_key = rec.get("db_key")
    if not raw_key:
        return None
    if not isinstance(raw_key, str) or not _HEX64_RE.fullmatch(raw_key):
        print("告警：keys.json 中的 db_key 非法（需为 64 位十六进制字符串），已忽略。")
        return None
    raw_rounds = rec.get("kdf_rounds", 256000)
    if raw_rounds is None:
        rounds = 256000
    elif isinstance(raw_rounds, bool) or not isinstance(raw_rounds, int) or raw_rounds <= 0:
        print("告警：keys.json 中的 kdf_rounds 非法（%r），已回退默认值 256000。" % (raw_rounds,))
        rounds = 256000
    else:
        rounds = raw_rounds
    return bytes.fromhex(raw_key), rounds, raw_key


def save_keys(base: str, data: dict) -> None:
    archive_mod.ensure_dir_0700(base, chmod_if_existing=False)
    p = keys_file(base)
    if os.path.islink(p):
        raise SystemExit("拒绝覆盖软链接密钥文件：%s" % p)
    if os.path.isdir(p):
        raise SystemExit("密钥路径是目录，无法写入：%s" % p)
    if os.path.isfile(p):
        corrupt_raw: Optional[bytes] = None
        try:
            with open(p, "rb") as rf:
                raw_bytes = rf.read()
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(parsed, dict):
                corrupt_raw = raw_bytes
        except (OSError, UnicodeDecodeError, ValueError):
            try:
                with open(p, "rb") as rf:
                    corrupt_raw = rf.read()
            except OSError:
                corrupt_raw = None
        if corrupt_raw is not None:
            bak_path = _backup_corrupt_keys(base, corrupt_raw)
            print("已将损坏的原密钥文件备份到：%s（权限 600）" % bak_path)

    fd, tmp_path = tempfile.mkstemp(dir=base, prefix=".keys-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, p)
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


def _fts5_status() -> str:
    con = None
    try:
        con = sqlite3.connect(":memory:")
        con.execute("create virtual table t using fts5(a, tokenize='trigram')")
        return "ok（含 trigram，可中文子串检索）"
    except Exception as exc:  # noqa: BLE001
        return "不可用：%s" % exc
    finally:
        if con is not None:
            con.close()


# ================================================================== 个人微信子命令

def _wx_doctor(args) -> int:
    base = workdir(args.workdir)
    print("== 环境（个人微信） ==")
    print("  微信客户端        %s" % (paths.find_app() or "未找到（可继续，但取密钥需要它）"))
    arch = platform.machine()
    print("  CPU 架构          %s" % ("arm64" if arch == "arm64" else "%s（个人微信 lldb 抓密钥仅支持 arm64）" % (arch or "unknown")))
    print("  SIP               %s" % keycap.sip_status())
    if shutil.which("lldb") is None:
        lldb_status = "缺失 → xcode-select --install"
    elif not keycap.sip_disabled():
        lldb_status = "已安装（需关闭 SIP 才能附加进程）"
    else:
        lldb_status = "ok"
    print("  lldb              %s" % lldb_status)
    try:
        import Crypto  # noqa: F401
        print("  pycryptodome      ok")
    except ImportError:
        print("  pycryptodome      缺失 → pip install -r requirements.txt")
    try:
        import zstandard  # noqa: F401
        print("  zstandard         ok")
    except ImportError:
        print("  zstandard         缺失 → pip install -r requirements.txt")
    print("  sqlite FTS5       %s" % _fts5_status())

    print("\n== 账号 ==")
    accts = paths.find_accounts()
    if not accts:
        print("  没有找到 4.x 数据目录")
        return 1
    for a in accts:
        dbs = a.db_files()
        print("  %s" % a.wxid)
        print("      数据目录   %s" % a.root)
        print("      数据库     %d 个" % len(dbs))
        shards = a.message_dbs()
        print("      消息库     %s" % ("ok（%d 个分片）" % len(shards) if shards else "缺失"))
        print("      媒体 code  %s" % a.media_code())

    acc = paths.pick_account(args.wxid)
    print("\n== 密钥 ==")
    keys = load_keys(base)
    parsed = _parse_wx_key_record(keys.get(acc.wxid))
    if parsed is not None:
        key_bytes, rounds, key_hex = parsed
        ok = sqlcipher.test_key(acc.message_db, key_bytes, rounds)
        print("  数据库密钥       %s（%s）" % ("有效" if ok else "已失效，需要重新抓", key_hex[:8] + "…"))
    else:
        print("  数据库密钥       未抓取（运行 `python3 -m wxarchive key`）")

    mk = media_mod.derive_media_key(acc)
    if mk:
        print("  媒体密钥         code=%d xor=0x%02x（可从 kvcomm 离线派生）" % (mk.code, mk.xor))
    else:
        print("  媒体密钥         派生失败（没有 V2 样本文件？）")

    print("\n== 归档 ==")
    adb = os.path.join(base, "archive.db")
    _print_archive_summary(adb)
    return 0


def _print_archive_summary(adb: str, indent: str = "  ") -> None:
    if os.path.islink(adb):
        print("%s归档库为软链接，已跳过读取（%s）" % (indent, adb))
        return
    if os.path.isdir(adb):
        print("%s归档库路径异常（是目录而非文件：%s）" % (indent, adb))
        return
    if os.path.exists(adb):
        con = None
        try:
            con = sqlite3.connect(adb)
            n = con.execute("select count(*) from messages").fetchone()[0]
            s = con.execute("select count(*) from sessions").fetchone()[0]
            print("%s消息 / 会话      %d / %d" % (indent, n, s))
            for kind, c in con.execute("select kind,count(*) from messages group by kind order by 2 desc"):
                print("%s    %-8s %d" % (indent, kind, c))
        except sqlite3.Error as exc:
            print("%s归档库无法读取（%s）：%s" % (indent, adb, exc))
        finally:
            if con is not None:
                con.close()
    else:
        print("%s还没有归档" % indent)


def _wx_key(args) -> int:
    base = workdir(args.workdir)
    acc = paths.pick_account(args.wxid)
    print("账号：%s" % acc.wxid)
    key = keycap.capture(acc, seconds=args.seconds, restart=not args.no_restart)
    if not key:
        print("\n没抓到可用的密钥。常见原因：")
        print("  · SIP 没关（csrutil status 应为 disabled）")
        print("  · 断点挂上之前微信已经打开了库 → 换 --seconds 60 再试")
        print("  · 微信版本改了 KDF 实现 → 需要重新逆向")
        return 1
    rounds = sqlcipher.best_rounds(acc.message_db, key) or 256000
    keys = load_keys(base)
    keys[acc.wxid] = {
        "db_key": key.hex(),
        "kdf_rounds": rounds,
        "captured_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_keys(base, keys)
    print("已保存到 %s（权限 600）" % keys_file(base))
    return 0


def _wx_decrypt(args) -> int:
    base = workdir(args.workdir)
    acc = paths.pick_account(args.wxid)
    parsed = _parse_wx_key_record(load_keys(base).get(acc.wxid))
    if parsed is None:
        print("还没有可用密钥，先运行：python3 -m wxarchive key")
        return 1
    key, rounds, _key_hex = parsed
    if not sqlcipher.test_key(acc.message_db, key, rounds):
        print("缓存的密钥失效了（微信可能改过库），请重新抓：python3 -m wxarchive key")
        return 1
    ok, failed = sqlcipher.decrypt_storage(acc.db_storage, os.path.join(base, "decrypted"), key, rounds)
    print("解密完成：%d 个成功，%d 个失败" % (ok, len(failed)))
    return 0 if ok else 1


def _wx_export(args) -> int:
    base = workdir(args.workdir)
    acc = paths.pick_account(args.wxid)
    dec = os.path.join(base, "decrypted")
    if not paths.find_message_shards(os.path.join(dec, "message")):
        print("还没有解密后的库，先运行：python3 -m wxarchive decrypt")
        return 1
    mk = media_mod.derive_media_key(acc)
    if mk:
        print("媒体密钥：code=%d（离线派生成功）" % mk.code)
    else:
        print("媒体密钥派生失败，图片只能保留 .dat 原文件")

    adb = os.path.join(base, "archive.db")
    with archive_mod.Builder(acc, dec, base, adb, media_key=mk,
                             max_media_mb=args.max_media_mb) as b:
        st = b.run()
        n = b.export_jsonl(os.path.join(base, "export.jsonl"))
        m = b.export_markdown(os.path.join(base, "chats.md"))
    html = viewer.build(adb, os.path.join(base, "index.html"), limit=args.viewer_limit)
    print("新增 %d 条，跳过重复 %d 条；媒体命中 %d，缺失 %d，超出体积上限未拷贝 %d"
          % (st["new"], st["dup"], st["media_ok"], st["media_miss"], st["media_skipped"]))
    print("导出：%s（%d 条）  %s（%d 个会话）  %s" % (
        os.path.join(base, "export.jsonl"), n, os.path.join(base, "chats.md"), m, html))
    return 0


def _wx_run(args) -> int:
    base = workdir(args.workdir)
    acc = paths.pick_account(args.wxid)
    print("账号：%s" % acc.wxid)

    parsed = _parse_wx_key_record(load_keys(base).get(acc.wxid))
    key: Optional[bytes] = None
    rounds = 256000
    if parsed is not None:
        cand_key, cand_rounds, cand_hex = parsed
        if sqlcipher.test_key(acc.message_db, cand_key, cand_rounds):
            key, rounds = cand_key, cand_rounds
            print("复用已保存的密钥（%s…）" % cand_hex[:8])

    if key is None:
        if args.no_capture:
            print("没有可用密钥，且指定了 --no-capture")
            return 1
        if args.no_restart:
            print("需要抓取数据库密钥（不重启微信，请确保微信正在运行）…")
        else:
            print("需要抓取数据库密钥（微信会被自动重启一次）…")
        key = keycap.capture(acc, seconds=args.seconds, restart=not args.no_restart)
        if not key:
            return 1
        rounds = sqlcipher.best_rounds(acc.message_db, key) or 256000
        keys = load_keys(base)
        keys[acc.wxid] = {"db_key": key.hex(), "kdf_rounds": rounds,
                          "captured_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        save_keys(base, keys)

    print("\n解密数据库…")
    ok, failed = sqlcipher.decrypt_storage(acc.db_storage, os.path.join(base, "decrypted"), key, rounds)
    print("  %d 个库解密成功，%d 个失败" % (ok, len(failed)))
    if not ok:
        print("解密失败：没有任何数据库成功解密，已中止后续导出。")
        return 1

    print("\n媒体与入库…")
    mk = media_mod.derive_media_key(acc)
    print("  媒体密钥：%s" % (("code=%d" % mk.code) if mk else "派生失败"))
    adb = os.path.join(base, "archive.db")
    with archive_mod.Builder(acc, os.path.join(base, "decrypted"), base, adb,
                             media_key=mk, max_media_mb=args.max_media_mb) as b:
        st = b.run()
        n = b.export_jsonl(os.path.join(base, "export.jsonl"))
        m = b.export_markdown(os.path.join(base, "chats.md"))
    html = viewer.build(adb, os.path.join(base, "index.html"), limit=args.viewer_limit)
    print("  新增 %d 条，重复 %d 条；媒体命中 %d，缺失 %d，超限未拷贝 %d"
          % (st["new"], st["dup"], st["media_ok"], st["media_miss"], st["media_skipped"]))
    print("\n完成：")
    print("  浏览界面  %s" % html)
    print("  JSONL     %s（%d 条）" % (os.path.join(base, "export.jsonl"), n))
    print("  Markdown  %s（%d 个会话）" % (os.path.join(base, "chats.md"), m))
    print("  数据库    %s" % adb)
    return 0


# ================================================================== 企业微信子命令

def _wecom_merge_captured_keys(root_base: str, captured: dict) -> dict:
    keys = load_keys(root_base)
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    for vid, slot in captured.items():
        cur = keys.get(vid) if isinstance(keys.get(vid), dict) else {}
        cur.update(slot)
        cur["captured_at"] = now_str
        keys[vid] = cur
    save_keys(root_base, keys)
    return keys


def _wecom_doctor(args) -> int:
    root_base = wecom_rootdir(args.workdir)
    app = wecom_paths.find_app()
    ver = wecom_paths.app_version(app) if app else ""
    pid = wecom_keycap.wecom_pid()
    print("== 环境（企业微信） ==")
    print("  企微客户端        %s" % (("%s (v%s)" % (app, ver)) if (app and ver) else (app or "未找到")))
    print("  运行状态          %s" % (("运行中 (PID=%d)" % pid) if pid else "未运行"))
    print("  SIP               %s" % keycap.sip_status())
    print("  lldb / clang      %s / %s" % (
        "ok" if shutil.which("lldb") else "缺失",
        "ok" if shutil.which("clang") else "缺失",
    ))
    try:
        import Crypto  # noqa: F401
        print("  pycryptodome      ok")
    except ImportError:
        print("  pycryptodome      缺失 → pip install -r requirements.txt")
    print("  sqlite FTS5       %s" % _fts5_status())
    print("  工作根目录        %s" % root_base)

    accts = wecom_paths.find_accounts()
    if not accts:
        print("\n== 企业账号 ==\n  未找到企业微信 5.x 本地容器目录")
        return 1

    keys = load_keys(root_base)
    default_acc = wecom_paths.pick_account(args.wxid, prefer_keys=keys)

    print("\n== 企业账号（共 %d 个） ==" % len(accts))
    for a in accts:
        rec = keys.get(a.vid)
        cands = wecom_crypto.extract_candidate_keys(rec)
        db_ok = bool(wecom_crypto.match_key_for_db(a.message_db, cands))
        prof_ok = bool(a.profile_info_db and wecom_crypto.match_key_for_db(a.profile_info_db, cands))
        active_tag = " [当前在线 WAL]" if a.has_active_wal() else ""
        pick_tag = " ★默认目标" if a.vid == default_acc.vid else ""
        mtime_s = (
            datetime.datetime.fromtimestamp(a.latest_mtime()).strftime("%Y-%m-%d %H:%M")
            if a.latest_mtime() > 0 else "未知"
        )
        key_parts = []
        if db_ok:
            key_parts.append("主库有效")
        if prof_ok:
            key_parts.append("Profile库有效")
        key_status = " + ".join(key_parts) if key_parts else ("已失效" if cands else "未抓取")

        adb = os.path.join(root_base, a.vid, "archive.db")
        arch_status = "未归档"
        if os.path.isfile(adb):
            con = None
            try:
                con = sqlite3.connect(adb)
                mcnt = con.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
                scnt = con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
                arch_status = "%d 条消息 / %d 个会话" % (mcnt, scnt)
            except sqlite3.Error:
                arch_status = "库无法读取"
            finally:
                if con is not None:
                    con.close()

        print("  vid=%s%s%s" % (a.vid, active_tag, pick_tag))
        print("      Profile    %s（会话名快照 %d 个）" % (a.profile_id or "未绑定", len(a.conv_name_hints())))
        print("      消息库体积 %.2f MB · 最近活跃 %s" % (a.msg_storage_size() / 1e6, mtime_s))
        print("      密钥状态   %s" % key_status)
        print("      归档状态   %s" % arch_status)

    print("\n== 密钥缓存文件 ==")
    print("  %s（已记录 %d 个账号）" % (keys_file(root_base), len(keys)))
    return 0


def _wecom_key(args) -> int:
    root_base = wecom_rootdir(args.workdir)
    accts = wecom_paths.find_accounts()
    if not accts:
        print("未找到任何本地企业微信账号。")
        return 1
    captured = wecom_keycap.capture_all(accts, max_mb=args.max_dump_mb)
    if not captured:
        print("\n未提取到可用密钥。常见原因：")
        print("  · SIP 尚未关闭（`csrutil status` 需为 disabled）")
        print("  · 企业微信未登录运行（建议先打开企业微信，左侧切换加载需要归档的企业）")
        return 1
    keys = _wecom_merge_captured_keys(root_base, captured)
    print("\n已更新密钥池：%s（权限 600）" % keys_file(root_base))
    for vid in sorted(captured):
        roles = [k for k in ("db_key", "profile_key") if captured[vid].get(k)]
        print("  · 账号 %s 已解锁（%s）" % (vid, ", ".join(roles)))
    if args.wxid and args.wxid not in keys:
        print("  ⚠ 你指定的账号 %s 本次不在企微进程内存中；请在企微切换到该企业后重跑一次 key。" % args.wxid)
    return 0


def _wecom_select_targets(args, root_base: str, keys: dict) -> List[wecom_paths.WeComAccount]:
    accts = wecom_paths.find_accounts()
    if getattr(args, "all", False):
        unlocked = [a for a in accts if wecom_crypto.account_has_valid_key(a, keys.get(a.vid))]
        if not unlocked:
            raise SystemExit("keys.json 中尚无任何已解锁的企业账号，请先运行：python3 -m wxarchive -p wecom key")
        return unlocked
    return [wecom_paths.pick_account(args.wxid, prefer_keys=keys)]


def _wecom_decrypt(args) -> int:
    root_base = wecom_rootdir(args.workdir)
    keys = load_keys(root_base)
    targets = _wecom_select_targets(args, root_base, keys)
    any_ok = False
    for acc in targets:
        rec = keys.get(acc.vid)
        if not wecom_crypto.account_has_valid_key(acc, rec):
            print("账号 %s 尚无有效密钥，请先在企微登录该企业并运行：python3 -m wxarchive -p wecom key" % acc.vid)
            continue
        adir = wecom_account_dir(root_base, acc.vid)
        print("== 解密企业账号 %s ==" % acc.vid)
        ok, failed = wecom_crypto.decrypt_account(acc, os.path.join(adir, "decrypted"), rec)
        print("  解密完成：%d 个成功，%d 个失败" % (ok, len(failed)))
        if ok:
            any_ok = True
    return 0 if any_ok else 1


def _wecom_export_one(acc: wecom_paths.WeComAccount, adir: str, max_media_mb: int,
                      viewer_limit: int = 0) -> int:
    dec = os.path.join(adir, "decrypted")
    data_msg = os.path.join(dec, "data", "message.db")
    prof_msg = os.path.join(dec, "profile", "Messages1", "Info.db")
    if not os.path.isfile(data_msg) and not os.path.isfile(prof_msg):
        print("账号 %s 还没有解密后的消息库，先运行 decrypt" % acc.vid)
        return 1
    adb = os.path.join(adir, "archive.db")
    with wecom_builder.WeComBuilder(acc, dec, adir, adb, max_media_mb=max_media_mb) as b:
        st = b.run()
        n = b.export_jsonl(os.path.join(adir, "export.jsonl"))
        m = b.export_markdown(os.path.join(adir, "chats.md"))
    html = viewer.build(adb, os.path.join(adir, "index.html"), limit=viewer_limit)
    print("  新增 %d 条，重复 %d 条；附件命中 %d，未缓存 %d，超限未拷贝 %d"
          % (st["new"], st["dup"], st["media_ok"], st["media_miss"], st["media_skipped"]))
    print("  浏览界面  %s" % html)
    print("  JSONL     %s（%d 条）" % (os.path.join(adir, "export.jsonl"), n))
    print("  Markdown  %s（%d 个会话）" % (os.path.join(adir, "chats.md"), m))
    print("  数据库    %s" % adb)
    return 0


def _wecom_export(args) -> int:
    root_base = wecom_rootdir(args.workdir)
    keys = load_keys(root_base)
    if getattr(args, "all", False):
        accts = [
            a for a in wecom_paths.find_accounts()
            if os.path.isdir(os.path.join(root_base, a.vid, "decrypted"))
        ]
        if not accts:
            print("尚无任何已解密的企业账号目录。")
            return 1
    else:
        accts = [wecom_paths.pick_account(args.wxid, prefer_keys=keys)]
    rc = 0
    for acc in accts:
        print("== 归档导出企业账号 %s ==" % acc.vid)
        adir = wecom_account_dir(root_base, acc.vid)
        if _wecom_export_one(acc, adir, args.max_media_mb, viewer_limit=args.viewer_limit) != 0:
            rc = 1
    return rc


def _wecom_run(args) -> int:
    root_base = wecom_rootdir(args.workdir)
    keys = load_keys(root_base)
    accts_all = wecom_paths.find_accounts()
    if not accts_all:
        print("没有找到企业微信本地数据目录。")
        return 1

    # 判断是否需要先抓密钥
    need_capture = False
    if getattr(args, "all", False):
        unlocked = [a for a in accts_all if wecom_crypto.account_has_valid_key(a, keys.get(a.vid))]
        if not unlocked:
            need_capture = True
    else:
        target = wecom_paths.pick_account(args.wxid, prefer_keys=keys)
        if not wecom_crypto.account_has_valid_key(target, keys.get(target.vid)):
            need_capture = True

    if need_capture:
        if args.no_capture:
            print("没有可用的缓存密钥，且指定了 --no-capture（请先运行 `python3 -m wxarchive -p wecom key`）")
            return 1
        print("需要提取企业微信数据库密钥（无需重启企微，直接扫描当前运行进程）…")
        captured = wecom_keycap.capture_all(accts_all, max_mb=args.max_dump_mb)
        if not captured:
            return 1
        keys = _wecom_merge_captured_keys(root_base, captured)

    targets = _wecom_select_targets(args, root_base, keys)
    any_ok = False
    for acc in targets:
        rec = keys.get(acc.vid)
        if not wecom_crypto.account_has_valid_key(acc, rec):
            print("账号 %s 仍无有效密钥（请在企微切换到该企业后重新运行 key）" % acc.vid)
            continue
        adir = wecom_account_dir(root_base, acc.vid)
        print("\n================ 企业微信账号 %s ================" % acc.vid)
        print("复用已缓存密钥，解密数据库（含 WAL 合并）…")
        ok, failed = wecom_crypto.decrypt_account(acc, os.path.join(adir, "decrypted"), rec)
        print("  %d 个库处理成功，%d 个未解开" % (ok, len(failed)))
        if not ok:
            continue
        print("\n附件匹配与归一化入库…")
        if _wecom_export_one(acc, adir, args.max_media_mb, viewer_limit=args.viewer_limit) == 0:
            any_ok = True
    return 0 if any_ok else 1


def _resolve_archive_base(args) -> str:
    """为 search / list / md 解析最终含 archive.db 的目录（兼容个人微信与企微子目录）。"""
    if args.platform != "wecom":
        return workdir(args.workdir)

    root_base = wecom_rootdir(args.workdir)
    root_adb = os.path.join(root_base, "archive.db")
    # 若用户显式把 -w 指到了具体某个 <vid> 目录（自身已包含非软链 archive.db），直接使用
    if not os.path.islink(root_adb) and os.path.isfile(root_adb) and (
        not args.wxid or os.path.basename(root_base) == args.wxid
    ):
        return root_base

    if args.wxid:
        if not _is_safe_single_segment(args.wxid):
            raise SystemExit("非法的企业微信账号 ID：%s" % _clean_term_line(args.wxid))
        cand_dir = os.path.join(root_base, args.wxid)
        cand_adb = os.path.join(cand_dir, "archive.db")
        if (
            not os.path.islink(cand_dir)
            and os.path.isdir(cand_dir)
            and not os.path.islink(cand_adb)
            and os.path.isfile(cand_adb)
        ):
            return cand_dir
        acc = wecom_paths.pick_account(args.wxid, prefer_keys=load_keys(root_base))
        return os.path.join(root_base, acc.vid)

    # 未指定 --vid：优先在已生成非软链 archive.db 的真实子目录中选消息数最多的账号
    candidates = []
    for entry in sorted(os.listdir(root_base)):
        entry_dir = os.path.join(root_base, entry)
        if os.path.islink(entry_dir) or not os.path.isdir(entry_dir):
            continue
        adb = os.path.join(entry_dir, "archive.db")
        if os.path.islink(adb) or not os.path.isfile(adb):
            continue
        con = None
        try:
            con = sqlite3.connect(adb)
            cnt = con.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        except sqlite3.Error:
            cnt = 0
        finally:
            if con is not None:
                con.close()
        candidates.append((cnt, entry, entry_dir))
    if candidates:
        candidates.sort(reverse=True)
        chosen = candidates[0]
        if len(candidates) > 1:
            print("（提示：当前默认使用企业账号 %s；如需切换可加 --vid <账号ID>）" % _clean_term_line(chosen[1]))
        return chosen[2]

    acc = wecom_paths.pick_account(None, prefer_keys=load_keys(root_base))
    return os.path.join(root_base, acc.vid)


# ================================================================== 路由分发与通用查询子命令

def cmd_doctor(args) -> int:
    return _wecom_doctor(args) if args.platform == "wecom" else _wx_doctor(args)


def cmd_key(args) -> int:
    return _wecom_key(args) if args.platform == "wecom" else _wx_key(args)


def cmd_decrypt(args) -> int:
    return _wecom_decrypt(args) if args.platform == "wecom" else _wx_decrypt(args)


def cmd_export(args) -> int:
    return _wecom_export(args) if args.platform == "wecom" else _wx_export(args)


def cmd_run(args) -> int:
    return _wecom_run(args) if args.platform == "wecom" else _wx_run(args)


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def cmd_search(args) -> int:
    if "\x00" in (args.keyword or ""):
        print("关键词不能包含非法空字符（NUL）")
        return 1
    base = _resolve_archive_base(args)
    adb = os.path.join(base, "archive.db")
    if os.path.isdir(adb):
        print("归档数据库路径异常（是目录而非文件）：%s" % adb)
        return 1
    if not os.path.exists(adb):
        hint = "python3 -m wxarchive -p wecom run" if args.platform == "wecom" else "python3 -m wxarchive run"
        print("还没有归档（%s），先运行 %s" % (adb, hint))
        return 1
    kw_stripped = args.keyword.strip()
    if not kw_stripped:
        print("\n共 0 条")
        return 0
    con = None
    like_pat = "%%%s%%" % _escape_like(kw_stripped)
    like_sql = (
        "select ts, talker_name, sender_name, is_self, kind, text, quoted, media_path from messages"
        " where (text like ? escape '\\' or quoted like ? escape '\\'"
        " or talker_name like ? escape '\\')"
        " order by ts desc, rowid desc limit ?"
    )
    try:
        con = sqlite3.connect(adb)
        con.row_factory = sqlite3.Row
        if len(kw_stripped) < 3:
            rows = con.execute(like_sql, (like_pat, like_pat, like_pat, args.limit)).fetchall()
        else:
            kw = kw_stripped.replace('"', '""')
            fts_sql = (
                "select m.ts, m.talker_name, m.sender_name, m.is_self, m.kind,"
                " m.text, m.quoted, m.media_path"
                " from msg_fts f join messages m on m.uid = f.uid"
                " where msg_fts match ? order by m.ts desc, m.rowid desc limit ?"
            )
            try:
                rows = con.execute(fts_sql, ('"%s"' % kw, args.limit)).fetchall()
            except sqlite3.OperationalError:
                rows = con.execute(like_sql, (like_pat, like_pat, like_pat, args.limit)).fetchall()
    except sqlite3.Error as exc:
        print("归档数据库无法读取（%s）：%s" % (adb, exc))
        return 1
    finally:
        if con is not None:
            con.close()
    for r in rows:
        t_str = archive_mod._safe_fmt_ts(r["ts"], "%Y-%m-%d %H:%M:%S", fallback="未知")
        tname = _clean_term_line(r["talker_name"] or "")
        who = "我" if r["is_self"] else _clean_term_line(r["sender_name"] or "")
        text_raw = (r["text"] or "").strip()
        quoted_raw = (r["quoted"] or "").strip()
        text_out = _clean_term_line(r["text"] or "")[:160]
        print("[%s] %s · %s：%s" % (t_str, tname, who, text_out))
        if quoted_raw and quoted_raw != text_raw:
            print("        ↳ 引用：%s" % _clean_term_line(quoted_raw)[:160])
        if r["media_path"]:
            print("        → %s" % _clean_term_line(r["media_path"]))
    print("\n共 %d 条" % len(rows))
    return 0


def cmd_list(args) -> int:
    base = _resolve_archive_base(args)
    adb = os.path.join(base, "archive.db")
    if os.path.isdir(adb):
        print("归档数据库路径异常（是目录而非文件）：%s" % adb)
        return 1
    if not os.path.exists(adb):
        hint = "python3 -m wxarchive -p wecom run" if args.platform == "wecom" else "python3 -m wxarchive run"
        print("还没有归档（%s），先运行 %s" % (adb, hint))
        return 1
    con = None
    try:
        con = sqlite3.connect(adb)
        rows = con.execute(
            "select talker,name,msg_count,first_ts,last_ts from sessions order by last_ts desc"
        ).fetchall()
    except sqlite3.Error as exc:
        print("归档数据库无法读取（%s）：%s" % (adb, exc))
        return 1
    finally:
        if con is not None:
            con.close()
    for talker, name, cnt, first, last in rows:
        tk_s = _clean_term_line(talker or "")
        nm_s = _clean_term_line(name or talker or "")
        print("%-28s %-20s %5d 条  %s ~ %s" % (
            nm_s[:26], tk_s[:20], int(cnt or 0),
            archive_mod._safe_fmt_ts(first, "%Y-%m-%d", fallback="未知"),
            archive_mod._safe_fmt_ts(last, "%Y-%m-%d", fallback="未知")))
    return 0


def cmd_md(args) -> int:
    if args.talker and "\x00" in args.talker:
        print("会话筛选条件不能包含非法空字符（NUL）")
        return 1
    if args.keyword and "\x00" in args.keyword:
        print("关键词不能包含非法空字符（NUL）")
        return 1
    base = _resolve_archive_base(args)
    adb = os.path.join(base, "archive.db")
    if os.path.isdir(adb):
        print("归档数据库路径异常（是目录而非文件）：%s" % adb)
        return 1
    if not os.path.exists(adb):
        hint = "python3 -m wxarchive -p wecom run" if args.platform == "wecom" else "python3 -m wxarchive run"
        print("还没有归档（%s），先运行 %s" % (adb, hint))
        return 1
    out = os.path.expanduser(args.out) if args.out else ""
    if not out:
        tag = archive_mod._safe_name(args.talker or "all", limit=24)
        md_root = os.path.join(base, "md_exports")
        archive_mod.ensure_dir_0700(md_root, chmod_if_existing=True)
        out = os.path.join(md_root, "%s_%s" % (tag, time.strftime("%Y%m%d_%H%M%S")))
    try:
        res = archive_mod.export_segment_markdown(
            adb, base, out,
            talker=args.talker,
            date_from=args.date_from,
            date_to=args.date_to,
            keyword=args.keyword,
            copy_media=not args.no_copy_media,
        )
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code)
            return 1
        raise
    print("导出成功：%s（%d 条消息，%d 个媒体文件）" % (res["md"], res["messages"], res["media"]))
    if res["media_dir"]:
        print("媒体目录：%s" % res["media_dir"])
    return 0


# ------------------------------------------------------------------ 参数构建

def _positive_int(val: str) -> int:
    try:
        n = int(val)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("需要正整数，收到：%r" % (val,)) from exc
    if n < 1:
        raise argparse.ArgumentTypeError("参数值必须 >= 1，收到：%d" % n)
    return n


def _non_negative_int(val: str) -> int:
    try:
        n = int(val)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("需要非负整数，收到：%r" % (val,)) from exc
    if n < 0:
        raise argparse.ArgumentTypeError("参数值必须 >= 0，收到：%d" % n)
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wxarchive",
        description="微信 (4.x) 与企业微信 (5.x) 聊天记录本地归档（macOS）",
    )
    p.add_argument(
        "--platform", "-p",
        choices=("wechat", "wecom"),
        default="wechat",
        help="目标客户端：wechat（个人微信，默认）或 wecom（企业微信）",
    )
    p.add_argument(
        "--workdir", "-w",
        help="工作目录（wechat 默认 ./wxarchive_data；wecom 默认 ./wecom_data）",
    )
    p.add_argument(
        "--wxid", "--vid",
        dest="wxid",
        help="指定个人微信 wxid 或企业微信账号 vid（默认自动选择主账号）",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, fn, help_text in [
        ("run", cmd_run, "全流程：取密钥 → 解密 → 媒体 → 入库 → 生成界面"),
        ("doctor", cmd_doctor, "环境与多账号数据自检"),
        ("key", cmd_key, "提取并缓存数据库密钥"),
        ("decrypt", cmd_decrypt, "解密数据库（含 WAL 合并）"),
        ("export", cmd_export, "媒体匹配 / 归一化入库 / 生成界面"),
        ("list", cmd_list, "列出已归档会话"),
    ]:
        sp = sub.add_parser(name, help=help_text)
        sp.set_defaults(func=fn)

    sp = sub.add_parser("search", help="中文全文检索")
    sp.add_argument("keyword")
    sp.add_argument("--limit", type=_positive_int, default=30)
    sp.set_defaults(func=cmd_search)

    sp = sub.add_parser("md", help="按会话/时间段导出带图片与媒体的 Markdown")
    sp.add_argument("--talker", "-t", help="会话名称或 ID（支持模糊匹配）")
    sp.add_argument("--from", dest="date_from", help="起始时间（YYYY-MM-DD 或 YYYY-MM-DD HH:MM）")
    sp.add_argument("--to", dest="date_to", help="结束时间（YYYY-MM-DD 或 YYYY-MM-DD HH:MM）")
    sp.add_argument("--keyword", "-k", help="按关键词进一步过滤")
    sp.add_argument("--out", "-o", help="输出目录或 .md 文件路径（默认生成独立打包目录）")
    sp.add_argument("--no-copy-media", action="store_true", help="不拷贝媒体文件，直接引用原绝对路径")
    sp.set_defaults(func=cmd_md)

    # run/key 的额外参数
    for name in ("run", "key"):
        sp = sub.choices[name]
        sp.add_argument("--seconds", type=_positive_int, default=45, help="断点等待秒数（个人微信抓密钥用）")
        sp.add_argument("--no-restart", action="store_true", help="不重启客户端")
        sp.add_argument("--max-dump-mb", type=_non_negative_int, default=1536,
                        help="（企业微信）内存导出累计体积上限 MB，0 表示不限（默认 1536）")
    sub.choices["run"].add_argument(
        "--no-capture", action="store_true", help="不提取新密钥，仅复用 keys.json 中的缓存",
    )
    for name in ("run", "decrypt", "export"):
        sub.choices[name].add_argument(
            "--all", action="store_true", help="（企业微信）批量同步所有已缓存密钥的企业账号",
        )
    for name in ("run", "export"):
        sp = sub.choices[name]
        sp.add_argument(
            "--max-media-mb", type=_non_negative_int, default=50,
            help="单个文件/视频超过该体积只记路径不拷贝，0 表示不限（默认 50MB）",
        )
        sp.add_argument(
            "--viewer-limit", type=_non_negative_int, default=0,
            help="离线 HTML 浏览界面最多嵌入的消息条数，0 表示导出全部（默认 0）",
        )
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
