"""微信 4.x 本地库解密（SQLCipher 4，AES-256 + HMAC-SHA512）。

参数全部来自实测，不是猜的：

    PAGE      = 4096            每页大小
    SALT      = 16              文件头 16 字节是盐
    IV        = 16              每页末尾保留区的前 16 字节
    HMAC      = 64              每页末尾保留区的后 64 字节
    RESERVE   = 80 = IV + HMAC
    encKey    = PBKDF2-HMAC-SHA512(rawKey, salt, 256000, 32)
    第 1 页   = [salt 16][ciphertext 4000][IV 16][HMAC 64]
    第 N 页   = [ciphertext 4016][IV 16][HMAC 64]

一个容易踩的坑：SQLCipher 用 salt 覆盖了 SQLite 文件头的前 16 字节，
解密后必须手动补回 b"SQLite format 3\\x00"，否则 sqlite3 打不开。
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import os
import secrets
import shutil
import sqlite3
import stat
import struct
import sys
import tempfile
import time
import warnings
from pathlib import Path
from typing import BinaryIO, Optional, Set, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2

from . import paths

PAGE, SALT, IV, HMAC, RES = 4096, 16, 16, 64, 80
SQLITE_HDR = b"SQLite format 3\x00"
KDF_ROUNDS = 256000
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
WAL_HDR_SIZE = 32
WAL_FRAME_HDR_SIZE = 24
WAL_VERSION = 3007000
_MAX_WAL_PAGES = 0x7FFFFFFE
_MAX_LIVE_RETRIES = 2
_MIN_SETTLE_NS = 2_000_000_000

_CLONEFILE_FUNC = None
if sys.platform == "darwin":
    try:
        _libc = ctypes.CDLL(None)
        _cf = getattr(_libc, "clonefile", None)
        if _cf is not None:
            _cf.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
            _cf.restype = ctypes.c_int
            _CLONEFILE_FUNC = _cf
    except OSError:
        _CLONEFILE_FUNC = None


def _derive(raw_key: bytes, salt: bytes, rounds: int = KDF_ROUNDS) -> bytes:
    return PBKDF2(raw_key, salt, 32, count=rounds, hmac_hash_module=SHA512)


def _derive_mac_key(enc_key: bytes, salt: bytes) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return PBKDF2(enc_key, mac_salt, 32, count=2, hmac_hash_module=SHA512)


def _verify_page_hmac(mac_key: bytes, page: bytes, page_no: int) -> bool:
    if len(page) != PAGE or not (1 <= page_no <= 0xFFFFFFFF):
        return False
    start = SALT if page_no == 1 else 0
    payload_and_iv = page[start : PAGE - HMAC]
    expected = page[PAGE - HMAC : PAGE]
    calc = hmac.new(
        mac_key,
        payload_and_iv + struct.pack("<I", page_no),
        hashlib.sha512,
    ).digest()
    return hmac.compare_digest(calc, expected)


def _is_valid_page1_header(pt16: bytes) -> bool:
    """校验 SQLite 文件头 offset 16..31（去盐解密后首 16 字节）的固定结构特征。"""
    return (
        len(pt16) >= 8
        and pt16[:2] == b"\x10\x00"
        and pt16[2] in (1, 2)
        and pt16[3] in (1, 2)
        and pt16[4] == RES
        and pt16[5:8] == b"\x40\x20\x20"
    )


def _decrypt_page(enc_key: bytes, page: bytes, page_no: int) -> bytes:
    iv = page[PAGE - RES : PAGE - RES + IV]
    aes = AES.new(enc_key, AES.MODE_CBC, iv)
    if page_no == 1:
        pt = aes.decrypt(page[SALT : PAGE - RES])
        return SQLITE_HDR + pt + page[PAGE - RES :]
    return aes.decrypt(page[0 : PAGE - RES]) + page[PAGE - RES :]


def _wal_checksum(data: bytes, s0: int, s1: int, word_fmt: str) -> Tuple[int, int]:
    if len(data) % 8 != 0:
        raise ValueError("WAL 校验数据长度必须为 8 字节对齐，当前=%d" % len(data))
    for off in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(word_fmt, data, off)
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def _safe_unlink(path: Optional[str]) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _open_regular_readonly(path: str) -> Tuple[BinaryIO, os.stat_result]:
    """以 O_NOFOLLOW 打开常规只读文件，拒绝软链接与非常规文件。"""
    if os.path.islink(path):
        raise OSError(errno.ELOOP, "拒绝读取软链接", path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "目标不是常规文件", path)
        return os.fdopen(fd, "rb"), st
    except Exception:
        os.close(fd)
        raise


def _src_stat_sig(st: os.stat_result) -> Tuple[int, int, int]:
    return (st.st_ino, st.st_size, st.st_mtime_ns)


def _src_changed(src: str, orig_sig: Tuple[int, int, int]) -> bool:
    try:
        cur = os.stat(src, follow_symlinks=False)
    except OSError:
        return True
    return _src_stat_sig(cur) != orig_sig


def _align_mtime_ns(path: str, mtime_ns: int) -> None:
    try:
        os.utime(path, ns=(mtime_ns, mtime_ns))
    except OSError:
        pass


def _source_mtime_info(src: str, apply_wal: bool) -> Optional[Tuple[os.stat_result, int, bool]]:
    """返回 (src_stat, effective_mtime_ns, has_nonempty_wal)；若 src 或 -wal 非常规/为软链则返回 None。"""
    try:
        src_st = os.lstat(src)
    except OSError:
        return None
    if not stat.S_ISREG(src_st.st_mode):
        return None
    effective_mtime_ns = src_st.st_mtime_ns
    has_nonempty_wal = False
    if apply_wal:
        wal_path = src + "-wal"
        try:
            wal_st = os.lstat(wal_path)
        except FileNotFoundError:
            wal_st = None
        except OSError:
            return None
        if wal_st is not None:
            if not stat.S_ISREG(wal_st.st_mode):
                return None
            if wal_st.st_size > 0:
                has_nonempty_wal = True
                if wal_st.st_mtime_ns > effective_mtime_ns:
                    effective_mtime_ns = wal_st.st_mtime_ns
    return src_st, effective_mtime_ns, has_nonempty_wal


def _is_plain_sqlite_regular(path: str) -> Optional[os.stat_result]:
    """安全校验目标为非软链常规明文 SQLite 文件并返回其 fstat。"""
    try:
        f, st = _open_regular_readonly(path)
    except OSError:
        return None
    try:
        with f:
            if st.st_size < 100:
                return None
            hdr = f.read(16)
    except OSError:
        return None
    if hdr != SQLITE_HDR:
        return None
    return st


def _can_skip_unchanged(src: str, dst: str, apply_wal: bool) -> bool:
    """源库及非空有效 -wal 静置满 2 秒且目标明文库完全对齐时跳过重解与写盘。"""
    src_info = _source_mtime_info(src, apply_wal)
    if src_info is None:
        return False
    src_st, effective_mtime_ns, has_nonempty_wal = src_info
    if src_st.st_size < PAGE:
        return False
    if time.time_ns() - effective_mtime_ns < _MIN_SETTLE_NS:
        return False
    dst_st = _is_plain_sqlite_regular(dst)
    if dst_st is None:
        return False
    if dst_st.st_mtime_ns != effective_mtime_ns:
        return False
    if not has_nonempty_wal and dst_st.st_size != src_st.st_size:
        return False
    try:
        sf, check_st = _open_regular_readonly(src)
        with sf:
            if _src_stat_sig(check_st) != _src_stat_sig(src_st):
                return False
            hdr = sf.read(16)
    except OSError:
        return False
    if hdr == SQLITE_HDR:
        return False
    return True


def _prune_stale_dbs(out_dir: str, expected_rels: Set[str]) -> None:
    """安全删除 out_dir 下不在 expected_rels 中的非软链常规 .db 文件及空子目录。"""
    try:
        if os.path.islink(out_dir) or not os.path.isdir(out_dir):
            return
    except OSError:
        return
    for base, dirs, files in os.walk(out_dir, topdown=False, followlinks=False, onerror=lambda _e: None):
        for name in files:
            if not name.lower().endswith(".db"):
                continue
            fp = os.path.join(base, name)
            rel = os.path.relpath(fp, out_dir).replace("\\", "/")
            if rel in expected_rels:
                continue
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                os.unlink(fp)
            except OSError:
                pass
        for d in dirs:
            dp = os.path.join(base, d)
            try:
                st = os.lstat(dp)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode):
                continue
            try:
                os.rmdir(dp)
            except OSError:
                pass


def _clone_or_copy_temp(src_path: str, dst_dir: str, prefix: str) -> str:
    """在 dst_dir 中创建 0o600 临时副本：macOS 优先 CoW clonefile，失败回退流式复制。"""
    if _CLONEFILE_FUNC is not None:
        cand = os.path.join(dst_dir, "%s%s.tmp" % (prefix, secrets.token_hex(12)))
        try:
            rc = _CLONEFILE_FUNC(os.fsencode(src_path), os.fsencode(cand), 0)
        except OSError:
            rc = -1
        if rc == 0:
            try:
                os.chmod(cand, 0o600)
                return cand
            except Exception:
                _safe_unlink(cand)
                raise

    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=dst_dir,
            prefix=prefix,
            suffix=".tmp",
            delete=False,
        ) as dst_f:
            tmp_path = dst_f.name
            os.chmod(tmp_path, 0o600)
            with open(src_path, "rb") as src_f:
                shutil.copyfileobj(src_f, dst_f)
            dst_f.flush()
        return tmp_path
    except Exception:
        _safe_unlink(tmp_path)
        raise


def _sqlite_quick_check(db_path: str) -> None:
    uri = Path(db_path).resolve().as_uri() + "?immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute("PRAGMA quick_check(1)").fetchall()
    finally:
        con.close()
    if rows != [("ok",)]:
        raise ValueError("PRAGMA quick_check(1) 失败: %r" % (rows,))


def _try_apply_wal(
    src: str,
    tmp_main: str,
    dst_dir: str,
    dst_base: str,
    orig_pages: int,
    enc_key: bytes,
    mac_key: bytes,
) -> Tuple[Optional[str], Optional[str], Optional[int]]:
    """两遍流式校验并应用 WAL，返回 (tmp_wal_path, warn_msg, wal_mtime_ns)。"""
    wal_path = src + "-wal"
    tmp_wal: Optional[str] = None
    try:
        try:
            wf, wal_st = _open_regular_readonly(wal_path)
        except FileNotFoundError:
            return None, None, None

        with wf:
            if wal_st.st_size == 0:
                return None, None, None
            wal_mtime_ns = wal_st.st_mtime_ns

            # 第一遍：只读流式预检 WAL 头、校验和及已提交区段上界
            hdr = wf.read(WAL_HDR_SIZE)
            if len(hdr) == 0:
                return None, None, None
            if len(hdr) < WAL_HDR_SIZE:
                raise ValueError("WAL 头长度不足")

            magic = int.from_bytes(hdr[:4], "big")
            if magic == WAL_MAGIC_LE:
                word_fmt = "<II"
            elif magic == WAL_MAGIC_BE:
                word_fmt = ">II"
            else:
                raise ValueError("未知 WAL magic: 0x%08x" % magic)

            ver = int.from_bytes(hdr[4:8], "big")
            ps = int.from_bytes(hdr[8:12], "big")
            if ps == 1:
                ps = 65536
            if ver != WAL_VERSION or ps != PAGE:
                raise ValueError("不支持的 WAL 版本或页大小: ver=%d ps=%d" % (ver, ps))

            wal_salt = hdr[16:24]
            exp_s0, exp_s1 = struct.unpack_from(">II", hdr, 24)
            hdr_s0, hdr_s1 = _wal_checksum(hdr[:24], 0, 0, word_fmt)
            if (hdr_s0, hdr_s1) != (exp_s0, exp_s1):
                raise ValueError("WAL 头校验和不匹配")

            frame_sz = WAL_FRAME_HDR_SIZE + PAGE
            s0, s1 = hdr_s0, hdr_s1
            idx = 0
            last_commit_idx = -1
            final_pages = 0
            running_max_pgno = 0
            committed_max_pgno = 0
            committed_max_commit = 0

            while True:
                chunk = wf.read(frame_sz)
                if len(chunk) < frame_sz:
                    break
                fhdr = chunk[:WAL_FRAME_HDR_SIZE]
                fpage = chunk[WAL_FRAME_HDR_SIZE:]
                pgno, commit = struct.unpack_from(">II", fhdr, 0)
                if pgno < 1 or fhdr[8:16] != wal_salt:
                    break
                s0, s1 = _wal_checksum(fhdr[:8], s0, s1, word_fmt)
                s0, s1 = _wal_checksum(fpage, s0, s1, word_fmt)
                exp_f0, exp_f1 = struct.unpack_from(">II", fhdr, 16)
                if (s0, s1) != (exp_f0, exp_f1):
                    break
                if pgno > running_max_pgno:
                    running_max_pgno = pgno
                if commit > 0:
                    last_commit_idx = idx
                    final_pages = commit
                    committed_max_pgno = running_max_pgno
                    if commit > committed_max_commit:
                        committed_max_commit = commit
                idx += 1

            if last_commit_idx < 0:
                return None, None, wal_mtime_ns

            # 第一层上界校验（写盘前拦截恶意稀疏扩展）
            committed_frames = last_commit_idx + 1
            max_allowed = min(_MAX_WAL_PAGES, orig_pages + committed_frames + 1)
            if not (1 <= committed_max_pgno <= max_allowed and 1 <= committed_max_commit <= max_allowed):
                raise ValueError(
                    "WAL 页号或提交页数越界: max_pgno=%d max_commit=%d max_allowed=%d"
                    % (committed_max_pgno, committed_max_commit, max_allowed)
                )

            # 创建独立 0o600 临时副本，确保失败时无损回退至 tmp_main
            tmp_wal = _clone_or_copy_temp(tmp_main, dst_dir, ".%s.wal." % dst_base)

            # 第二遍：在同一句柄重算校验和并逐帧强验 HMAC/页头后写入 tmp_wal
            wf.seek(WAL_HDR_SIZE)
            s0, s1 = hdr_s0, hdr_s1
            with open(tmp_wal, "r+b") as tf:
                for _ in range(committed_frames):
                    chunk = wf.read(frame_sz)
                    if len(chunk) < frame_sz:
                        raise ValueError("WAL 第二遍读取帧不完整")
                    fhdr = chunk[:WAL_FRAME_HDR_SIZE]
                    fpage = chunk[WAL_FRAME_HDR_SIZE:]
                    pgno, _commit = struct.unpack_from(">II", fhdr, 0)
                    if pgno < 1 or pgno > max_allowed or fhdr[8:16] != wal_salt:
                        raise ValueError("WAL 第二遍帧头变化或越界")
                    s0, s1 = _wal_checksum(fhdr[:8], s0, s1, word_fmt)
                    s0, s1 = _wal_checksum(fpage, s0, s1, word_fmt)
                    exp_f0, exp_f1 = struct.unpack_from(">II", fhdr, 16)
                    if (s0, s1) != (exp_f0, exp_f1):
                        raise ValueError("WAL 第二遍帧校验和不匹配")
                    if not _verify_page_hmac(mac_key, fpage, pgno):
                        raise ValueError("WAL 帧 page %d HMAC 校验失败" % pgno)
                    plain = _decrypt_page(enc_key, fpage, pgno)
                    if pgno == 1 and not _is_valid_page1_header(plain[16:32]):
                        raise ValueError("WAL 帧 page 1 页头异常")
                    tf.seek((pgno - 1) * PAGE)
                    tf.write(plain)

                tf.truncate(final_pages * PAGE)
                tf.flush()

                # 第二层页头 in_header_db_size 核验
                tf.seek(0)
                page1_hdr = tf.read(96)
                if len(page1_hdr) < 96:
                    raise ValueError("WAL 合并后第 1 页头长度不足")
                change_counter = int.from_bytes(page1_hdr[24:28], "big")
                in_header_db_size = int.from_bytes(page1_hdr[28:32], "big")
                version_valid_for = int.from_bytes(page1_hdr[92:96], "big")
                if in_header_db_size > 0 and change_counter == version_valid_for:
                    if final_pages != in_header_db_size:
                        raise ValueError(
                            "WAL commit 页数 (%d) 与第 1 页 in_header_db_size (%d) 失配"
                            % (final_pages, in_header_db_size)
                        )

        _sqlite_quick_check(tmp_wal)
        return tmp_wal, None, wal_mtime_ns
    except Exception as exc:  # noqa: BLE001
        _safe_unlink(tmp_wal)
        return None, "WAL 离线合并失败，已回退为主库解密结果 (%s): %s" % (src, exc), None


def looks_like_sqlite(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(16) == SQLITE_HDR
    except OSError:
        return False


def _stat_sidecar(path: str) -> Tuple[bool, int]:
    """只读检查 -wal / -shm 伴生文件（不跟随软链）。"""
    try:
        st = os.lstat(path)
    except OSError:
        return False, 0
    if not stat.S_ISREG(st.st_mode):
        return False, 0
    return True, int(st.st_size)


def diagnose_db_file(
    db_path: str,
    raw_key: Optional[bytes] = None,
    rounds: int = KDF_ROUNDS,
) -> dict:
    """只读脱敏诊断单个个人微信数据库文件及可选密钥（绝不返回密钥明文或正文内容）。

    返回字段：
      - path: 数据库路径
      - size: 文件字节大小（不可读时为 0）
      - format: "sqlcipher" | "sqlite" | "empty" | "truncated" | "unreadable"
      - has_wal / wal_size / has_shm: 伴生 WAL/SHM 状态
      - rounds: 参与校验的 KDF 轮数
      - key_checked / key_ok: 是否校验密钥与是否通过
      - reason: "ok" | "badkey" | "hmac_fail" | "plaintext" | "empty" | "truncated" | "unreadable" | "no_key" | "invalid_key"
      - error: unreadable 时的 OSError 简述，其余为空字符串
    """
    has_wal, wal_size = _stat_sidecar(db_path + "-wal")
    has_shm, _shm_size = _stat_sidecar(db_path + "-shm")
    result = {
        "path": db_path,
        "size": 0,
        "format": "unreadable",
        "has_wal": has_wal,
        "wal_size": wal_size,
        "has_shm": has_shm,
        "rounds": rounds,
        "key_checked": False,
        "key_ok": False,
        "reason": "unreadable",
        "error": "",
    }
    try:
        f, st = _open_regular_readonly(db_path)
        with f:
            head = f.read(PAGE)
        result["size"] = int(st.st_size)
    except OSError as exc:
        result["error"] = str(exc)
        return result

    if len(head) == 0:
        result["format"] = "empty"
        result["reason"] = "empty"
        return result
    if head.startswith(SQLITE_HDR):
        result["format"] = "sqlite"
        result["reason"] = "plaintext"
        return result
    if len(head) < PAGE:
        result["format"] = "truncated"
        result["reason"] = "truncated"
        return result

    result["format"] = "sqlcipher"
    if raw_key is None:
        result["reason"] = "no_key"
        return result
    if not isinstance(raw_key, (bytes, bytearray)) or not raw_key:
        result["reason"] = "invalid_key"
        return result

    result["key_checked"] = True
    salt = head[:SALT]
    enc_key = _derive(bytes(raw_key), salt, rounds)
    iv = head[PAGE - RES : PAGE - RES + IV]
    pt16 = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(head[SALT : SALT + 16])
    if not _is_valid_page1_header(pt16):
        result["reason"] = "badkey"
        return result
    mac_key = _derive_mac_key(enc_key, salt)
    if not _verify_page_hmac(mac_key, head, 1):
        result["reason"] = "hmac_fail"
        return result
    result["key_ok"] = True
    result["reason"] = "ok"
    return result


def diagnose_key(db_path: str, raw_key: bytes, rounds: int = KDF_ROUNDS) -> dict:
    """只读脱敏诊断给定密钥对目标库的验证结果，区分 badkey / hmac_fail / unreadable 等原因。"""
    diag = diagnose_db_file(db_path, raw_key=raw_key, rounds=rounds)
    diag["ok"] = bool(diag["key_ok"])
    return diag


def test_key(db_path: str, raw_key: bytes, rounds: int = KDF_ROUNDS) -> bool:
    """只解第一页来判断密钥对不对，同时强制校验 Page 1 页头与 HMAC。"""
    return bool(diagnose_key(db_path, raw_key, rounds)["ok"])


def decrypt_file(src: str, dst: str, raw_key: bytes,
                 rounds: int = KDF_ROUNDS, apply_wal: bool = True) -> str:
    """解密单个库；返回 ok / skip（已经是明文或空文件）/ badkey / err:*。"""
    if _can_skip_unchanged(src, dst, apply_wal):
        return "ok"
    dst_dir = os.path.dirname(dst) or "."
    dst_base = os.path.basename(dst) or "db"
    try:
        for attempt in range(_MAX_LIVE_RETRIES + 1):
            tmp_main: Optional[str] = None
            tmp_wal: Optional[str] = None
            try:
                sf, src_st = _open_regular_readonly(src)
                try:
                    orig_sig = _src_stat_sig(src_st)
                    orig_src_mtime_ns = src_st.st_mtime_ns
                    page1 = sf.read(PAGE)
                    if page1.startswith(SQLITE_HDR):
                        return "skip"
                    if len(page1) == 0:
                        return "skip"
                    if len(page1) < PAGE:
                        return "err:truncated_page_1"

                    salt = page1[:SALT]
                    enc_key = _derive(raw_key, salt, rounds)
                    mac_key = _derive_mac_key(enc_key, salt)
                    plain1 = _decrypt_page(enc_key, page1, 1)
                    if not _is_valid_page1_header(plain1[16:32]):
                        return "badkey"
                    if not _verify_page_hmac(mac_key, page1, 1):
                        return "err:hmac_page_1"

                    os.makedirs(dst_dir, mode=0o700, exist_ok=True)
                    with tempfile.NamedTemporaryFile(
                        dir=dst_dir,
                        prefix=".%s.main." % dst_base,
                        suffix=".tmp",
                        delete=False,
                    ) as tf:
                        tmp_main = tf.name
                        os.chmod(tmp_main, 0o600)
                        tf.write(plain1)
                        page_no = 2
                        while True:
                            chunk = sf.read(PAGE)
                            if not chunk:
                                break
                            if len(chunk) < PAGE:
                                return "err:truncated_page_%d" % page_no
                            if not _verify_page_hmac(mac_key, chunk, page_no):
                                return "err:hmac_page_%d" % page_no
                            tf.write(_decrypt_page(enc_key, chunk, page_no))
                            page_no += 1
                        tf.flush()
                    orig_pages = page_no - 1
                finally:
                    sf.close()

                wal_verified = False
                wal_warn: Optional[str] = None
                wal_mtime_ns: Optional[int] = None
                main_changed_during_wal = False
                if apply_wal:
                    if _src_changed(src, orig_sig):
                        main_changed_during_wal = True
                        if attempt < _MAX_LIVE_RETRIES:
                            continue
                        warnings.warn(
                            "WAL 离线合并期间主库持续变动，已放弃 WAL 合并并回退为主库解密结果 (%s)" % src,
                            stacklevel=2,
                        )
                    else:
                        tmp_wal, wal_warn, wal_mtime_ns = _try_apply_wal(
                            src, tmp_main, dst_dir, dst_base, orig_pages, enc_key, mac_key
                        )
                        if _src_changed(src, orig_sig):
                            main_changed_during_wal = True
                            _safe_unlink(tmp_wal)
                            tmp_wal = None
                            if attempt < _MAX_LIVE_RETRIES:
                                continue
                            warnings.warn(
                                "WAL 离线合并期间主库持续变动，已放弃 WAL 合并并回退为主库解密结果 (%s)" % src,
                                stacklevel=2,
                            )
                        elif wal_warn is not None:
                            warnings.warn(wal_warn, stacklevel=2)
                        elif tmp_wal is not None:
                            wal_verified = True

                if wal_verified and tmp_wal is not None:
                    align_ns = max(orig_src_mtime_ns, wal_mtime_ns) if wal_mtime_ns is not None else orig_src_mtime_ns
                    _align_mtime_ns(tmp_wal, align_ns)
                    os.replace(tmp_wal, dst)
                    tmp_wal = None
                    return "ok"

                try:
                    _sqlite_quick_check(tmp_main)
                except Exception as exc:  # noqa: BLE001
                    return "err:corrupt:%s" % exc

                if apply_wal and wal_warn is None and not main_changed_during_wal and wal_mtime_ns is not None:
                    align_ns = max(orig_src_mtime_ns, wal_mtime_ns)
                else:
                    align_ns = orig_src_mtime_ns
                _align_mtime_ns(tmp_main, align_ns)
                os.replace(tmp_main, dst)
                tmp_main = None
                return "ok"
            finally:
                _safe_unlink(tmp_wal)
                _safe_unlink(tmp_main)
    except OSError as exc:
        return "err:%s" % exc
    return "err:unexpected_retry_exit"


def decrypt_storage(db_storage: str, out_dir: str, raw_key: bytes,
                    rounds: int = KDF_ROUNDS, verbose: bool = True,
                    only_core: bool = False, prune_stale: bool = False):
    """解密整个 db_storage 目录（或仅核心归档库），返回 (成功数, 失败列表)。"""
    try:
        if os.path.islink(db_storage) or not os.path.isdir(db_storage):
            return 0, []
    except OSError:
        return 0, []
    ok, failed = 0, []
    expected_rels: Set[str] = set()
    for base, dirs, files in os.walk(db_storage, followlinks=False, onerror=lambda _e: None):
        dirs[:] = sorted(
            d for d in dirs
            if not os.path.islink(os.path.join(base, d))
        )
        for name in sorted(files):
            if not name.lower().endswith(".db"):
                continue
            if paths.is_fts_index_db(name):
                continue
            src = os.path.join(base, name)
            if os.path.islink(src):
                continue
            try:
                st = os.lstat(src)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            rel = os.path.relpath(src, db_storage)
            rel_norm = rel.replace("\\", "/")
            if only_core and not paths.is_archive_core_db(rel_norm):
                continue
            expected_rels.add(rel_norm)
            dst = os.path.join(out_dir, rel)
            try:
                r = decrypt_file(src, dst, raw_key, rounds)
            except Exception as exc:  # noqa: BLE001
                r = "err:%s" % exc
            if r == "ok":
                ok += 1
                if verbose:
                    print("  ok   %-42s %9d B" % (rel, os.path.getsize(dst)))
            elif r in ("badkey",) or r.startswith("err"):
                failed.append((rel, r))
                if verbose:
                    print("  FAIL %-42s %s" % (rel, r))
    if prune_stale:
        _prune_stale_dbs(out_dir, expected_rels)
    return ok, failed


def best_rounds(db_path: str, raw_key: bytes,
                candidates=(256000, 64000, 4000)) -> Optional[int]:
    """微信不同版本 KDF 轮数可能不同，挨个试一遍。"""
    for r in candidates:
        if test_key(db_path, raw_key, r):
            return r
    return None
