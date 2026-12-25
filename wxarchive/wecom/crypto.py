"""企业微信 5.x 数据库解密核心（wxSQLite3 AES-128-CBC + WAL 离线合并）。

格式特征（已在本机 5.0.16 全部 466 个 .db 上 100% 实测校验）：
- 页大小固定 4096 字节，无页尾 reserve 区（不同于个人微信 SQLCipher 4 的 80 字节保留区）；
- 每页独立 AES-128 key = ``MD5(raw_key(16B) || LE32(page_no) || b"sAlT")``（页号从 1 开始）；
- 每页独立 IV = ``MD5(4 步 LCG 伪随机序列(seed = page_no + 1))``；
- 第 1 页特殊布局：``[8B 头部标识][8B 密文前半块][8B SQLite 头明文碎片 16..24][4072B 剩余密文]``，
  拼接 ``page[8:16] + page[24:4096]`` 解密得到 4080 字节（对应明文页 offset 16..4096），
  其前 8 字节必等于 ``page[16:24]``（64 位自校验），最后补回 ``b"SQLite format 3\\x00"``；
- WAL 文件（``*-wal``）中已提交事务的每一帧页面同样按其 ``page_no`` 独立加密，
  离线解密时将最后一次 commit 之前的全部帧按页码覆盖合并，无需退出企微即可读取最新消息。
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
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
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple

from Crypto.Cipher import AES

from .. import paths as wx_paths

PAGE_SIZE = 4096
SQLITE_HDR = b"SQLite format 3\x00"
KEY_TAG = b"sAlT"
_WAL_VERSION = 3007000
_MAX_WAL_PAGES = 0x7FFFFFFE
_MIN_SETTLE_NS = 2_000_000_000
_FTS_SHADOW_SUFFIXES = (
    "_content",
    "_segments",
    "_segdir",
    "_docsize",
    "_stat",
    "_idx",
    "_data",
    "_config",
)

_IV_CACHE: Dict[int, bytes] = {}


def is_plain_sqlite(page: bytes) -> bool:
    return page.startswith(SQLITE_HDR)


def _plain_sqlite_page_size(header: bytes) -> Optional[int]:
    """解析明文 SQLite 100 字节文件头中的合法页大小（512..65536 的 2 的幂）。"""
    if len(header) < 100 or not is_plain_sqlite(header):
        return None
    ps = int.from_bytes(header[16:18], "big")
    if ps == 1:
        ps = 65536
    if 512 <= ps <= 65536 and (ps & (ps - 1)) == 0:
        return ps
    return None


def _open_regular_readonly(path: str) -> Tuple[BinaryIO, os.stat_result]:
    """以 O_RDONLY | O_NOFOLLOW 打开普通文件，拦截软链并消除 isfile->open TOCTOU。"""
    if os.path.islink(path):
        raise OSError(errno.ELOOP, "拒绝读取符号链接", path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    f: Optional[BinaryIO] = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "目标不是普通文件", path)
        f = os.fdopen(fd, "rb")
    except BaseException:
        if f is None:
            os.close(fd)
        raise
    return f, st


def _stat_sig(st: os.stat_result) -> Tuple[int, int, int]:
    return (st.st_ino, st.st_size, st.st_mtime_ns)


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
            hdr = f.read(100)
    except OSError:
        return None
    ps = _plain_sqlite_page_size(hdr)
    if ps is None or st.st_size < ps or (st.st_size % ps) != 0:
        return None
    return st


def _check_skip_unchanged(
    src: str,
    dst: str,
    raw_key: Optional[bytes],
    apply_wal: bool,
) -> Optional[Tuple[str, int]]:
    """源库及非空有效 -wal 静置满 2 秒且目标明文库完全对齐时跳过重解与写盘。"""
    src_info = _source_mtime_info(src, apply_wal)
    if src_info is None:
        return None
    src_st, effective_mtime_ns, has_nonempty_wal = src_info
    if time.time_ns() - effective_mtime_ns < _MIN_SETTLE_NS:
        return None
    dst_st = _is_plain_sqlite_regular(dst)
    if dst_st is None:
        return None
    if dst_st.st_mtime_ns != effective_mtime_ns:
        return None
    if not has_nonempty_wal and dst_st.st_size != src_st.st_size:
        return None
    try:
        sf, check_st = _open_regular_readonly(src)
        with sf:
            if _stat_sig(check_st) != _stat_sig(src_st):
                return None
            head = sf.read(PAGE_SIZE)
    except OSError:
        return None
    if _plain_sqlite_page_size(head) is not None:
        return "plain", 0
    if len(head) >= PAGE_SIZE and database_format(head) == "wecom-aes128":
        if raw_key and len(raw_key) == 16 and verify_key_bytes(raw_key, head):
            return "ok", 0
    return None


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


def _unlink_quiet(path: Optional[str]) -> None:
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


def _create_private_tmp(
    dst_dir: str,
    prefix: str,
    suffix: str = ".tmp",
) -> Tuple[BinaryIO, str]:
    """在目标同目录创建独占 0o600 临时文件。"""
    os.makedirs(dst_dir, mode=0o700, exist_ok=True)
    tf = tempfile.NamedTemporaryFile(
        mode="w+b",
        dir=dst_dir,
        prefix=prefix,
        suffix=suffix,
        delete=False,
    )
    try:
        os.chmod(tf.name, 0o600)
    except BaseException:
        tf.close()
        _unlink_quiet(tf.name)
        raise
    return tf, tf.name


def _try_macos_clonefile(src: str, dst: str) -> bool:
    if sys.platform != "darwin":
        return False
    try:
        libc = ctypes.CDLL(None)
        clonefile_fn = getattr(libc, "clonefile", None)
        if clonefile_fn is None:
            return False
        clonefile_fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
        clonefile_fn.restype = ctypes.c_int
        return int(clonefile_fn(os.fsencode(src), os.fsencode(dst), 0)) == 0
    except (OSError, AttributeError):
        return False


def _clone_to_private_tmp(src_path: str, dst_dir: str, prefix: str) -> str:
    """在 dst_dir 创建独占 0o600 临时副本：macOS 优先 APFS clonefile CoW，失败回退流式拷贝。"""
    if sys.platform == "darwin":
        candidate = os.path.join(dst_dir, "%s%s.wal.tmp" % (prefix, secrets.token_hex(8)))
        if _try_macos_clonefile(src_path, candidate):
            try:
                os.chmod(candidate, 0o600)
            except BaseException:
                _unlink_quiet(candidate)
                raise
            return candidate
    tf, tmp_path = _create_private_tmp(dst_dir, prefix=prefix, suffix=".wal.tmp")
    try:
        with tf, open(src_path, "rb") as sf:
            shutil.copyfileobj(sf, tf, length=1024 * 1024)
    except BaseException:
        _unlink_quiet(tmp_path)
        raise
    return tmp_path


def has_wecom_shape(page: bytes) -> bool:
    """检查第 1 页 offset 16..24 是否保留了合法的 SQLite header 明文碎片。"""
    if len(page) < 24 or is_plain_sqlite(page):
        return False
    frag = page[16:24]
    ps = int.from_bytes(frag[:2], "big")
    if ps == 1:
        ps = 65536
    return (
        512 <= ps <= 65536
        and (ps & (ps - 1)) == 0
        and frag[5:8] == b"\x40\x20\x20"
    )


def database_format(page: bytes) -> str:
    if is_plain_sqlite(page):
        return "sqlite"
    if has_wecom_shape(page):
        return "wecom-aes128"
    return "unknown"


def _lcg_step(val: int) -> int:
    q = val // 52774
    val = 40692 * (val - 52774 * q) - 3791 * q
    return val if val >= 0 else val + 2147483399


def _validate_page_no(page_no: int) -> None:
    if (
        not isinstance(page_no, int)
        or isinstance(page_no, bool)
        or page_no < 1
        or page_no > 0xFFFFFFFF
    ):
        raise ValueError("page_no 必须在 1..0xFFFFFFFF 之间，实际为 %r" % (page_no,))


def page_iv(page_no: int) -> bytes:
    _validate_page_no(page_no)
    hit = _IV_CACHE.get(page_no)
    if hit is not None:
        return hit
    val = page_no + 1
    buf = bytearray(16)
    for idx in range(4):
        val = _lcg_step(val)
        struct.pack_into("<I", buf, idx * 4, val & 0xFFFFFFFF)
    iv = hashlib.md5(bytes(buf)).digest()
    if len(_IV_CACHE) < 65536:
        _IV_CACHE[page_no] = iv
    return iv


def page_key(raw_key: bytes, page_no: int) -> bytes:
    if len(raw_key) != 16:
        raise ValueError("企业微信 raw_key 必须恰好 16 字节")
    _validate_page_no(page_no)
    return hashlib.md5(raw_key + struct.pack("<I", page_no) + KEY_TAG).digest()


def decrypt_page(raw_key: bytes, page: bytes, page_no: int) -> bytes:
    if len(page) != PAGE_SIZE:
        raise ValueError("加密页长度必须是 %d，实际为 %d" % (PAGE_SIZE, len(page)))

    cipher = AES.new(page_key(raw_key, page_no), AES.MODE_CBC, page_iv(page_no))
    if page_no == 1:
        if not has_wecom_shape(page):
            raise ValueError("第 1 页缺少合法的企业微信页头特征")
        frag = page[16:24]
        tail = cipher.decrypt(page[8:16] + page[24:])
        if tail[:8] != frag:
            raise ValueError("第 1 页校验失败：密钥不匹配")
        return SQLITE_HDR + tail
    return cipher.decrypt(page)


def encrypt_page(raw_key: bytes, plain: bytes, page_no: int,
                 header8: bytes = b"\x00" * 8) -> bytes:
    """仅用于本地自检测试的逆运算，绝不用于修改真实数据库。"""
    if len(plain) != PAGE_SIZE:
        raise ValueError("明文页长度必须是 4096")
    cipher = AES.new(page_key(raw_key, page_no), AES.MODE_CBC, page_iv(page_no))
    if page_no == 1:
        if not is_plain_sqlite(plain):
            raise ValueError("第 1 页必须带 SQLite header")
        ct = cipher.encrypt(plain[16:])
        return header8[:8].ljust(8, b"\x00") + ct[:8] + plain[16:24] + ct[8:]
    return cipher.encrypt(plain)


def verify_key_bytes(raw_key: bytes, page1: bytes) -> bool:
    """用数据库第 1 页快速精确验证 16 字节 raw_key。"""
    if len(raw_key) != 16 or len(page1) < PAGE_SIZE or not has_wecom_shape(page1):
        return False
    # 第一步：仅解密首块 16B，极速排除错误 key
    frag = page1[16:24]
    ct0 = page1[8:16] + page1[24:32]
    pt0 = AES.new(page_key(raw_key, 1), AES.MODE_CBC, page_iv(1)).decrypt(ct0)
    if pt0[:8] != frag:
        return False
    # 第二步：整页解密并检查 B-tree 根页类型字节（2/5/10/13，或新初始化空库 0）
    try:
        plain = decrypt_page(raw_key, page1[:PAGE_SIZE], 1)
    except ValueError:
        return False
    return is_plain_sqlite(plain) and plain[100] in (0, 2, 5, 10, 13)


def test_key(db_path: str, raw_key: bytes) -> bool:
    if not db_path or len(raw_key) != 16:
        return False
    try:
        f, _ = _open_regular_readonly(db_path)
        with f:
            page1 = f.read(PAGE_SIZE)
    except OSError:
        return False
    return verify_key_bytes(raw_key, page1)


def _wal_checksum(data: bytes, big_endian_words: bool,
                  s1: int = 0, s2: int = 0) -> Tuple[int, int]:
    """按 SQLite wal.c 规范计算 8 字节对齐数据的累积校验和。"""
    fmt = ">II" if big_endian_words else "<II"
    for x0, x1 in struct.iter_unpack(fmt, data):
        s1 = (s1 + x0 + s2) & 0xFFFFFFFF
        s2 = (s2 + x1 + s1) & 0xFFFFFFFF
    return s1, s2


def _sqlite_fallback_check(con: sqlite3.Connection) -> None:
    """当库含标准库 sqlite3 未内置的分词器/虚表模块时，降级核验 schema 与普通业务表完整性。"""
    master_rows = con.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
    vtable_names: Set[str] = set()
    table_names: List[str] = []
    for obj_type, name, sql in master_rows:
        if obj_type != "table" or not isinstance(name, str) or not name:
            continue
        sql_norm = (sql or "").lstrip().upper()
        if sql_norm.startswith("CREATE VIRTUAL TABLE"):
            vtable_names.add(name.lower())
        else:
            table_names.append(name)

    shadow_names: Set[str] = {
        vname + suffix
        for vname in vtable_names
        for suffix in _FTS_SHADOW_SUFFIXES
    }

    checked = 0
    for name in table_names:
        name_lower = name.lower()
        if (
            name_lower.startswith("sqlite_")
            or name_lower in vtable_names
            or name_lower in shadow_names
        ):
            continue
        if "\x00" in name:
            raise ValueError("表名包含非法 NUL 字节: %r" % (name,))
        escaped = name.replace('"', '""')
        con.execute('SELECT count(*) FROM (SELECT 1 FROM "%s" LIMIT 1)' % escaped).fetchall()
        checked += 1
        if checked >= 16:
            break


def _sqlite_quick_check(db_path: str) -> None:
    """只读执行 PRAGMA quick_check(1)，未返回 [('ok',)] 或抛出 sqlite3.Error 时报错。

    若因自定义分词器（unknown tokenizer）或虚表模块缺失（no such module）导致
    quick_check 无法校验虚表，则降级核验 sqlite_master 与普通业务表可读性。
    """
    uri = Path(db_path).resolve().as_uri() + "?immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try:
        try:
            rows = con.execute("PRAGMA quick_check(1)").fetchall()
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "unknown tokenizer" not in msg and "no such module" not in msg:
                raise
            _sqlite_fallback_check(con)
            return
    finally:
        con.close()
    if rows != [("ok",)]:
        raise ValueError("PRAGMA quick_check(1) 失败: %r" % (rows,))


def _apply_wal_streaming(
    src: str,
    tmp_main: str,
    fmt: str,
    raw_key: Optional[bytes],
    db_page_size: int = PAGE_SIZE,
) -> Tuple[Optional[str], int, Optional[int], bool]:
    """基于同一文件句柄双遍流式扫描并应用 WAL。

    成功时返回 ``(tmp_wal, wal_applied, wal_mtime_ns, False)``；
    无 WAL / 0 B WAL 时返回 ``(None, 0, None, False)``；
    非空 WAL 无已提交帧时返回 ``(None, 0, wal_mtime_ns, False)``；
    异常、超界、页头失配或 quick_check 失败时清理 ``tmp_wal``、告警并返回 ``(None, 0, None, True)``。
    """
    wal_path = src + "-wal"
    tmp_wal: Optional[str] = None
    wal_applied = 0

    try:
        if os.path.islink(wal_path):
            raise OSError(errno.ELOOP, "拒绝读取 WAL 符号链接", wal_path)
        try:
            wf, wal_st = _open_regular_readonly(wal_path)
        except FileNotFoundError:
            return None, 0, None, False

        with wf:
            if wal_st.st_size == 0:
                return None, 0, None, False
            wal_mtime_ns = wal_st.st_mtime_ns
            # 第一遍：流式严检 WAL 头与每帧元数据，定位最后一次 commit > 0 的帧边界
            hdr = wf.read(32)
            if len(hdr) == 0:
                return None, 0, None, False
            if len(hdr) < 32:
                raise ValueError("WAL 头截断: 仅 %d 字节" % len(hdr))

            magic = int.from_bytes(hdr[:4], "big")
            if magic not in (0x377F0682, 0x377F0683):
                raise ValueError("WAL magic 非法: 0x%08x" % magic)
            ver = int.from_bytes(hdr[4:8], "big")
            if ver != _WAL_VERSION:
                raise ValueError("WAL 版本不支持: %d" % ver)
            big_endian_words = magic == 0x377F0683
            ps = int.from_bytes(hdr[8:12], "big")
            if ps == 1:
                ps = 65536
            if ps != db_page_size:
                raise ValueError("WAL 页大小与主库不匹配: wal=%d, db=%d" % (ps, db_page_size))

            hdr_s1, hdr_s2 = _wal_checksum(hdr[:24], big_endian_words)
            if (hdr_s1, hdr_s2) != struct.unpack(">II", hdr[24:32]):
                raise ValueError("WAL 头校验和失配")

            salt = hdr[16:24]
            frame_sz = 24 + db_page_size
            s1, s2 = hdr_s1, hdr_s2
            last_commit_idx = -1
            frame_idx = 0
            running_max_pgno = 0
            running_max_commit = 0
            committed_max_pgno = 0
            committed_max_commit = 0
            while True:
                chunk = wf.read(frame_sz)
                if len(chunk) < frame_sz:
                    break
                fhdr = chunk[:24]
                pgno = int.from_bytes(fhdr[:4], "big")
                commit = int.from_bytes(fhdr[4:8], "big")
                if pgno < 1 or fhdr[8:16] != salt:
                    break
                fpage = chunk[24:]
                s1, s2 = _wal_checksum(fhdr[:8], big_endian_words, s1, s2)
                s1, s2 = _wal_checksum(fpage, big_endian_words, s1, s2)
                if (s1, s2) != struct.unpack(">II", fhdr[16:24]):
                    break
                if pgno > running_max_pgno:
                    running_max_pgno = pgno
                if commit > running_max_commit:
                    running_max_commit = commit
                if commit > 0:
                    last_commit_idx = frame_idx
                    committed_max_pgno = running_max_pgno
                    committed_max_commit = running_max_commit
                frame_idx += 1

            if last_commit_idx < 0:
                return None, 0, wal_mtime_ns, False

            # 第一层上界校验（写盘前拦截恶意/损坏大页号与伪造 commit）
            orig_size = os.path.getsize(tmp_main)
            orig_pages = orig_size // db_page_size
            committed_frames = last_commit_idx + 1
            max_allowed = min(_MAX_WAL_PAGES, orig_pages + committed_frames + 1)
            if not (1 <= committed_max_pgno <= max_allowed):
                raise ValueError(
                    "WAL 帧页号超界: max_pgno=%d > max_allowed=%d"
                    % (committed_max_pgno, max_allowed)
                )
            if not (1 <= committed_max_commit <= max_allowed):
                raise ValueError(
                    "WAL 提交页数超界: max_commit=%d > max_allowed=%d"
                    % (committed_max_commit, max_allowed)
                )

            # 创建同目录独立 0o600 副本 tmp_wal（O(1) 内存磁盘回滚）
            dst_dir = os.path.dirname(tmp_main) or "."
            tmp_wal = _clone_to_private_tmp(
                tmp_main,
                dst_dir,
                prefix=".%s." % os.path.basename(tmp_main),
            )

            # 第二遍：同一句柄 seek(32) 重算累积校验和并逐帧解密/覆写 tmp_wal
            wf.seek(32)
            s1, s2 = hdr_s1, hdr_s2
            final_pages = 0
            committed_pgnos: Set[int] = set()
            with open(tmp_wal, "r+b") as out_f:
                for idx in range(committed_frames):
                    chunk = wf.read(frame_sz)
                    if len(chunk) < frame_sz:
                        raise ValueError("WAL 第二遍读取第 %d 帧时长度不足" % idx)
                    fhdr = chunk[:24]
                    pgno = int.from_bytes(fhdr[:4], "big")
                    commit = int.from_bytes(fhdr[4:8], "big")
                    if pgno < 1 or pgno > max_allowed or fhdr[8:16] != salt:
                        raise ValueError("WAL 第二遍第 %d 帧 salt 或页号非法" % idx)
                    if commit > max_allowed:
                        raise ValueError("WAL 第二遍第 %d 帧 commit 超界" % idx)
                    fpage = chunk[24:]
                    s1, s2 = _wal_checksum(fhdr[:8], big_endian_words, s1, s2)
                    s1, s2 = _wal_checksum(fpage, big_endian_words, s1, s2)
                    if (s1, s2) != struct.unpack(">II", fhdr[16:24]):
                        raise ValueError("WAL 第二遍第 %d 帧校验和失配" % idx)

                    plain = fpage if fmt == "sqlite" else decrypt_page(raw_key, fpage, pgno)  # type: ignore[arg-type]
                    out_f.seek((pgno - 1) * db_page_size)
                    out_f.write(plain)
                    committed_pgnos.add(pgno)
                    wal_applied += 1
                    if commit > 0:
                        final_pages = commit

                if final_pages <= 0:
                    raise ValueError("WAL 第二遍未观测到有效 commit 帧")
                if final_pages > orig_pages:
                    missing_pgno = next(
                        (p for p in range(orig_pages + 1, final_pages + 1) if p not in committed_pgnos),
                        None,
                    )
                    if missing_pgno is not None:
                        raise ValueError(
                            "WAL 扩页存在未写入页 %d (orig=%d, final=%d)"
                            % (missing_pgno, orig_pages, final_pages)
                        )
                out_f.truncate(final_pages * db_page_size)

                # 第二层页头 db_size 核验与离线头同步
                out_f.seek(0)
                p1_hdr = out_f.read(100)
                if len(p1_hdr) < 100:
                    raise ValueError("WAL 合并后第 1 页头部不完整")
                change_counter = int.from_bytes(p1_hdr[24:28], "big")
                in_header_db_size = int.from_bytes(p1_hdr[28:32], "big")
                version_valid_for = int.from_bytes(p1_hdr[92:96], "big")
                if 1 in committed_pgnos:
                    if in_header_db_size > 0 and change_counter == version_valid_for:
                        if final_pages != in_header_db_size:
                            raise ValueError(
                                "WAL commit 页数 (%d) 与 Page 1 头 db_size (%d) 失配"
                                % (final_pages, in_header_db_size)
                            )
                elif in_header_db_size > 0 and final_pages != in_header_db_size:
                    out_f.seek(28)
                    out_f.write(struct.pack(">I", final_pages))

        _sqlite_quick_check(tmp_wal)
        return tmp_wal, wal_applied, wal_mtime_ns, False
    except Exception as exc:  # noqa: BLE001
        _unlink_quiet(tmp_wal)
        warnings.warn(
            "企业微信 WAL 离线合并失败，已回退为主库解密结果 (%s): %s" % (src, exc),
            stacklevel=2,
        )
        return None, 0, None, True


def decrypt_file(src: str, dst: str, raw_key: Optional[bytes],
                 apply_wal: bool = True) -> Tuple[str, int]:
    """按页流式解密（或原样合并明文库 WAL）单个 .db 文件到 dst。

    返回 ``(状态码, 合并的 WAL 帧数)``，状态码为 ``ok`` / ``plain`` / ``skip`` / ``badkey`` / ``err:*``。
    """
    skipped = _check_skip_unchanged(src, dst, raw_key, apply_wal)
    if skipped is not None:
        return skipped

    tmp_main: Optional[str] = None
    tmp_wal: Optional[str] = None
    max_retries = 2 if apply_wal else 0
    dst_dir = os.path.dirname(dst) or "."
    tmp_prefix = ".%s." % (os.path.basename(dst) or "db")

    try:
        fmt = ""
        wal_applied = 0
        orig_src_mtime_ns = 0
        wal_mtime_ns: Optional[int] = None
        wal_failed = False
        main_changed_during_wal = False
        for attempt in range(max_retries + 1):
            _unlink_quiet(tmp_wal)
            tmp_wal = None
            _unlink_quiet(tmp_main)
            tmp_main = None
            wal_applied = 0
            wal_mtime_ns = None
            wal_failed = False
            main_changed_during_wal = False

            src_f, src_st = _open_regular_readonly(src)
            sig_open = _stat_sig(src_st)
            orig_src_mtime_ns = src_st.st_mtime_ns
            with src_f:
                first_chunk = src_f.read(PAGE_SIZE)
                if is_plain_sqlite(first_chunk):
                    db_page_size = _plain_sqlite_page_size(first_chunk)
                    if db_page_size is None:
                        if len(first_chunk) < 100:
                            return "skip", 0
                        return "err:corrupt:invalid sqlite page size", 0
                    fmt = "sqlite"
                    if src_st.st_size < db_page_size or (src_st.st_size % db_page_size) != 0:
                        return "err:truncated_page", 0
                    out_f, tmp_main = _create_private_tmp(dst_dir, prefix=tmp_prefix)
                    with out_f:
                        out_f.write(first_chunk)
                        total_written = len(first_chunk)
                        while True:
                            chunk = src_f.read(65536)
                            if not chunk:
                                break
                            out_f.write(chunk)
                            total_written += len(chunk)
                    if total_written < db_page_size or (total_written % db_page_size) != 0:
                        return "err:truncated_page", 0
                else:
                    if len(first_chunk) < PAGE_SIZE:
                        return "skip", 0
                    fmt = database_format(first_chunk)
                    if fmt == "unknown":
                        return "skip", 0
                    db_page_size = PAGE_SIZE
                    if not raw_key or len(raw_key) != 16 or not verify_key_bytes(raw_key, first_chunk):
                        return "badkey", 0
                    out_f, tmp_main = _create_private_tmp(dst_dir, prefix=tmp_prefix)
                    with out_f:
                        plain1 = decrypt_page(raw_key, first_chunk, 1)
                        out_f.write(plain1)
                        page_no = 2
                        while True:
                            chunk = src_f.read(PAGE_SIZE)
                            if not chunk:
                                break
                            if len(chunk) < PAGE_SIZE:
                                return "err:truncated_page_%d" % page_no, 0
                            plain = decrypt_page(raw_key, chunk, page_no)
                            out_f.write(plain)
                            page_no += 1

            if not apply_wal:
                break

            try:
                sig_before = _stat_sig(os.stat(src, follow_symlinks=False))
            except OSError:
                sig_before = None

            if sig_before != sig_open:
                main_changed_during_wal = True
                if attempt < max_retries:
                    continue
                warnings.warn(
                    "企业微信主库在 WAL 合并前持续变动，已放弃 WAL 合并并回退主库 (%s)" % src,
                    stacklevel=2,
                )
                wal_applied = 0
                break

            tmp_wal, wal_applied, wal_mtime_ns, wal_failed = _apply_wal_streaming(
                src, tmp_main, fmt, raw_key, db_page_size
            )

            try:
                sig_after = _stat_sig(os.stat(src, follow_symlinks=False))
            except OSError:
                sig_after = None

            if sig_after != sig_open:
                main_changed_during_wal = True
                _unlink_quiet(tmp_wal)
                tmp_wal = None
                if attempt < max_retries:
                    continue
                warnings.warn(
                    "企业微信主库在 WAL 合并期间持续变动，已放弃 WAL 合并并回退主库 (%s)" % src,
                    stacklevel=2,
                )
                wal_applied = 0
                break

            if tmp_wal is not None:
                _unlink_quiet(tmp_main)
                tmp_main = tmp_wal
                tmp_wal = None
            break

        assert tmp_main is not None
        if wal_applied == 0:
            try:
                _sqlite_quick_check(tmp_main)
            except (sqlite3.Error, ValueError) as exc:
                return "err:corrupt:%s" % exc, 0

        if wal_applied > 0:
            align_ns = max(orig_src_mtime_ns, wal_mtime_ns) if wal_mtime_ns is not None else orig_src_mtime_ns
        elif apply_wal and not wal_failed and not main_changed_during_wal and wal_mtime_ns is not None:
            align_ns = max(orig_src_mtime_ns, wal_mtime_ns)
        else:
            align_ns = orig_src_mtime_ns
        _align_mtime_ns(tmp_main, align_ns)

        os.replace(tmp_main, dst)
        tmp_main = None
        return ("plain" if fmt == "sqlite" else "ok"), wal_applied
    except (OSError, ValueError) as exc:
        return "err:%s" % exc, 0
    finally:
        _unlink_quiet(tmp_wal)
        _unlink_quiet(tmp_main)


def extract_candidate_keys(rec: Optional[Dict]) -> List[bytes]:
    """从 keys.json 单账号记录里提取全部候选 16B 密钥（兼容 data_key 与 profile_key）。"""
    if not rec or not isinstance(rec, dict):
        return []
    out: List[bytes] = []
    seen = set()
    for field in ("db_key", "profile_key"):
        hx = rec.get(field) or ""
        if isinstance(hx, str) and len(hx) == 32:
            try:
                kb = bytes.fromhex(hx)
                if kb not in seen:
                    seen.add(kb)
                    out.append(kb)
            except ValueError:
                pass
    for hx in rec.get("extra_keys") or []:
        if isinstance(hx, str) and len(hx) == 32:
            try:
                kb = bytes.fromhex(hx)
                if kb not in seen:
                    seen.add(kb)
                    out.append(kb)
            except ValueError:
                pass
    return out


def match_key_for_db(db_path: str, candidates: List[bytes]) -> Optional[bytes]:
    for kb in candidates:
        if test_key(db_path, kb):
            return kb
    return None


def account_has_valid_key(account, rec: Optional[Dict]) -> bool:
    cands = extract_candidate_keys(rec)
    if not cands:
        return False
    return bool(
        match_key_for_db(account.message_db, cands)
        or (account.profile_info_db and match_key_for_db(account.profile_info_db, cands))
    )


def missing_profile_db_labels(account, rec: Optional[Dict]) -> List[str]:
    """只读检查账号 Profile 核心加密库中当前候选密钥无法解锁的相对库路径列表。"""
    if account is None:
        return []
    fn = getattr(account, "profile_core_db_files", None)
    db_files: List[str] = []
    if callable(fn):
        try:
            db_files = [p for p in (fn() or []) if isinstance(p, str) and p]
        except OSError:
            db_files = []
    else:
        for attr in ("profile_info_db", "profile_session_db", "profile_contact_db", "profile_voice_db"):
            p = getattr(account, attr, None)
            if isinstance(p, str) and p:
                db_files.append(p)

    if not db_files:
        return []

    cands = extract_candidate_keys(rec)
    profile_dir = getattr(account, "profile_dir", "") or ""
    missing: List[str] = []
    seen_paths = set()
    for src in db_files:
        abs_p = os.path.abspath(src)
        if abs_p in seen_paths:
            continue
        seen_paths.add(abs_p)
        if os.path.islink(src):
            continue
        try:
            f, _ = _open_regular_readonly(src)
            with f:
                head = f.read(PAGE_SIZE)
        except OSError:
            continue
        if len(head) < PAGE_SIZE or not has_wecom_shape(head):
            continue
        if not any(verify_key_bytes(kb, head) for kb in cands):
            if profile_dir:
                try:
                    rel = os.path.relpath(src, profile_dir)
                except ValueError:
                    rel = os.path.basename(src)
            else:
                rel = os.path.basename(src)
            rel_norm = rel.replace("\\", "/")
            if rel_norm not in missing:
                missing.append(rel_norm)
    return missing


def _wecom_header_page_size(page: bytes) -> Optional[int]:
    """从企业微信第 1 页明文碎片 offset 16..18 解析页大小。"""
    if len(page) < 24 or not has_wecom_shape(page):
        return None
    ps = int.from_bytes(page[16:18], "big")
    if ps == 1:
        ps = 65536
    return ps


def diagnose_db_file(db_path: str, candidates: Optional[List[bytes]] = None) -> Dict[str, Any]:
    """只读诊断单个数据库文件的格式、附属 WAL/SHM 状态与候选密钥校验阶段（严格脱敏）。

    绝不返回任何密钥明文或业务正文内容。
    """
    info: Dict[str, Any] = {
        "path": db_path or "",
        "exists": False,
        "size": 0,
        "format": "unreadable",
        "page_size": None,
        "has_wal": False,
        "wal_size": 0,
        "has_shm": False,
        "candidates_tried": 0,
        "matched": False,
        "fail_stage": "unreadable",
        "first_block_mismatch": 0,
        "full_page_rejected": 0,
        "error": "",
    }
    if not isinstance(db_path, str) or not db_path:
        info["error"] = "empty_path"
        return info

    wal_path = db_path + "-wal"
    shm_path = db_path + "-shm"
    if not os.path.islink(wal_path) and os.path.isfile(wal_path):
        info["has_wal"] = True
        try:
            info["wal_size"] = os.path.getsize(wal_path)
        except OSError:
            info["wal_size"] = 0
    if not os.path.islink(shm_path) and os.path.isfile(shm_path):
        info["has_shm"] = True

    if os.path.islink(db_path):
        info["error"] = "symlink"
        return info
    if not os.path.exists(db_path):
        info["error"] = "missing"
        return info

    info["exists"] = True
    try:
        f, st = _open_regular_readonly(db_path)
        info["size"] = int(st.st_size)
        with f:
            head = f.read(PAGE_SIZE)
    except OSError as exc:
        info["error"] = exc.strerror or exc.__class__.__name__
        return info

    if is_plain_sqlite(head):
        ps = _plain_sqlite_page_size(head)
        if ps is not None:
            info["format"] = "sqlite"
            info["page_size"] = ps
            info["matched"] = True
            info["fail_stage"] = ""
            return info
        if len(head) < 100:
            info["format"] = "too_short"
            info["fail_stage"] = "too_short"
            return info
        info["format"] = "unknown"
        info["fail_stage"] = "unknown_header"
        return info

    if len(head) < PAGE_SIZE:
        info["format"] = "too_short"
        info["fail_stage"] = "too_short"
        return info

    fmt = database_format(head)
    info["format"] = fmt
    if fmt != "wecom-aes128":
        info["fail_stage"] = "unknown_header"
        return info

    info["page_size"] = _wecom_header_page_size(head)
    valid_cands = [kb for kb in (candidates or []) if isinstance(kb, (bytes, bytearray)) and len(kb) == 16]
    if not valid_cands:
        info["fail_stage"] = "no_candidates"
        return info

    frag = head[16:24]
    ct0 = head[8:16] + head[24:32]
    iv1 = page_iv(1)
    first_mismatch = 0
    full_rejected = 0
    tried = 0
    for kb_raw in valid_cands:
        kb = bytes(kb_raw)
        tried += 1
        pt0 = AES.new(page_key(kb, 1), AES.MODE_CBC, iv1).decrypt(ct0)
        if pt0[:8] != frag:
            first_mismatch += 1
            continue
        try:
            plain = decrypt_page(kb, head[:PAGE_SIZE], 1)
        except ValueError:
            full_rejected += 1
            continue
        if is_plain_sqlite(plain) and plain[100] in (0, 2, 5, 10, 13):
            info["candidates_tried"] = tried
            info["first_block_mismatch"] = first_mismatch
            info["full_page_rejected"] = full_rejected
            info["matched"] = True
            info["fail_stage"] = ""
            return info
        full_rejected += 1

    info["candidates_tried"] = tried
    info["first_block_mismatch"] = first_mismatch
    info["full_page_rejected"] = full_rejected
    info["fail_stage"] = "full_page_rejected" if full_rejected > 0 else "first_block_mismatch"
    return info


def diagnose_profile_dbs(
    account,
    rec: Optional[Dict],
    include_data: bool = False,
) -> List[Dict[str, Any]]:
    """只读收集账号核心库（默认 Profile 核心库，可选含主库）的脱敏诊断清单。"""
    if account is None:
        return []

    cands = extract_candidate_keys(rec)
    entries: List[Tuple[str, str]] = []
    seen_paths: Set[str] = set()

    if include_data:
        data_files: List[str] = []
        data_fn = getattr(account, "data_db_files", None)
        if callable(data_fn):
            try:
                data_files = [p for p in (data_fn() or []) if isinstance(p, str) and p]
            except OSError:
                data_files = []
        if not data_files:
            msg_db = getattr(account, "message_db", None)
            if isinstance(msg_db, str) and msg_db:
                data_files = [msg_db]
        for src in data_files:
            abs_p = os.path.abspath(src)
            if abs_p in seen_paths:
                continue
            seen_paths.add(abs_p)
            entries.append(("data/" + os.path.basename(src), src))

    prof_files: List[str] = []
    prof_fn = getattr(account, "profile_core_db_files", None)
    if callable(prof_fn):
        try:
            prof_files = [p for p in (prof_fn() or []) if isinstance(p, str) and p]
        except OSError:
            prof_files = []
    else:
        for attr in ("profile_info_db", "profile_session_db", "profile_contact_db", "profile_voice_db"):
            p = getattr(account, attr, None)
            if isinstance(p, str) and p:
                prof_files.append(p)

    profile_dir = getattr(account, "profile_dir", "") or ""
    for src in prof_files:
        abs_p = os.path.abspath(src)
        if abs_p in seen_paths:
            continue
        seen_paths.add(abs_p)
        if profile_dir:
            try:
                rel = os.path.relpath(src, profile_dir)
            except ValueError:
                rel = os.path.basename(src)
        else:
            rel = os.path.basename(src)
        entries.append((rel.replace("\\", "/"), src))

    results: List[Dict[str, Any]] = []
    for label, src in entries:
        item = diagnose_db_file(src, cands)
        item["label"] = label
        results.append(item)
    return results


def decrypt_account(account, out_dir: str, rec: Optional[Dict],
                    verbose: bool = True) -> Tuple[int, List[Tuple[str, str]]]:
    """解密一个企业微信账号的两套核心库与明文 CacheMapping 库到 out_dir，并清理残留旧库。"""
    cands = extract_candidate_keys(rec)
    ok_count = 0
    failed: List[Tuple[str, str]] = []
    expected_rels: Set[str] = set()

    tasks: List[Tuple[str, str]] = []
    for src in account.data_db_files():
        if wx_paths.is_fts_index_db(os.path.basename(src)):
            continue
        rel = os.path.join("data", os.path.basename(src))
        tasks.append((src, os.path.join(out_dir, rel)))

    for src in account.profile_core_db_files():
        if wx_paths.is_fts_index_db(os.path.basename(src)):
            continue
        rel = os.path.join("profile", os.path.relpath(src, account.profile_dir))
        tasks.append((src, os.path.join(out_dir, rel)))

    for src in account.cache_mapping_dbs():
        if wx_paths.is_fts_index_db(os.path.basename(src)):
            continue
        rel = os.path.join("cache_mapping", os.path.basename(src))
        tasks.append((src, os.path.join(out_dir, rel)))

    for src, dst in tasks:
        rel_label = os.path.relpath(dst, out_dir)
        rel_norm = rel_label.replace("\\", "/")
        if os.path.islink(src):
            continue
        try:
            f, _ = _open_regular_readonly(src)
            with f:
                head = f.read(PAGE_SIZE)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                continue
            expected_rels.add(rel_norm)
            failed.append((rel_label, f"err:{exc}"))
            continue

        plain_ps = _plain_sqlite_page_size(head)
        if plain_ps is not None:
            fmt = "sqlite"
        else:
            if len(head) < PAGE_SIZE:
                continue
            fmt = database_format(head)

        key = None
        if fmt == "wecom-aes128":
            expected_rels.add(rel_norm)
            key = next((kb for kb in cands if verify_key_bytes(kb, head)), None)
            if not key:
                failed.append((rel_label, "badkey"))
                if verbose:
                    print("  FAIL %-44s 缺少匹配密钥" % rel_label)
                continue
        elif fmt == "sqlite":
            expected_rels.add(rel_norm)
        elif fmt == "unknown":
            continue

        status, wal_n = decrypt_file(src, dst, key, apply_wal=True)
        if status in ("ok", "plain"):
            ok_count += 1
            if verbose:
                tag = "plain" if status == "plain" else "ok   "
                wal_tag = (" (WAL +%d 帧)" % wal_n) if wal_n else ""
                print("  %s %-44s %9d B%s" % (tag, rel_label, os.path.getsize(dst), wal_tag))
        elif status != "skip":
            failed.append((rel_label, status))
            if verbose:
                print("  FAIL %-44s %s" % (rel_label, status))

    _prune_stale_dbs(out_dir, expected_rels)
    return ok_count, failed
