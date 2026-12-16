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

import hashlib
import os
import sqlite3
import struct
import warnings
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from Crypto.Cipher import AES

PAGE_SIZE = 4096
SQLITE_HDR = b"SQLite format 3\x00"
KEY_TAG = b"sAlT"

_IV_CACHE: Dict[int, bytes] = {}


def is_plain_sqlite(page: bytes) -> bool:
    return page.startswith(SQLITE_HDR)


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


def page_iv(page_no: int) -> bytes:
    if page_no < 1:
        raise ValueError("page_no 必须从 1 开始")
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
    return hashlib.md5(raw_key + struct.pack("<I", page_no) + KEY_TAG).digest()


def decrypt_page(raw_key: bytes, page: bytes, page_no: int) -> bytes:
    if len(page) < PAGE_SIZE:
        page = page + b"\x00" * (PAGE_SIZE - len(page))
    elif len(page) > PAGE_SIZE:
        page = page[:PAGE_SIZE]

    cipher = AES.new(page_key(raw_key, page_no), AES.MODE_CBC, page_iv(page_no))
    if page_no == 1 and has_wecom_shape(page):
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
    if not db_path or not os.path.isfile(db_path) or len(raw_key) != 16:
        return False
    try:
        with open(db_path, "rb") as f:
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


def _wal_committed_frames(wal: bytes) -> List[Tuple[int, int, bytes]]:
    """解析 WAL 日志，仅返回截至最后一次已提交事务（commit > 0）的全部有效帧。"""
    if len(wal) < 32:
        return []
    magic = int.from_bytes(wal[:4], "big")
    if magic not in (0x377F0682, 0x377F0683):
        return []
    big_endian_words = magic == 0x377F0683
    ps = int.from_bytes(wal[8:12], "big")
    if ps == 1:
        ps = 65536
    if ps != PAGE_SIZE:
        return []

    s1, s2 = _wal_checksum(wal[:24], big_endian_words)
    if (s1, s2) != struct.unpack(">II", wal[24:32]):
        return []

    salt = wal[16:24]
    frame_sz = 24 + PAGE_SIZE
    frames: List[Tuple[int, int, bytes]] = []
    off = 32
    n = len(wal)
    while off + frame_sz <= n:
        hdr = wal[off:off + 24]
        pgno = int.from_bytes(hdr[:4], "big")
        commit = int.from_bytes(hdr[4:8], "big")
        if pgno < 1 or hdr[8:16] != salt:
            break
        frame_page = wal[off + 24:off + frame_sz]
        s1, s2 = _wal_checksum(hdr[:8], big_endian_words, s1, s2)
        s1, s2 = _wal_checksum(frame_page, big_endian_words, s1, s2)
        if (s1, s2) != struct.unpack(">II", hdr[16:24]):
            break
        frames.append((pgno, commit, frame_page))
        off += frame_sz

    last_commit_idx = -1
    for idx, (_pg, commit, _data) in enumerate(frames):
        if commit > 0:
            last_commit_idx = idx
    return frames[:last_commit_idx + 1] if last_commit_idx >= 0 else []


def _sqlite_quick_check(db_path: str) -> None:
    """只读执行 PRAGMA quick_check(1)，未返回 [('ok',)] 或抛出 sqlite3.Error 时报错。"""
    uri = Path(db_path).resolve().as_uri() + "?immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute("PRAGMA quick_check(1)").fetchall()
    finally:
        con.close()
    if rows != [("ok",)]:
        raise ValueError("PRAGMA quick_check(1) 失败: %r" % (rows,))


def _apply_wal_streaming(
    src: str,
    tmp_dst: str,
    fmt: str,
    raw_key: Optional[bytes],
) -> int:
    """基于同一文件句柄双遍流式扫描并应用 WAL，异常或 quick_check 失败时告警并完整回滚。"""
    wal_path = src + "-wal"
    if not os.path.isfile(wal_path):
        return 0

    orig_size = os.path.getsize(tmp_dst)
    orig_pages = orig_size // PAGE_SIZE
    backup: Dict[int, Optional[bytes]] = {}
    wal_applied = 0

    try:
        with open(wal_path, "rb") as wf:
            # 第一遍：仅流式校验 WAL 头与每帧元数据，定位最后一次 commit > 0 的帧边界
            hdr = wf.read(32)
            if len(hdr) < 32:
                return 0
            magic = int.from_bytes(hdr[:4], "big")
            if magic not in (0x377F0682, 0x377F0683):
                return 0
            big_endian_words = magic == 0x377F0683
            ps = int.from_bytes(hdr[8:12], "big")
            if ps == 1:
                ps = 65536
            if ps != PAGE_SIZE:
                return 0

            hdr_s1, hdr_s2 = _wal_checksum(hdr[:24], big_endian_words)
            if (hdr_s1, hdr_s2) != struct.unpack(">II", hdr[24:32]):
                return 0

            salt = hdr[16:24]
            frame_sz = 24 + PAGE_SIZE
            s1, s2 = hdr_s1, hdr_s2
            last_commit_idx = -1
            frame_idx = 0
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
                if commit > 0:
                    last_commit_idx = frame_idx
                frame_idx += 1

            if last_commit_idx < 0:
                return 0

            # 第二遍：同一句柄 seek(32) 重算累积校验和并逐帧解密覆写 tmp_dst
            wf.seek(32)
            s1, s2 = hdr_s1, hdr_s2
            final_pages: Optional[int] = None
            with open(tmp_dst, "r+b") as out_f:
                for idx in range(last_commit_idx + 1):
                    chunk = wf.read(frame_sz)
                    if len(chunk) < frame_sz:
                        raise ValueError("WAL 第二遍读取第 %d 帧时长度不足" % idx)
                    fhdr = chunk[:24]
                    pgno = int.from_bytes(fhdr[:4], "big")
                    commit = int.from_bytes(fhdr[4:8], "big")
                    if pgno < 1 or fhdr[8:16] != salt:
                        raise ValueError("WAL 第二遍第 %d 帧 salt 或页号失配" % idx)
                    fpage = chunk[24:]
                    s1, s2 = _wal_checksum(fhdr[:8], big_endian_words, s1, s2)
                    s1, s2 = _wal_checksum(fpage, big_endian_words, s1, s2)
                    if (s1, s2) != struct.unpack(">II", fhdr[16:24]):
                        raise ValueError("WAL 第二遍第 %d 帧校验和失配" % idx)

                    plain = fpage if fmt == "sqlite" else decrypt_page(raw_key, fpage, pgno)  # type: ignore[arg-type]
                    if pgno not in backup:
                        if pgno <= orig_pages:
                            out_f.seek((pgno - 1) * PAGE_SIZE)
                            backup[pgno] = out_f.read(PAGE_SIZE)
                        else:
                            backup[pgno] = None
                    out_f.seek((pgno - 1) * PAGE_SIZE)
                    out_f.write(plain)
                    wal_applied += 1
                    if commit > 0:
                        final_pages = commit

                if final_pages is not None and final_pages > 0:
                    target_len = final_pages * PAGE_SIZE
                    if target_len < orig_size:
                        for pno in range(final_pages + 1, orig_pages + 1):
                            if pno not in backup:
                                out_f.seek((pno - 1) * PAGE_SIZE)
                                backup[pno] = out_f.read(PAGE_SIZE)
                    out_f.truncate(target_len)

        _sqlite_quick_check(tmp_dst)
        return wal_applied
    except Exception as exc:  # noqa: BLE001
        warnings.warn(
            "企业微信 WAL 离线合并失败，已回退为主库解密结果 (%s): %s" % (src, exc),
            stacklevel=2,
        )
        if backup or (os.path.exists(tmp_dst) and os.path.getsize(tmp_dst) != orig_size):
            with open(tmp_dst, "r+b") as out_f:
                out_f.truncate(orig_size)
                for pgno, orig_bytes in backup.items():
                    if orig_bytes is not None:
                        out_f.seek((pgno - 1) * PAGE_SIZE)
                        out_f.write(orig_bytes)
        return 0


def decrypt_file(src: str, dst: str, raw_key: Optional[bytes],
                 apply_wal: bool = True) -> Tuple[str, int]:
    """按页流式解密（或原样合并明文库 WAL）单个 .db 文件到 dst。

    返回 ``(状态码, 合并的 WAL 帧数)``，状态码为 ``ok`` / ``plain`` / ``skip`` / ``badkey`` / ``err:*``。
    """
    try:
        src_f = open(src, "rb")
    except OSError as exc:
        return "err:%s" % exc, 0

    tmp_dst = dst + ".tmp"
    wal_applied = 0
    try:
        with src_f:
            first_page = src_f.read(PAGE_SIZE)
            if len(first_page) < PAGE_SIZE:
                return "skip", 0

            fmt = database_format(first_page)
            if fmt == "unknown":
                return "skip", 0
            if fmt == "wecom-aes128":
                if not raw_key or len(raw_key) != 16 or not verify_key_bytes(raw_key, first_page):
                    return "badkey", 0

            os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
            with open(tmp_dst, "w+b") as out_f:
                plain1 = first_page if fmt == "sqlite" else decrypt_page(raw_key, first_page, 1)  # type: ignore[arg-type]
                out_f.write(plain1)
                page_no = 2
                while True:
                    chunk = src_f.read(PAGE_SIZE)
                    if not chunk:
                        break
                    if len(chunk) < PAGE_SIZE:
                        chunk = chunk + b"\x00" * (PAGE_SIZE - len(chunk))
                    plain = chunk if fmt == "sqlite" else decrypt_page(raw_key, chunk, page_no)  # type: ignore[arg-type]
                    out_f.write(plain)
                    page_no += 1

        if apply_wal:
            wal_applied = _apply_wal_streaming(src, tmp_dst, fmt, raw_key)

        if wal_applied == 0:
            try:
                _sqlite_quick_check(tmp_dst)
            except (sqlite3.Error, ValueError) as exc:
                return "err:corrupt:%s" % exc, 0

        os.replace(tmp_dst, dst)
        return ("plain" if fmt == "sqlite" else "ok"), wal_applied
    finally:
        if os.path.exists(tmp_dst):
            try:
                os.unlink(tmp_dst)
            except OSError:
                pass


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


def decrypt_account(account, out_dir: str, rec: Optional[Dict],
                    verbose: bool = True) -> Tuple[int, List[Tuple[str, str]]]:
    """解密一个企业微信账号的两套核心库与明文 CacheMapping 库到 out_dir。"""
    cands = extract_candidate_keys(rec)
    ok_count = 0
    failed: List[Tuple[str, str]] = []

    tasks: List[Tuple[str, str]] = []
    for src in account.data_db_files():
        rel = os.path.join("data", os.path.basename(src))
        tasks.append((src, os.path.join(out_dir, rel)))

    for src in account.profile_core_db_files():
        rel = os.path.join("profile", os.path.relpath(src, account.profile_dir))
        tasks.append((src, os.path.join(out_dir, rel)))

    for src in account.cache_mapping_dbs():
        rel = os.path.join("cache_mapping", os.path.basename(src))
        tasks.append((src, os.path.join(out_dir, rel)))

    for src, dst in tasks:
        rel_label = os.path.relpath(dst, out_dir)
        try:
            with open(src, "rb") as f:
                head = f.read(PAGE_SIZE)
        except OSError as exc:
            failed.append((rel_label, f"err:{exc}"))
            continue
        if len(head) < PAGE_SIZE:
            continue
        fmt = database_format(head)
        key = None
        if fmt == "wecom-aes128":
            key = match_key_for_db(src, cands)
            if not key:
                failed.append((rel_label, "badkey"))
                if verbose:
                    print("  FAIL %-44s 缺少匹配密钥" % rel_label)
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

    return ok_count, failed
