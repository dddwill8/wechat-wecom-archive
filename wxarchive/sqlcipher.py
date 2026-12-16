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

import hashlib
import hmac
import os
import sqlite3
import struct
import warnings
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2

PAGE, SALT, IV, HMAC, RES = 4096, 16, 16, 64, 80
SQLITE_HDR = b"SQLite format 3\x00"
KDF_ROUNDS = 256000
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
WAL_HDR_SIZE = 32
WAL_FRAME_HDR_SIZE = 24
WAL_VERSION = 3007000


def _derive(raw_key: bytes, salt: bytes, rounds: int = KDF_ROUNDS) -> bytes:
    return PBKDF2(raw_key, salt, 32, count=rounds, hmac_hash_module=SHA512)


def _derive_mac_key(enc_key: bytes, salt: bytes) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return PBKDF2(enc_key, mac_salt, 32, count=2, hmac_hash_module=SHA512)


def _verify_page_hmac(mac_key: bytes, page: bytes, page_no: int) -> bool:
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
    for off in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(word_fmt, data, off)
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def _read_wal_committed_frames(wal_path: str) -> List[Tuple[int, int, bytes]]:
    """解析 WAL 头与帧，返回截至最后一次 commit > 0 的已提交帧。"""
    with open(wal_path, "rb") as wf:
        hdr = wf.read(WAL_HDR_SIZE)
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
        s0, s1 = _wal_checksum(hdr[:24], 0, 0, word_fmt)
        if (s0, s1) != (exp_s0, exp_s1):
            raise ValueError("WAL 头校验和不匹配")

        frames: List[Tuple[int, int, bytes]] = []
        frame_sz = WAL_FRAME_HDR_SIZE + PAGE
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
            frames.append((pgno, commit, fpage))

    last_commit_idx = -1
    for idx, (_pg, commit, _data) in enumerate(frames):
        if commit > 0:
            last_commit_idx = idx
    return frames[: last_commit_idx + 1] if last_commit_idx >= 0 else []


def _sqlite_quick_check(db_path: str) -> None:
    uri = Path(db_path).resolve().as_uri() + "?immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute("PRAGMA quick_check(1)").fetchall()
    finally:
        con.close()
    if rows != [("ok",)]:
        raise ValueError("PRAGMA quick_check(1) 失败: %r" % (rows,))


def _apply_wal_with_fallback(
    src: str,
    tmp_dst: str,
    enc_key: bytes,
    mac_key: bytes,
    has_hmac: bool,
) -> None:
    wal_path = src + "-wal"
    if not os.path.isfile(wal_path) or os.path.getsize(wal_path) == 0:
        return

    orig_size = os.path.getsize(tmp_dst)
    orig_pages = orig_size // PAGE
    backup: Dict[int, Optional[bytes]] = {}

    try:
        frames = _read_wal_committed_frames(wal_path)
        if not frames:
            return

        final_pages: Optional[int] = None
        with open(tmp_dst, "r+b") as tf:
            for pgno, commit, fpage in frames:
                if has_hmac and not _verify_page_hmac(mac_key, fpage, pgno):
                    raise ValueError("WAL 帧 page %d HMAC 校验失败" % pgno)
                plain = _decrypt_page(enc_key, fpage, pgno)
                if pgno == 1 and not _is_valid_page1_header(plain[16:32]):
                    raise ValueError("WAL 帧 page 1 页头异常")
                if pgno not in backup:
                    if pgno <= orig_pages:
                        tf.seek((pgno - 1) * PAGE)
                        backup[pgno] = tf.read(PAGE)
                    else:
                        backup[pgno] = None
                tf.seek((pgno - 1) * PAGE)
                tf.write(plain)
                if commit > 0:
                    final_pages = commit

            if final_pages is not None and final_pages > 0:
                target_len = final_pages * PAGE
                if target_len < orig_size:
                    for pno in range(final_pages + 1, orig_pages + 1):
                        if pno not in backup:
                            tf.seek((pno - 1) * PAGE)
                            backup[pno] = tf.read(PAGE)
                tf.truncate(target_len)

        _sqlite_quick_check(tmp_dst)
    except Exception as exc:  # noqa: BLE001
        warnings.warn(
            "WAL 离线合并失败，已回退为主库解密结果 (%s): %s" % (src, exc),
            stacklevel=2,
        )
        if backup:
            with open(tmp_dst, "r+b") as tf:
                tf.truncate(orig_size)
                for pgno, orig_bytes in backup.items():
                    if orig_bytes is not None:
                        tf.seek((pgno - 1) * PAGE)
                        tf.write(orig_bytes)


def looks_like_sqlite(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(16) == SQLITE_HDR
    except OSError:
        return False


def test_key(db_path: str, raw_key: bytes, rounds: int = KDF_ROUNDS) -> bool:
    """只解第一页来判断密钥对不对，成本极低。"""
    try:
        with open(db_path, "rb") as f:
            head = f.read(PAGE)
    except OSError:
        return False
    if len(head) < PAGE or head[:16] == SQLITE_HDR[:16]:
        return False
    enc_key = _derive(raw_key, head[:SALT], rounds)
    iv = head[PAGE - RES: PAGE - RES + IV]
    pt16 = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(head[SALT: SALT + 16])
    return _is_valid_page1_header(pt16)


def decrypt_file(src: str, dst: str, raw_key: bytes,
                 rounds: int = KDF_ROUNDS, apply_wal: bool = True) -> str:
    """解密单个库；返回 ok / skip（已经是明文）/ badkey / err:*。"""
    with open(src, "rb") as sf:
        page1 = sf.read(PAGE)
        if len(page1) < PAGE:
            return "skip"
        if page1[:16] == SQLITE_HDR[:16]:
            return "skip"

        salt = page1[:SALT]
        enc_key = _derive(raw_key, salt, rounds)
        mac_key = _derive_mac_key(enc_key, salt)
        plain1 = _decrypt_page(enc_key, page1, 1)
        if not _is_valid_page1_header(plain1[16:32]):
            return "badkey"

        has_hmac = _verify_page_hmac(mac_key, page1, 1)

        os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
        tmp_dst = dst + ".tmp"
        try:
            with open(tmp_dst, "w+b") as tf:
                tf.write(plain1)
                page_no = 2
                while True:
                    chunk = sf.read(PAGE)
                    if not chunk:
                        break
                    if len(chunk) < PAGE:
                        tf.write(chunk)
                        break
                    if has_hmac and not _verify_page_hmac(mac_key, chunk, page_no):
                        return "err:hmac_page_%d" % page_no
                    tf.write(_decrypt_page(enc_key, chunk, page_no))
                    page_no += 1

            if apply_wal:
                _apply_wal_with_fallback(src, tmp_dst, enc_key, mac_key, has_hmac)

            os.replace(tmp_dst, dst)
        finally:
            if os.path.exists(tmp_dst):
                try:
                    os.remove(tmp_dst)
                except OSError:
                    pass
    return "ok"


def decrypt_storage(db_storage: str, out_dir: str, raw_key: bytes,
                    rounds: int = KDF_ROUNDS, verbose: bool = True):
    """解密整个 db_storage 目录，返回 (成功数, 失败列表)。"""
    ok, failed = 0, []
    for base, _, files in os.walk(db_storage):
        for name in sorted(files):
            if not name.endswith(".db"):
                continue
            src = os.path.join(base, name)
            rel = os.path.relpath(src, db_storage)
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
    return ok, failed


def best_rounds(db_path: str, raw_key: bytes,
                candidates=(256000, 64000, 4000)) -> Optional[int]:
    """微信不同版本 KDF 轮数可能不同，挨个试一遍。"""
    for r in candidates:
        if test_key(db_path, raw_key, r):
            return r
    return None
