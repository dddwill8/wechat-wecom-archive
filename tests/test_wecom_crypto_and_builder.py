import hashlib
import json
import os
import sqlite3
import stat
import struct
import tempfile
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

from Crypto.Cipher import AES

from wxarchive.wecom import builder as wecom_builder
from wxarchive.wecom import crypto as wecom_crypto
from wxarchive.wecom import media as wecom_media
from wxarchive.wecom.paths import WeComAccount


def _make_wal_header(magic: int, salt: bytes, page_size: int = 4096,
                     version: int = 3007000) -> bytes:
    big_endian = magic == 0x377F0683
    hdr24 = struct.pack(">IIII", magic, version, page_size, 1) + salt[:8]
    s1, s2 = wecom_crypto._wal_checksum(hdr24, big_endian)
    return hdr24 + struct.pack(">II", s1, s2)


def _count_committed_wal_frames(wal: bytes, page_size: int = 4096) -> int:
    """测试辅助：按 SQLite WAL 校验和规则统计截至最后一次 commit > 0 的帧数。"""
    if len(wal) < 32:
        return 0
    magic = int.from_bytes(wal[:4], "big")
    if magic not in (0x377F0682, 0x377F0683):
        return 0
    if int.from_bytes(wal[4:8], "big") != 3007000:
        return 0
    big_endian = magic == 0x377F0683
    ps = int.from_bytes(wal[8:12], "big")
    if ps == 1:
        ps = 65536
    if ps != page_size:
        return 0
    s1, s2 = wecom_crypto._wal_checksum(wal[:24], big_endian)
    if (s1, s2) != struct.unpack(">II", wal[24:32]):
        return 0
    salt = wal[16:24]
    frame_sz = 24 + page_size
    off = 32
    idx = 0
    last_commit = -1
    while off + frame_sz <= len(wal):
        fhdr = wal[off:off + 24]
        pgno = int.from_bytes(fhdr[:4], "big")
        commit = int.from_bytes(fhdr[4:8], "big")
        if pgno < 1 or fhdr[8:16] != salt:
            break
        fpage = wal[off + 24:off + frame_sz]
        s1, s2 = wecom_crypto._wal_checksum(fhdr[:8], big_endian, s1, s2)
        s1, s2 = wecom_crypto._wal_checksum(fpage, big_endian, s1, s2)
        if (s1, s2) != struct.unpack(">II", fhdr[16:24]):
            break
        if commit > 0:
            last_commit = idx
        idx += 1
        off += frame_sz
    return last_commit + 1 if last_commit >= 0 else 0


def _list_wal_frames_meta(wal: bytes, page_size: int = 4096) -> list[tuple[int, int]]:
    """测试辅助：返回 WAL 已提交范围内所有帧的 (pgno, commit) 列表。"""
    n = _count_committed_wal_frames(wal, page_size=page_size)
    frame_sz = 24 + page_size
    out = []
    for idx in range(n):
        off = 32 + idx * frame_sz
        pgno = int.from_bytes(wal[off:off + 4], "big")
        commit = int.from_bytes(wal[off + 4:off + 8], "big")
        out.append((pgno, commit))
    return out


def _make_wal_frame(magic: int, pgno: int, commit: int, salt: bytes,
                    page_data: bytes, s1: int, s2: int) -> tuple[bytes, int, int]:
    big_endian = magic == 0x377F0683
    hdr16 = struct.pack(">II", pgno, commit) + salt[:8]
    s1, s2 = wecom_crypto._wal_checksum(hdr16[:8], big_endian, s1, s2)
    s1, s2 = wecom_crypto._wal_checksum(page_data, big_endian, s1, s2)
    return hdr16 + struct.pack(">II", s1, s2) + page_data, s1, s2


def _encrypt_plain_db(plain_path: str, enc_path: str, raw_key: bytes) -> None:
    with open(plain_path, "rb") as f:
        data = f.read()
    ps = wecom_crypto.PAGE_SIZE
    out = bytearray()
    for idx in range(0, len(data), ps):
        page = data[idx:idx + ps]
        if len(page) < ps:
            page = page + b"\x00" * (ps - len(page))
        out.extend(wecom_crypto.encrypt_page(raw_key, page, (idx // ps) + 1))
    with open(enc_path, "wb") as f:
        f.write(out)


def _encrypt_plain_wal(plain_wal_path: str, enc_wal_path: str, raw_key: bytes) -> None:
    with open(plain_wal_path, "rb") as f:
        wal = f.read()
    ps = wecom_crypto.PAGE_SIZE
    magic = int.from_bytes(wal[:4], "big")
    big_endian = magic == 0x377F0683
    salt = wal[16:24]
    s1, s2 = struct.unpack(">II", wal[24:32])
    frame_sz = 24 + ps
    out = bytearray(wal[:32])
    off = 32
    while off + frame_sz <= len(wal):
        hdr = wal[off:off + 24]
        pgno = int.from_bytes(hdr[:4], "big")
        commit = int.from_bytes(hdr[4:8], "big")
        page = wal[off + 24:off + frame_sz]
        enc_page = wecom_crypto.encrypt_page(raw_key, page, pgno)
        frame, s1, s2 = _make_wal_frame(magic, pgno, commit, salt, enc_page, s1, s2)
        out.extend(frame)
        off += frame_sz
    with open(enc_wal_path, "wb") as f:
        f.write(out)


class WeComCryptoWalTest(unittest.TestCase):
    def test_real_sqlite_wal_checksum_and_streaming_decrypt(self):
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            enc_db = os.path.join(tmp, "enc.db")
            enc_wal = enc_db + "-wal"
            dec_db = os.path.join(tmp, "dec.db")

            # 1) 用真实 sqlite3 生成主库（2 页以上），再切 WAL 写入跨页新增数据
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(10):
                con.execute("INSERT INTO t(id, body) VALUES(?, ?)", (i, ("A" * 400) + str(i)))
            con.commit()
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            for i in range(10, 40):
                con.execute("INSERT INTO t(id, body) VALUES(?, ?)", (i, ("B" * 400) + str(i)))
            con.commit()

            plain_wal = plain_db + "-wal"
            self.assertTrue(os.path.isfile(plain_wal))
            with open(plain_wal, "rb") as wf:
                raw_wal = wf.read()

            # 原生 WAL 应能通过累积校验和并解析出全部已提交帧
            committed_n = _count_committed_wal_frames(raw_wal)
            self.assertGreater(committed_n, 0)

            # 构造加密库 + 加密 WAL，并追加一个未提交残留帧 + 篡改帧
            _encrypt_plain_wal(plain_wal, enc_wal, raw_key)
            with open(enc_wal, "rb") as ewf:
                enc_wal_bytes = bytearray(ewf.read())

            # 末尾追加一帧 salt 相同但校验和错误的半写/篡改帧
            salt = bytes(enc_wal_bytes[16:24])
            bad_frame = struct.pack(">II", 1, 999) + salt + b"\x00" * 8 + (b"\xff" * 4096)
            with open(enc_wal, "wb") as ewf:
                ewf.write(enc_wal_bytes + bad_frame)

            status, wal_n = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(status, "ok")
            self.assertEqual(wal_n, committed_n)

            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            cnt = dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0]
            self.assertEqual(cnt, 40)
            dcon.close()
            con.close()

    def test_wal_big_endian_magic_and_shrink_truncate(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            shrunk_db = os.path.join(tmp, "shrunk.db")
            dec_db = os.path.join(tmp, "dec.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(30):
                con.execute("INSERT INTO t(id, body) VALUES(?, ?)", (i, "X" * 500))
            con.commit()
            con.close()

            orig_size = os.path.getsize(plain_db)
            orig_pages = orig_size // 4096
            self.assertGreater(orig_pages, 2)

            # 构造真实合法的 2 页 SQLite 库样本作为缩容后的 WAL 帧负载
            scon = sqlite3.connect(shrunk_db)
            scon.execute("PRAGMA page_size=4096")
            scon.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            scon.execute("INSERT INTO t(id, body) VALUES(?, ?)", (1, "shrunk"))
            scon.commit()
            scon.close()
            self.assertEqual(os.path.getsize(shrunk_db), 2 * 4096)
            with open(shrunk_db, "rb") as sf:
                s_page1 = sf.read(4096)
                s_page2 = sf.read(4096)

            # 构造大端 0x377F0683 WAL，将 commit 页数缩容为 2 页，并在第 2 帧后篡改第 3 帧
            magic = 0x377F0683
            salt = b"\x11\x22\x33\x44\x55\x66\x77\x88"
            wal_hdr = _make_wal_header(magic, salt)
            s1, s2 = struct.unpack(">II", wal_hdr[24:32])
            f1, s1, s2 = _make_wal_frame(magic, 1, 0, salt, s_page1, s1, s2)
            f2, s1, s2 = _make_wal_frame(magic, 2, 2, salt, s_page2, s1, s2)
            # 第 3 帧故意破坏校验和，不应被采纳
            f3_bad, _, _ = _make_wal_frame(magic, 2, 5, salt, b"\xaa" * 4096, s1, s2)
            f3_bad = f3_bad[:16] + b"\x00\x00\x00\x00\x00\x00\x00\x00" + f3_bad[24:]

            with open(plain_db + "-wal", "wb") as wf:
                wf.write(wal_hdr + f1 + f2 + f3_bad)

            status, wal_n = wecom_crypto.decrypt_file(plain_db, dec_db, None, apply_wal=True)
            self.assertEqual(status, "plain")
            self.assertEqual(wal_n, 2)
            self.assertEqual(os.path.getsize(dec_db), 2 * 4096)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(dcon.execute("SELECT id, body FROM t").fetchall(), [(1, "shrunk")])
            dcon.close()

    def test_wal_mid_frame_decrypt_error_or_quick_check_fail_rolls_back(self):
        raw_key = b"0123456789abcdef"
        wrong_key = b"fedcba9876543210"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            enc_db = os.path.join(tmp, "enc.db")
            enc_wal = enc_db + "-wal"
            dec_db = os.path.join(tmp, "dec.db")

            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(20):
                con.execute("INSERT INTO t(id, body) VALUES(?, ?)", (i, ("M" * 400) + str(i)))
            con.commit()
            con.close()

            orig_bytes = Path(plain_db).read_bytes()
            orig_size = len(orig_bytes)
            orig_pages = orig_size // 4096
            self.assertGreater(orig_pages, 2)
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            magic = 0x377F0682
            salt = b"\x21\x22\x23\x24\x25\x26\x27\x28"

            # 场景 A：WAL 中途帧解密抛出 ValueError（第 1 帧改写第 2 页，第 2 帧用错误密钥加密第 1 页）
            wal_hdr = _make_wal_header(magic, salt)
            s1, s2 = struct.unpack(">II", wal_hdr[24:32])
            enc_p2_mut = wecom_crypto.encrypt_page(raw_key, b"\xcd" * 4096, 2)
            enc_p1_wrong = wecom_crypto.encrypt_page(wrong_key, orig_bytes[:4096], 1)
            f1, s1, s2 = _make_wal_frame(magic, 2, 0, salt, enc_p2_mut, s1, s2)
            f2, s1, s2 = _make_wal_frame(magic, 1, orig_pages, salt, enc_p1_wrong, s1, s2)
            Path(enc_wal).write_bytes(wal_hdr + f1 + f2)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                status, wal_n = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(status, "ok")
            self.assertEqual(wal_n, 0)
            self.assertTrue(len(caught) >= 1)
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 20)
            dcon.close()

            # 场景 B：WAL 合法解密但页面与主库失配（截断为 2 页且破坏第 2 页），导致 quick_check(1) 失败并完整回滚
            wal_hdr_b = _make_wal_header(magic, salt)
            s1, s2 = struct.unpack(">II", wal_hdr_b[24:32])
            enc_p2_corrupt = wecom_crypto.encrypt_page(raw_key, b"\xef" * 4096, 2)
            fb1, s1, s2 = _make_wal_frame(magic, 2, 2, salt, enc_p2_corrupt, s1, s2)
            Path(enc_wal).write_bytes(wal_hdr_b + fb1)

            with warnings.catch_warnings(record=True) as caught_b:
                warnings.simplefilter("always")
                status_b, wal_n_b = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(status_b, "ok")
            self.assertEqual(wal_n_b, 0)
            self.assertTrue(len(caught_b) >= 1)
            self.assertEqual(os.path.getsize(dec_db), orig_size)
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 20)
            dcon.close()

    def test_corrupt_main_db_preserves_existing_dst_and_cleans_tmp(self):
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            old_db = os.path.join(tmp, "old.db")
            dst_db = os.path.join(tmp, "dst.db")
            bad_plain = os.path.join(tmp, "bad_plain.db")
            bad_enc = os.path.join(tmp, "bad_enc.db")

            # 先在 dst 放一份完好的历史库
            ocon = sqlite3.connect(old_db)
            ocon.execute("PRAGMA page_size=4096")
            ocon.execute("CREATE TABLE keep(id INTEGER PRIMARY KEY, v TEXT)")
            ocon.execute("INSERT INTO keep VALUES(1, 'intact')")
            ocon.commit()
            ocon.close()
            old_bytes = Path(old_db).read_bytes()
            Path(dst_db).write_bytes(old_bytes)

            # 构造第 1 页合法但第 2 页损坏的加密主库
            bcon = sqlite3.connect(bad_plain)
            bcon.execute("PRAGMA page_size=4096")
            bcon.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(10):
                bcon.execute("INSERT INTO t VALUES(?, ?)", (i, "D" * 400))
            bcon.commit()
            bcon.close()
            raw_bad = bytearray(Path(bad_plain).read_bytes())
            self.assertGreaterEqual(len(raw_bad), 2 * 4096)
            raw_bad[4096:8192] = b"\xde\xad\xbe\xef" * 1024
            Path(bad_plain).write_bytes(raw_bad)
            _encrypt_plain_db(bad_plain, bad_enc, raw_key)

            status, wal_n = wecom_crypto.decrypt_file(bad_enc, dst_db, raw_key, apply_wal=True)
            self.assertTrue(status.startswith("err:corrupt:"), status)
            self.assertEqual(wal_n, 0)
            self.assertFalse(os.path.exists(dst_db + ".tmp"))
            self.assertEqual(Path(dst_db).read_bytes(), old_bytes)

    def test_wal_header_checksum_mismatch_rejected(self):
        self.assertFalse(hasattr(wecom_crypto, "_wal_committed_frames"))
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            dec_db = os.path.join(tmp, "dec.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            con.execute("INSERT INTO t VALUES(1, 'orig')")
            con.commit()
            con.close()
            orig_bytes = Path(plain_db).read_bytes()

            salt = b"\x01\x02\x03\x04\x05\x06\x07\x08"
            hdr = _make_wal_header(0x377F0682, salt)
            s1, s2 = struct.unpack(">II", hdr[24:32])
            f1, _, _ = _make_wal_frame(0x377F0682, 1, 1, salt, orig_bytes[:4096], s1, s2)
            bad_hdr = hdr[:24] + b"\xff\xff\xff\xff\xff\xff\xff\xff"
            Path(plain_db + "-wal").write_bytes(bad_hdr + f1)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                status, wal_n = wecom_crypto.decrypt_file(plain_db, dec_db, None, apply_wal=True)
            self.assertEqual(status, "plain")
            self.assertEqual(wal_n, 0)
            self.assertTrue(any("WAL" in str(w.message) for w in caught))
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)

    def test_malicious_wal_bounds_and_header_db_size_mismatch_rejected(self):
        """验收 1：恶意 WAL（超大 pgno/commit、伪造 commit、in_header_db_size 失配）全部拦截告警并无损回退。"""
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            dec_db = os.path.join(tmp, "dec.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(15):
                con.execute("INSERT INTO t VALUES(?, ?)", (i, "V" * 400))
            con.commit()
            con.close()
            orig_bytes = Path(plain_db).read_bytes()
            orig_size = len(orig_bytes)
            orig_pages = orig_size // 4096
            self.assertGreaterEqual(orig_pages, 3)

            magic = 0x377F0682
            salt = b"\x31\x32\x33\x34\x35\x36\x37\x38"
            page2 = orig_bytes[4096:8192]

            cases = [
                ("pgno_0x7FFFFFFE", 0x7FFFFFFE, orig_pages),
                ("commit_0x7FFFFFFE", 2, 0x7FFFFFFE),
                ("pgno_0xFFFFFFFF", 0xFFFFFFFF, orig_pages),
                ("commit_0xFFFFFFFF", 2, 0xFFFFFFFF),
                ("forged_commit_over_bound", 2, orig_pages + 50),
                # 在第一层上界 (orig_pages + 1 + 1) 以内，但与 Page 1 头 in_header_db_size 失配
                ("header_db_size_mismatch", 2, orig_pages + 1),
            ]
            for label, pgno, commit in cases:
                with self.subTest(case=label):
                    hdr = _make_wal_header(magic, salt)
                    s1, s2 = struct.unpack(">II", hdr[24:32])
                    f1, _, _ = _make_wal_frame(magic, pgno, commit, salt, page2, s1, s2)
                    Path(plain_db + "-wal").write_bytes(hdr + f1)

                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter("always")
                        status, wal_n = wecom_crypto.decrypt_file(plain_db, dec_db, None, apply_wal=True)
                    self.assertEqual(status, "plain")
                    self.assertEqual(wal_n, 0)
                    self.assertTrue(any("WAL" in str(w.message) for w in caught), label)
                    self.assertEqual(os.path.getsize(dec_db), orig_size)
                    self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)
                    # 无临时文件残留
                    self.assertEqual([n for n in os.listdir(tmp) if n.endswith(".tmp")], [])

    def test_real_sqlite_wal_vacuum_grow_shrink_and_auto_vacuum_full_zero_false_positive(self):
        """验收 2：真实 SQLite WAL 缩容、先增后缩、auto_vacuum=FULL 同事务先增后删（含 pgno > tx_commit）均 0 误杀。"""
        with tempfile.TemporaryDirectory() as tmp:
            # 场景 A：先增后删 + VACUUM 缩容（真实 SQLite WAL 缩容帧 + 原始大主库）
            db_vac = os.path.join(tmp, "vac.db")
            dec_vac = os.path.join(tmp, "dec_vac.db")
            con = sqlite3.connect(db_vac)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(40):
                con.execute("INSERT INTO t VALUES(?, ?)", (i, "G" * 500))
            con.commit()
            orig_vac_bytes = Path(db_vac).read_bytes()
            orig_vac_size = len(orig_vac_bytes)
            self.assertGreater(orig_vac_size, 2 * 4096)

            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            # 先增
            for i in range(40, 80):
                con.execute("INSERT INTO t VALUES(?, ?)", (i, "H" * 500))
            con.commit()
            # 再大幅删并 VACUUM 缩容
            con.execute("DELETE FROM t WHERE id >= 2")
            con.commit()
            con.execute("VACUUM")
            wal_vac_bytes = Path(db_vac + "-wal").read_bytes()
            con.close()

            # 组合未 checkpoint 的原始大主库与真实先增后 VACUUM 缩容的 WAL
            vac_snap = os.path.join(tmp, "vac_snap.db")
            Path(vac_snap).write_bytes(orig_vac_bytes)
            Path(vac_snap + "-wal").write_bytes(wal_vac_bytes)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                status, wal_n = wecom_crypto.decrypt_file(vac_snap, dec_vac, None, apply_wal=True)
            self.assertEqual(status, "plain")
            self.assertGreater(wal_n, 0)
            self.assertEqual(caught, [])
            self.assertLess(os.path.getsize(dec_vac), orig_vac_size)
            dcon = sqlite3.connect(dec_vac)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 2)
            dcon.close()

            # 场景 B：auto_vacuum=FULL 同事务先增后删，产生合法 pgno > tx_commit 帧
            db_av = os.path.join(tmp, "autovac.db")
            dec_av = os.path.join(tmp, "dec_autovac.db")
            acon = sqlite3.connect(db_av)
            acon.execute("PRAGMA page_size=4096")
            acon.execute("PRAGMA auto_vacuum=FULL")
            acon.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(10):
                acon.execute("INSERT INTO t VALUES(?, ?)", (i, "A" * 500))
            acon.commit()
            acon.execute("PRAGMA journal_mode=WAL")
            acon.execute("PRAGMA wal_autocheckpoint=0")
            acon.execute("PRAGMA cache_size=5")
            # 单事务内先大量写入触发 cache spill（高页号帧先落入 WAL），再删除触发 auto_vacuum=FULL 回收尾部页
            acon.execute("BEGIN")
            for i in range(10, 120):
                acon.execute("INSERT INTO t VALUES(?, ?)", (i, "B" * 800))
            acon.execute("DELETE FROM t WHERE id >= 5")
            acon.commit()

            wal_bytes = Path(db_av + "-wal").read_bytes()
            metas = _list_wal_frames_meta(wal_bytes, page_size=4096)
            self.assertGreater(len(metas), 0)
            last_commit_pages = [c for _p, c in metas if c > 0][-1]
            # 确认样本中确实出现 pgno > last_commit_pages 或历史更高页号帧
            self.assertTrue(any(p > last_commit_pages for p, _c in metas))

            with warnings.catch_warnings(record=True) as caught_av:
                warnings.simplefilter("always")
                status_av, wal_n_av = wecom_crypto.decrypt_file(db_av, dec_av, None, apply_wal=True)
            acon.close()
            self.assertEqual(status_av, "plain")
            self.assertEqual(wal_n_av, len(metas))
            self.assertEqual(caught_av, [])
            dcon = sqlite3.connect(dec_av)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 5)
            dcon.close()

    def test_private_tmp_0600_symlink_tmp_safety_early_exit_and_oserror_contract(self):
        """验收 3：产物权限 0o600、预置 dst+'.tmp' 软链不覆写靶标、skip/badkey 不误删 .tmp、OSError 返回 err:* 且零残留。"""
        raw_key = b"0123456789abcdef"
        wrong_key = b"fedcba9876543210"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            enc_db = os.path.join(tmp, "enc.db")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            dst_db = os.path.join(out_dir, "dst.db")

            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            con.execute("INSERT INTO t VALUES(1, 'secret')")
            con.commit()
            con.close()
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            # 预置 dst + ".tmp" 软链指向哨兵文件，解密后哨兵不得被覆写或删除
            sentinel = os.path.join(tmp, "sentinel.txt")
            Path(sentinel).write_bytes(b"KEEP_ME_INTACT")
            fixed_tmp_link = dst_db + ".tmp"
            os.symlink(sentinel, fixed_tmp_link)

            status, wal_n = wecom_crypto.decrypt_file(enc_db, dst_db, raw_key, apply_wal=True)
            self.assertEqual(status, "ok")
            self.assertEqual(wal_n, 0)
            self.assertEqual(stat.S_IMODE(os.stat(dst_db).st_mode), 0o600)
            self.assertEqual(Path(sentinel).read_bytes(), b"KEEP_ME_INTACT")
            self.assertTrue(os.path.islink(fixed_tmp_link))

            # skip / badkey 早退不误删既有 .tmp
            concurrent_tmp = os.path.join(out_dir, "other.db.tmp")
            Path(concurrent_tmp).write_bytes(b"CONCURRENT")
            small_file = os.path.join(tmp, "small.bin")
            Path(small_file).write_bytes(b"not a db")
            st_skip, _ = wecom_crypto.decrypt_file(small_file, os.path.join(out_dir, "other.db"), raw_key)
            self.assertEqual(st_skip, "skip")
            self.assertEqual(Path(concurrent_tmp).read_bytes(), b"CONCURRENT")

            st_bad, _ = wecom_crypto.decrypt_file(enc_db, os.path.join(out_dir, "other.db"), wrong_key)
            self.assertEqual(st_bad, "badkey")
            self.assertEqual(Path(concurrent_tmp).read_bytes(), b"CONCURRENT")

            # OSError 契约：src 是目录 -> 返回 ("err:*", 0)
            st_dir_src, n_dir_src = wecom_crypto.decrypt_file(out_dir, os.path.join(out_dir, "x.db"), raw_key)
            self.assertTrue(st_dir_src.startswith("err:"), st_dir_src)
            self.assertEqual(n_dir_src, 0)

            # OSError 契约：dst 是已存在目录导致 os.replace 失败 -> 返回 ("err:*", 0) 且无新 .tmp 残留
            dst_is_dir = os.path.join(out_dir, "dst_as_dir")
            os.makedirs(dst_is_dir, exist_ok=True)
            before_tmps = {n for n in os.listdir(out_dir) if n.endswith(".tmp")}
            st_dir_dst, n_dir_dst = wecom_crypto.decrypt_file(enc_db, dst_is_dir, raw_key)
            self.assertTrue(st_dir_dst.startswith("err:"), st_dir_dst)
            self.assertEqual(n_dir_dst, 0)
            after_tmps = {n for n in os.listdir(out_dir) if n.endswith(".tmp")}
            self.assertEqual(after_tmps, before_tmps)

    def test_small_and_non_4096_plain_sqlite_and_wal_support(self):
        """验收 4：<4096B 明文库（512/1024/2048）支持、6144B 不膨胀、1024/2048/8192 带 WAL 完整合并。"""
        with tempfile.TemporaryDirectory() as tmp:
            # 1) <4096B 合法明文库（page_size = 512 / 1024 / 2048）在 decrypt_file 与 decrypt_account 均成功
            container = os.path.join(tmp, "container")
            data_root = os.path.join(container, "WXWork", "Data", "1688850000000009")
            profile_dir = os.path.join(container, "Profiles", "B" * 32)
            acc = WeComAccount(
                vid="1688850000000009",
                container=container,
                data_root=data_root,
                profile_id="B" * 32,
                profile_dir=profile_dir,
            )
            os.makedirs(acc.data_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)

            for ps in (512, 1024, 2048):
                src_db = os.path.join(acc.cache_mapping_dir, f"small_{ps}.db")
                dst_db = os.path.join(tmp, f"dec_small_{ps}.db")
                con = sqlite3.connect(src_db)
                con.execute(f"PRAGMA page_size={ps}")
                if ps < 2048:
                    con.execute("CREATE TABLE kv(k TEXT, v TEXT)")
                    con.execute("INSERT INTO kv VALUES('a', 'b')")
                    con.commit()
                else:
                    # 2048B 单页空库（总大小 2048B < 4096B）
                    con.execute("PRAGMA user_version=7")
                    con.commit()
                con.close()
                orig_len = os.path.getsize(src_db)
                self.assertLess(orig_len, 4096)

                st, wn = wecom_crypto.decrypt_file(src_db, dst_db, None, apply_wal=True)
                self.assertEqual(st, "plain")
                self.assertEqual(wn, 0)
                self.assertEqual(os.path.getsize(dst_db), orig_len)
                dcon = sqlite3.connect(dst_db)
                self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                if ps < 2048:
                    self.assertEqual(dcon.execute("SELECT k, v FROM kv").fetchall(), [("a", "b")])
                else:
                    self.assertEqual(dcon.execute("PRAGMA user_version").fetchone()[0], 7)
                dcon.close()

            acc_out = os.path.join(tmp, "acc_out")
            ok_cnt, failed = wecom_crypto.decrypt_account(acc, acc_out, None, verbose=False)
            self.assertEqual(ok_cnt, 3)
            self.assertEqual(failed, [])

            # 2) 非 4096 倍数明文库（6144 B，page_size=2048 共 3 页）保持原长度不膨胀
            db_6144 = os.path.join(tmp, "p2048_3pages.db")
            dec_6144 = os.path.join(tmp, "dec_6144.db")
            con = sqlite3.connect(db_6144)
            con.execute("PRAGMA page_size=2048")
            con.execute("CREATE TABLE t1(id INTEGER PRIMARY KEY, v TEXT)")
            con.execute("CREATE TABLE t2(id INTEGER PRIMARY KEY, v TEXT)")
            con.execute("INSERT INTO t1 VALUES(1, 'hello')")
            con.execute("INSERT INTO t2 VALUES(1, 'world')")
            con.commit()
            con.close()
            self.assertEqual(os.path.getsize(db_6144), 6144)
            st, _ = wecom_crypto.decrypt_file(db_6144, dec_6144, None, apply_wal=True)
            self.assertEqual(st, "plain")
            self.assertEqual(os.path.getsize(dec_6144), 6144)

            # 3) page_size=1024 / 2048 / 8192 明文库带 WAL 完整保留全部事务
            for ps in (1024, 2048, 8192):
                with self.subTest(page_size=ps):
                    wdb = os.path.join(tmp, f"wal_{ps}.db")
                    wdec = os.path.join(tmp, f"dec_wal_{ps}.db")
                    con = sqlite3.connect(wdb)
                    con.execute(f"PRAGMA page_size={ps}")
                    con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
                    for i in range(5):
                        con.execute("INSERT INTO t VALUES(?, ?)", (i, "P" * 200))
                    con.commit()
                    con.execute("PRAGMA journal_mode=WAL")
                    con.execute("PRAGMA wal_autocheckpoint=0")
                    for i in range(5, 25):
                        con.execute("INSERT INTO t VALUES(?, ?)", (i, "W" * 200))
                    con.commit()

                    st, wn = wecom_crypto.decrypt_file(wdb, wdec, None, apply_wal=True)
                    con.close()
                    self.assertEqual(st, "plain")
                    self.assertGreater(wn, 0)
                    dcon = sqlite3.connect(wdec)
                    self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                    self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 25)
                    dcon.close()

            # 4) 明文库非整页截断返回 err:truncated_page
            trunc_plain = os.path.join(tmp, "trunc_plain.db")
            Path(trunc_plain).write_bytes(Path(db_6144).read_bytes()[:-100])
            st_tp, _ = wecom_crypto.decrypt_file(trunc_plain, os.path.join(tmp, "dec_tp.db"), None)
            self.assertEqual(st_tp, "err:truncated_page")

    def test_encrypted_truncated_page_bad_wal_headers_and_decrypt_page_hardening(self):
        """验收 5：加密库截断残页不补零、WAL ver/损坏头告警（0B 静默）、decrypt_page/page_iv/page_key 收口。"""
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            enc_db = os.path.join(tmp, "enc.db")
            dec_db = os.path.join(tmp, "dec.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            con.execute("INSERT INTO t VALUES(1, 'ok')")
            con.commit()
            con.close()
            _encrypt_plain_db(plain_db, enc_db, raw_key)
            orig_bytes = Path(plain_db).read_bytes()
            enc_bytes = Path(enc_db).read_bytes()

            # 1) 加密库尾部截断残页返回 err:truncated_page_* 不补零
            trunc_enc = os.path.join(tmp, "trunc_enc.db")
            Path(trunc_enc).write_bytes(enc_bytes + b"\xaa" * 123)
            st_te, wn_te = wecom_crypto.decrypt_file(trunc_enc, dec_db, raw_key, apply_wal=False)
            self.assertTrue(st_te.startswith("err:truncated_page_"), st_te)
            self.assertEqual(wn_te, 0)
            self.assertFalse(os.path.exists(dec_db))

            # 2) 0 B WAL 静默无告警
            Path(enc_db + "-wal").write_bytes(b"")
            with warnings.catch_warnings(record=True) as caught_empty:
                warnings.simplefilter("always")
                st0, wn0 = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st0, "ok")
            self.assertEqual(wn0, 0)
            self.assertEqual(caught_empty, [])

            # 3) ver != 3007000、截断头、非法 magic、页大小不匹配均被拒且产生含 "WAL" 告警
            salt = b"\x41\x42\x43\x44\x45\x46\x47\x48"
            bad_wal_cases = [
                ("bad_ver", _make_wal_header(0x377F0682, salt, page_size=4096, version=3007001)),
                ("trunc_hdr", b"\x37\x7f\x06\x82" + b"\x00" * 10),
                ("bad_magic", _make_wal_header(0x12345678, salt, page_size=4096)),
                ("bad_ps", _make_wal_header(0x377F0682, salt, page_size=2048)),
            ]
            for label, wal_data in bad_wal_cases:
                with self.subTest(bad_wal=label):
                    Path(enc_db + "-wal").write_bytes(wal_data)
                    with warnings.catch_warnings(record=True) as caught_bad:
                        warnings.simplefilter("always")
                        st_b, wn_b = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
                    self.assertEqual(st_b, "ok")
                    self.assertEqual(wn_b, 0)
                    self.assertTrue(any("WAL" in str(w.message) for w in caught_bad), label)
                    self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)

            # 4) decrypt_page / page_iv / page_key 收口
            with self.assertRaises(ValueError):
                wecom_crypto.decrypt_page(raw_key, b"\x00" * 100, 2)
            with self.assertRaises(ValueError):
                wecom_crypto.decrypt_page(raw_key, b"\x00" * 4096, 1)  # 缺失 has_wecom_shape
            for bad_pno in (0, -1, 0x100000000):
                with self.assertRaises(ValueError):
                    wecom_crypto.page_iv(bad_pno)
                with self.assertRaises(ValueError):
                    wecom_crypto.page_key(raw_key, bad_pno)

            # 5) 裸 AES-CBC 加密的 WAL 第 1 帧（非 has_wecom_shape）在 decrypt_file 中被拦截告警并回退主库
            raw_cbc_p1 = AES.new(
                wecom_crypto.page_key(raw_key, 1),
                AES.MODE_CBC,
                wecom_crypto.page_iv(1),
            ).encrypt(orig_bytes[:4096])
            self.assertFalse(wecom_crypto.has_wecom_shape(raw_cbc_p1))
            hdr = _make_wal_header(0x377F0682, salt)
            s1, s2 = struct.unpack(">II", hdr[24:32])
            f1, _, _ = _make_wal_frame(0x377F0682, 1, len(orig_bytes) // 4096, salt, raw_cbc_p1, s1, s2)
            Path(enc_db + "-wal").write_bytes(hdr + f1)
            with warnings.catch_warnings(record=True) as caught_cbc:
                warnings.simplefilter("always")
                st_c, wn_c = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st_c, "ok")
            self.assertEqual(wn_c, 0)
            self.assertTrue(any("WAL" in str(w.message) for w in caught_cbc))
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)

    def test_symlink_blocking_and_live_db_stat_change_retry_and_fallback(self):
        """验收 6：src/wal_path/decrypt_account 软链拦截、活库 stat 变动重试与最终安全回退。"""
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            enc_db = os.path.join(tmp, "enc.db")
            dec_db = os.path.join(tmp, "dec.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(5):
                con.execute("INSERT INTO t VALUES(?, ?)", (i, "S" * 400))
            con.commit()
            _encrypt_plain_db(plain_db, enc_db, raw_key)
            orig_bytes = Path(plain_db).read_bytes()

            # 生成真实 WAL 样本
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            for i in range(5, 15):
                con.execute("INSERT INTO t VALUES(?, ?)", (i, "W" * 400))
            con.commit()
            plain_wal = plain_db + "-wal"
            _encrypt_plain_wal(plain_wal, enc_db + "-wal", raw_key)
            con.close()

            # 1) src 软链被 decrypt_file 与 test_key 拦截
            src_link = os.path.join(tmp, "src_link.db")
            os.symlink(enc_db, src_link)
            self.assertFalse(wecom_crypto.test_key(src_link, raw_key))
            st_sl, wn_sl = wecom_crypto.decrypt_file(src_link, dec_db, raw_key)
            self.assertTrue(st_sl.startswith("err:"), st_sl)
            self.assertEqual(wn_sl, 0)

            # 2) wal_path 软链被拦截、发告警并回退主库
            real_wal = os.path.join(tmp, "real.wal")
            os.replace(enc_db + "-wal", real_wal)
            os.symlink(real_wal, enc_db + "-wal")
            with warnings.catch_warnings(record=True) as caught_wl:
                warnings.simplefilter("always")
                st_wl, wn_wl = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st_wl, "ok")
            self.assertEqual(wn_wl, 0)
            self.assertTrue(any("WAL" in str(w.message) for w in caught_wl))
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)
            os.unlink(enc_db + "-wal")
            os.replace(real_wal, enc_db + "-wal")

            # 3) decrypt_account 跳过软链源库，仅解密普通源库
            container = os.path.join(tmp, "container")
            data_root = os.path.join(container, "WXWork", "Data", "1688850000000010")
            profile_dir = os.path.join(container, "Profiles", "C" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Caches", "CacheMapping"), exist_ok=True)
            acc = WeComAccount(
                vid="1688850000000010",
                container=container,
                data_root=data_root,
                profile_id="C" * 32,
                profile_dir=profile_dir,
            )
            os.symlink(enc_db, os.path.join(acc.data_dir, "sym_secret.db"))
            normal_db = os.path.join(acc.data_dir, "normal.db")
            Path(normal_db).write_bytes(Path(enc_db).read_bytes())
            acc_out = os.path.join(tmp, "acc_sym_out")
            ok_cnt, failed = wecom_crypto.decrypt_account(
                acc, acc_out, {"db_key": raw_key.hex()}, verbose=False
            )
            self.assertEqual(ok_cnt, 1)
            self.assertEqual(failed, [])
            self.assertFalse(os.path.exists(os.path.join(acc_out, "data", "sym_secret.db")))
            self.assertTrue(os.path.exists(os.path.join(acc_out, "data", "normal.db")))

            # 4) 活库主库 stat 变动：首次变动触发重试，次轮稳定则成功合并 WAL
            real_stat = os.stat
            stat_calls = {"n": 0}

            def stat_flaky_once(path, *args, **kwargs):
                st = real_stat(path, *args, **kwargs)
                if path == enc_db and kwargs.get("follow_symlinks") is False:
                    stat_calls["n"] += 1
                    if stat_calls["n"] == 1:
                        # 模拟首次应用 WAL 前主库 mtime 变动
                        return os.stat_result(
                            (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid,
                             st.st_gid, st.st_size, st.st_atime, st.st_mtime + 1, st.st_ctime)
                        )
                return st

            with mock.patch("wxarchive.wecom.crypto.os.stat", side_effect=stat_flaky_once):
                with warnings.catch_warnings(record=True) as caught_retry:
                    warnings.simplefilter("always")
                    st_r, wn_r = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st_r, "ok")
            self.assertGreater(wn_r, 0)
            self.assertEqual(caught_retry, [])
            self.assertGreaterEqual(stat_calls["n"], 3)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 15)
            dcon.close()

            # 5) 活库主库 stat 持续变动（超过最多 2 次重试）：放弃 WAL 合并、发告警并安全回退主库
            always_calls = {"n": 0}

            def stat_always_changing(path, *args, **kwargs):
                st = real_stat(path, *args, **kwargs)
                if path == enc_db and kwargs.get("follow_symlinks") is False:
                    always_calls["n"] += 1
                    return os.stat_result(
                        (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid,
                         st.st_gid, st.st_size, st.st_atime, st.st_mtime + always_calls["n"], st.st_ctime)
                    )
                return st

            with mock.patch("wxarchive.wecom.crypto.os.stat", side_effect=stat_always_changing):
                with warnings.catch_warnings(record=True) as caught_fb:
                    warnings.simplefilter("always")
                    st_f, wn_f = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st_f, "ok")
            self.assertEqual(wn_f, 0)
            self.assertEqual(always_calls["n"], 3)  # 初始 + 2 次重试
            self.assertTrue(any("WAL" in str(w.message) for w in caught_fb))
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 5)
            dcon.close()

    def _create_icu_vtable_plain_db(self, db_path: str, initial_rows: int = 3) -> None:
        """测试辅助：构建含 MESSAGE 表、VMCONTENT(icu) 虚表及影子表定义的明文库。"""
        con = sqlite3.connect(db_path)
        con.execute("PRAGMA page_size=4096")
        con.execute("CREATE TABLE MESSAGE(id INTEGER PRIMARY KEY, body TEXT)")
        for i in range(1, initial_rows + 1):
            con.execute("INSERT INTO MESSAGE(id, body) VALUES(?, ?)", (i, ("M" * 400) + str(i)))
        con.execute("CREATE TABLE VMCONTENT_content(docid INTEGER PRIMARY KEY, c0content TEXT)")
        con.execute("PRAGMA writable_schema=ON")
        con.execute(
            "INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql) "
            "VALUES('table', 'VMCONTENT', 'VMCONTENT', 0, "
            "'CREATE VIRTUAL TABLE VMCONTENT USING fts3(TOKENIZE icu, content)')"
        )
        con.commit()
        con.close()

    def test_icu_virtual_table_encrypted_db_and_wal_decrypt_ok(self):
        """含 USING fts3(TOKENIZE icu) 虚表的加密库与活跃加密 WAL 正常解密合并。"""
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "info_plain.db")
            enc_db = os.path.join(tmp, "Info.db")
            enc_wal = enc_db + "-wal"
            dec_db = os.path.join(tmp, "Info_dec.db")

            self._create_icu_vtable_plain_db(plain_db, initial_rows=3)

            # 确认标准库 sqlite3 对该样本执行 PRAGMA quick_check(1) 确实触发 unknown tokenizer: icu
            chk_con = sqlite3.connect(plain_db)
            with self.assertRaises(sqlite3.OperationalError) as ctx:
                chk_con.execute("PRAGMA quick_check(1)").fetchall()
            self.assertIn("unknown tokenizer", str(ctx.exception).lower())
            chk_con.close()

            # 切换到 WAL 并先做一次 TRUNCATE checkpoint，使主库状态稳定后再追加活跃 WAL 事务
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            for i in range(4, 15):
                con.execute("INSERT INTO MESSAGE(id, body) VALUES(?, ?)", (i, ("W" * 400) + str(i)))
            con.commit()

            plain_wal = plain_db + "-wal"
            self.assertTrue(os.path.isfile(plain_wal))
            committed_n = _count_committed_wal_frames(Path(plain_wal).read_bytes())
            self.assertGreater(committed_n, 0)
            _encrypt_plain_wal(plain_wal, enc_wal, raw_key)
            con.close()

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                status, wal_n = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(status, "ok")
            self.assertEqual(wal_n, committed_n)
            self.assertEqual(caught, [])

            dcon = sqlite3.connect(dec_db)
            rows = dcon.execute("SELECT id, body FROM MESSAGE ORDER BY id").fetchall()
            dcon.close()
            self.assertEqual(len(rows), 14)
            self.assertEqual(rows[-1], (14, ("W" * 400) + "14"))

    def test_icu_virtual_table_corrupt_business_table_detected(self):
        """含 icu 虚表库在普通业务表数据页损坏时，WAL 损坏回退主库，主库损坏返回 err:corrupt:* 且不落盘。"""
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "info_plain.db")
            enc_db = os.path.join(tmp, "Info.db")
            enc_wal = enc_db + "-wal"
            dec_db = os.path.join(tmp, "Info_dec.db")

            self._create_icu_vtable_plain_db(plain_db, initial_rows=5)
            orig_bytes = Path(plain_db).read_bytes()
            orig_pages = len(orig_bytes) // 4096
            self.assertGreaterEqual(orig_pages, 2)
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            # 场景 A：WAL 写入损坏的 Page 2（MESSAGE 表根页），降级校验应检出并回退主库
            magic = 0x377F0682
            salt = b"\x51\x52\x53\x54\x55\x56\x57\x58"
            wal_hdr = _make_wal_header(magic, salt)
            s1, s2 = struct.unpack(">II", wal_hdr[24:32])
            enc_corrupt_p2 = wecom_crypto.encrypt_page(raw_key, b"\xde\xad\xbe\xef" * 1024, 2)
            f1, _, _ = _make_wal_frame(magic, 2, orig_pages, salt, enc_corrupt_p2, s1, s2)
            Path(enc_wal).write_bytes(wal_hdr + f1)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                st_wal, wn_wal = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st_wal, "ok")
            self.assertEqual(wn_wal, 0)
            self.assertTrue(any("WAL" in str(w.message) for w in caught))
            self.assertEqual(Path(dec_db).read_bytes(), orig_bytes)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM MESSAGE").fetchone()[0], 5)
            dcon.close()

            # 场景 B：主库本身 Page 2 被篡改损坏，返回 err:corrupt:* 且不落盘坏文件
            bad_plain = os.path.join(tmp, "bad_info_plain.db")
            bad_enc = os.path.join(tmp, "bad_info_enc.db")
            bad_dst = os.path.join(tmp, "bad_info_dec.db")
            raw_bad = bytearray(orig_bytes)
            raw_bad[4096:8192] = b"\xba\xad\xf0\x0d" * 1024
            Path(bad_plain).write_bytes(raw_bad)
            _encrypt_plain_db(bad_plain, bad_enc, raw_key)

            st_bad, wn_bad = wecom_crypto.decrypt_file(bad_enc, bad_dst, raw_key, apply_wal=False)
            self.assertTrue(st_bad.startswith("err:corrupt:"), st_bad)
            self.assertEqual(wn_bad, 0)
            self.assertFalse(os.path.exists(bad_dst))

    def test_wal_append_new_pages_without_page1_syncs_header_db_size(self):
        """WAL 未重写 Page 1 且合法追加新页时，合并成功并同步修正 Page 1 偏移 28..32 的 in_header_db_size。"""
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "session_plain.db")
            enc_db = os.path.join(tmp, "Session.db")
            enc_wal = enc_db + "-wal"
            dec_db = os.path.join(tmp, "Session_dec.db")

            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("CREATE TABLE sessions(id INTEGER PRIMARY KEY, payload TEXT)")
            for i in range(1, 6):
                con.execute("INSERT INTO sessions(id, payload) VALUES(?, ?)", (i, ("A" * 400) + str(i)))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            orig_bytes = Path(plain_db).read_bytes()
            orig_pages = len(orig_bytes) // 4096
            self.assertGreaterEqual(orig_pages, 2)
            # 确认主库 Page 1 的 change_counter == version_valid_for 且 in_header_db_size == orig_pages
            self.assertEqual(
                int.from_bytes(orig_bytes[24:28], "big"),
                int.from_bytes(orig_bytes[92:96], "big"),
            )
            self.assertEqual(int.from_bytes(orig_bytes[28:32], "big"), orig_pages)
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            # 生成追加大量记录后的真实 SQLite 页面快照，并构造仅包含非 Page 1 页的合法加密 WAL
            for i in range(6, 46):
                con.execute("INSERT INTO sessions(id, payload) VALUES(?, ?)", (i, ("B" * 400) + str(i)))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.close()

            updated_bytes = Path(plain_db).read_bytes()
            final_pages = len(updated_bytes) // 4096
            self.assertGreater(final_pages, orig_pages)

            magic = 0x377F0682
            salt = b"\x61\x62\x63\x64\x65\x66\x67\x68"
            wal_buf = bytearray(_make_wal_header(magic, salt))
            s1, s2 = struct.unpack(">II", wal_buf[24:32])
            written_pgnos = []
            for pgno in range(2, final_pages + 1):
                plain_page = updated_bytes[(pgno - 1) * 4096:pgno * 4096]
                enc_page = wecom_crypto.encrypt_page(raw_key, plain_page, pgno)
                commit = final_pages if pgno == final_pages else 0
                frame, s1, s2 = _make_wal_frame(magic, pgno, commit, salt, enc_page, s1, s2)
                wal_buf.extend(frame)
                written_pgnos.append(pgno)
            Path(enc_wal).write_bytes(wal_buf)

            metas = _list_wal_frames_meta(bytes(wal_buf), page_size=4096)
            self.assertEqual(len(metas), len(written_pgnos))
            wal_pgnos = {p for p, _c in metas}
            # 确保本次 WAL 确实未包含 Page 1 且所有新增页均由已提交 WAL 帧写入
            self.assertNotIn(1, wal_pgnos)
            self.assertTrue(set(range(orig_pages + 1, final_pages + 1)).issubset(wal_pgnos))

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                status, wal_n = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(status, "ok")
            self.assertEqual(wal_n, len(metas))
            self.assertEqual(caught, [])

            dec_bytes = Path(dec_db).read_bytes()
            self.assertEqual(len(dec_bytes), final_pages * 4096)
            self.assertEqual(int.from_bytes(dec_bytes[28:32], "big"), final_pages)

            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            rows = dcon.execute("SELECT id, payload FROM sessions ORDER BY id").fetchall()
            dcon.close()
            self.assertEqual(len(rows), 45)
            self.assertEqual(rows[-1], (45, ("B" * 400) + "45"))

    def test_decrypt_file_incremental_skip_and_invalidation(self):
        raw_key = b"0123456789abcdef"
        wrong_key = b"fedcba9876543210"
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            enc_db = os.path.join(tmp, "enc.db")
            enc_wal = enc_db + "-wal"
            dec_db = os.path.join(tmp, "dec.db")

            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            for i in range(10):
                con.execute("INSERT INTO t(id, body) VALUES(?, ?)", (i, ("A" * 400) + str(i)))
            con.commit()
            _encrypt_plain_db(plain_db, enc_db, raw_key)

            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            for i in range(10, 35):
                con.execute("INSERT INTO t(id, body) VALUES(?, ?)", (i, ("B" * 400) + str(i)))
            con.commit()
            _encrypt_plain_wal(plain_db + "-wal", enc_wal, raw_key)
            con.close()

            orig_wal = Path(enc_wal).read_bytes()
            os.remove(enc_wal)

            t_base = (int(time.time()) - 20) * 1_000_000_000
            t_wal_1 = t_base + 5_000_000_000
            t_wal_2 = t_base + 8_000_000_000
            t_main_2 = t_base + 12_000_000_000
            os.utime(enc_db, ns=(t_base, t_base))

            # 1) 首次解密对齐 mtime_ns
            st_msg, wn = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual((st_msg, wn), ("ok", 0))
            st1 = os.stat(dec_db)
            self.assertEqual(st1.st_mtime_ns, t_base)

            # 2) 静置满 2 秒且未变动：跳过重解写盘，st_ino 不变
            with mock.patch("wxarchive.wecom.crypto.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not write tmp")):
                self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True), ("ok", 0))
            self.assertEqual(os.stat(dec_db).st_ino, st1.st_ino)

            # 3) 错误密钥仍返回 badkey，不得跳过
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, wrong_key, apply_wal=True), ("badkey", 0))
            self.assertEqual(os.stat(dec_db).st_ino, st1.st_ino)

            # 4) 2 秒静置窗口内修改：绝不跳过
            now_ns = time.time_ns()
            os.utime(enc_db, ns=(now_ns, now_ns))
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)[0], "ok")
            st_f1 = os.stat(dec_db)
            self.assertNotEqual(st_f1.st_ino, st1.st_ino)
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)[0], "ok")
            self.assertNotEqual(os.stat(dec_db).st_ino, st_f1.st_ino)

            # 复原为静置基线
            os.utime(enc_db, ns=(t_base, t_base))
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)[0], "ok")
            st_base = os.stat(dec_db)

            # 5) 新增 -wal：立即重解并合并，对齐 wal mtime_ns
            Path(enc_wal).write_bytes(orig_wal)
            os.utime(enc_wal, ns=(t_wal_1, t_wal_1))
            st_w1, wn_w1 = wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)
            self.assertEqual(st_w1, "ok")
            self.assertGreater(wn_w1, 0)
            st_wal1 = os.stat(dec_db)
            self.assertNotEqual(st_wal1.st_ino, st_base.st_ino)
            self.assertEqual(st_wal1.st_mtime_ns, t_wal_1)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 35)
            dcon.close()

            # 6) -wal 未变动且静置满 2 秒：跳过重解，st_ino 不变
            with mock.patch("wxarchive.wecom.crypto.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not write tmp")):
                self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True), ("ok", 0))
            self.assertEqual(os.stat(dec_db).st_ino, st_wal1.st_ino)

            # 7) -wal 更新（mtime 变化）：立即重解
            os.utime(enc_wal, ns=(t_wal_2, t_wal_2))
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True)[0], "ok")
            st_wal2 = os.stat(dec_db)
            self.assertNotEqual(st_wal2.st_ino, st_wal1.st_ino)
            self.assertEqual(st_wal2.st_mtime_ns, t_wal_2)

            # 8) 删除 -wal：立即重解回退至主库
            os.remove(enc_wal)
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True), ("ok", 0))
            st_nowal = os.stat(dec_db)
            self.assertNotEqual(st_nowal.st_ino, st_wal2.st_ino)
            self.assertEqual(st_nowal.st_mtime_ns, t_base)
            dcon = sqlite3.connect(dec_db)
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM t").fetchone()[0], 10)
            dcon.close()

            # 9) 主库变动（mtime 变化）：立即重解
            os.utime(enc_db, ns=(t_main_2, t_main_2))
            self.assertEqual(wecom_crypto.decrypt_file(enc_db, dec_db, raw_key, apply_wal=True), ("ok", 0))
            self.assertNotEqual(os.stat(dec_db).st_ino, st_nowal.st_ino)

    def test_decrypt_account_filters_fts_skips_unchanged_and_prunes_stale(self):
        raw_key = b"0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            container = os.path.join(tmp, "container")
            data_root = os.path.join(container, "WXWork", "Data", "1688850000000055")
            profile_dir = os.path.join(container, "Profiles", "E" * 32)
            acc = WeComAccount(
                vid="1688850000000055",
                container=container,
                data_root=data_root,
                profile_id="E" * 32,
                profile_dir=profile_dir,
            )
            os.makedirs(acc.data_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)

            plain_db = os.path.join(tmp, "plain.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            con.execute("INSERT INTO t VALUES(1, 'hello')")
            con.commit()
            con.close()

            t_old = (int(time.time()) - 15) * 1_000_000_000
            _encrypt_plain_db(plain_db, acc.message_db, raw_key)
            os.utime(acc.message_db, ns=(t_old, t_old))
            # 放入应被过滤的 FTS 缓存库
            fts_data = os.path.join(acc.data_dir, "search_fts.db")
            Path(fts_data).write_bytes(b"not-a-db")
            map_db = os.path.join(acc.cache_mapping_dir, "map.db")
            Path(map_db).write_bytes(Path(plain_db).read_bytes())
            os.utime(map_db, ns=(t_old, t_old))
            fts_map = os.path.join(acc.cache_mapping_dir, "cache_fts_0.db")
            Path(fts_map).write_bytes(Path(plain_db).read_bytes())

            # 预置 out_dir 下的残留旧库、空子目录目标、非 .db 文件与软链
            out_dir = os.path.join(tmp, "decrypted")
            stale_data = os.path.join(out_dir, "data", "deleted.db")
            stale_prof = os.path.join(out_dir, "profile", "OldDir", "stale.db")
            stale_fts = os.path.join(out_dir, "data", "search_fts.db")
            keep_txt = os.path.join(out_dir, "notes", "keep.txt")
            outside = os.path.join(tmp, "outside.db")
            Path(outside).write_bytes(b"sentinel")
            for p in (stale_data, stale_prof, stale_fts, keep_txt):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                Path(p).write_bytes(b"stale")
            sym_db = os.path.join(out_dir, "sym", "linked.db")
            os.makedirs(os.path.dirname(sym_db), exist_ok=True)
            os.symlink(outside, sym_db)

            rec = {"db_key": raw_key.hex()}
            ok1, failed1 = wecom_crypto.decrypt_account(acc, out_dir, rec, verbose=False)
            self.assertEqual((ok1, failed1), (2, []))
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "data", "message.db")))
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "cache_mapping", "map.db")))
            self.assertFalse(os.path.exists(stale_data))
            self.assertFalse(os.path.exists(stale_fts))
            self.assertFalse(os.path.exists(os.path.join(out_dir, "profile")))
            self.assertFalse(os.path.exists(os.path.join(out_dir, "cache_mapping", "cache_fts_0.db")))
            self.assertTrue(os.path.isfile(keep_txt))
            self.assertTrue(os.path.islink(sym_db))
            self.assertEqual(Path(outside).read_bytes(), b"sentinel")
            for _b, _ds, fs in os.walk(out_dir, followlinks=False):
                for name in fs:
                    self.assertFalse(name.startswith("."), msg=f"unexpected hidden file: {name}")

            # 二次调用：未变动库跳过写盘（st_ino 不变），仍计入 ok_count
            ino_msg = os.stat(os.path.join(out_dir, "data", "message.db")).st_ino
            ino_map = os.stat(os.path.join(out_dir, "cache_mapping", "map.db")).st_ino
            with mock.patch("wxarchive.wecom.crypto.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not write tmp")):
                ok2, failed2 = wecom_crypto.decrypt_account(acc, out_dir, rec, verbose=False)
            self.assertEqual((ok2, failed2), (2, []))
            self.assertEqual(os.stat(os.path.join(out_dir, "data", "message.db")).st_ino, ino_msg)
            self.assertEqual(os.stat(os.path.join(out_dir, "cache_mapping", "map.db")).st_ino, ino_map)


class WeComBuilderDedupAndHealTest(unittest.TestCase):
    def _make_account(self, tmp: str) -> WeComAccount:
        data_root = os.path.join(tmp, "WXWork", "Data", "1688850000000001")
        profile_dir = os.path.join(tmp, "Profiles", "A" * 32)
        os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
        os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)
        return WeComAccount(
            vid="1688850000000001",
            container=tmp,
            data_root=data_root,
            profile_id="A" * 32,
            profile_dir=profile_dir,
        )

    def _init_dec_dirs(self, dec_dir: str) -> tuple[str, str, str]:
        os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
        os.makedirs(os.path.join(dec_dir, "profile", "Messages1"), exist_ok=True)
        data_msg = os.path.join(dec_dir, "data", "message.db")
        prof_msg = os.path.join(dec_dir, "profile", "Messages1", "Info.db")
        prof_sess = os.path.join(dec_dir, "profile", "Messages1", "Session.db")
        return data_msg, prof_msg, prof_sess

    def _create_msg_table(self, db_path: str) -> sqlite3.Connection:
        con = sqlite3.connect(db_path)
        con.execute(
            "CREATE TABLE IF NOT EXISTS message_table("
            "message_id INTEGER PRIMARY KEY, server_id TEXT, conversation_id TEXT,"
            " sender_id TEXT, send_time INTEGER, content_type INTEGER, content TEXT, extra_content TEXT)"
        )
        return con

    def test_same_second_burst_and_prof_to_svr_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # Info.db 同秒连发 3 条不同消息 + 2 条相同消息
            pcon = self._create_msg_table(prof_msg)
            rows = [
                (1, "", "R:1001", "2001", 1700000000, 2, "msg1"),
                (2, "", "R:1001", "2001", 1700000000, 2, "msg2"),
                (3, "", "R:1001", "2001", 1700000000, 2, "msg3"),
                (4, "", "R:1001", "2001", 1700000000, 2, "dup_same"),
                (5, "", "R:1001", "2001", 1700000000, 2, "dup_same"),
            ]
            for mid, svrid, cid, sid, ts, ct, txt in rows:
                pcon.execute(
                    "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                    (mid, svrid, cid, sid, ts, ct, txt, ""),
                )
            pcon.commit()
            pcon.close()

            b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st1 = b1.run()
            b1.close()
            self.assertEqual(st1["new"], 5)

            # 次轮：msg2 与其中 1 条 dup_same 落入主库 data/message.db（带 server_id）
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (101, "9002", "R:1001", "2001", 1700000000, 2, "msg2", ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (102, "9004", "R:1001", "2001", 1700000000, 2, "dup_same", ""),
            )
            dcon.commit()
            dcon.close()

            b2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b2.run()
            b2.close()

            acon = sqlite3.connect(archive_db)
            uids = [r[0] for r in acon.execute("SELECT uid FROM messages ORDER BY uid").fetchall()]
            fts_uids = [r[0] for r in acon.execute("SELECT uid FROM msg_fts ORDER BY uid").fetchall()]
            self.assertEqual(len(uids), 5)
            self.assertIn("wecom:R:1001:svr:9002", uids)
            self.assertIn("wecom:R:1001:svr:9004", uids)
            # 另一条同内容的 dup_same 仍保留，不被误吞
            dup_same_rows = acon.execute(
                "SELECT uid FROM messages WHERE text='dup_same'"
            ).fetchall()
            self.assertEqual(len(dup_same_rows), 2)
            self.assertEqual(uids, fts_uids)
            acon.close()

    def test_legacy_archive_self_heal(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(os.path.join(out_dir, "media"), exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            dcon = self._create_msg_table(data_msg)
            dcon.commit()
            dcon.close()
            # 构造双库基线 Info.db：同指纹含 1 条已同步 svr:500 与 1 条未同步 prof:11（共 2 条）
            # 主库已有 1 条 svr:500 -> expected_prof = 2 - 1 = 1，从而清理 1 条冗余 prof:10 并保留 prof:11
            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (10, "500", "R:1", "u1", 1700000100, 7, "[图片]", ""),
            )
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (11, "", "R:1", "u1", 1700000100, 7, "[图片]", ""),
            )
            pcon.commit()
            pcon.close()

            # 预置存量重复库：1 条 svr 缺失媒体 + 2 条同指纹 prof（其中 1 条有本地媒体）
            archive_db = os.path.join(out_dir, "archive.db")
            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            local_img = os.path.join("media", "kept.jpg")
            with open(os.path.join(out_dir, local_img), "wb") as f:
                f.write(b"fakejpeg")

            for uid, mpath, mkind in [
                ("wecom:prof:R:1:10", local_img, "image"),
                ("wecom:prof:R:1:11", "", ""),
                ("wecom:R:1:svr:500", "", "image"),
            ]:
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, "R:1", "R:1", "u1", "u1", 0, 1700000100, 7, "image", "[图片]", "", "", mpath, mkind, "test", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)",
                    ("[图片]", "R:1", uid),
                )
            b_init.cur.execute(
                "INSERT INTO media(id, uid, kind, name, src, out, size, status) VALUES(?,?,?,?,?,?,?,?)",
                ("wecom:prof:R:1:10", "wecom:prof:R:1:10", "image", "kept.jpg", "/tmp/x", local_img, 8, "ok"),
            )
            b_init.con.commit()
            b_init.close()

            b_heal = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b_heal.run()
            b_heal.close()

            acon = sqlite3.connect(archive_db)
            rows = acon.execute("SELECT uid, media_path FROM messages ORDER BY uid").fetchall()
            self.assertEqual(len(rows), 2)
            row_map = dict(rows)
            self.assertEqual(row_map["wecom:R:1:svr:500"], local_img)
            self.assertIn("wecom:prof:R:1:11", row_map)
            self.assertNotIn("wecom:prof:R:1:10", row_map)
            fts_uids = {r[0] for r in acon.execute("SELECT uid FROM msg_fts").fetchall()}
            self.assertEqual(fts_uids, {"wecom:R:1:svr:500", "wecom:prof:R:1:11"})
            m_status = acon.execute(
                "SELECT status, out FROM media WHERE uid='wecom:R:1:svr:500'"
            ).fetchone()
            self.assertEqual(m_status, ("ok", local_img))
            acon.close()

    def test_media_three_states_uid_tag_session_rename_and_markdown_quoted(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)

            # 准备媒体缓存文件：小图（ok）与超大文件（skipped）
            cache_img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2023-11")
            cache_file_dir = os.path.join(acc.profile_dir, "Caches", "Files", "2023-11")
            os.makedirs(cache_img_dir, exist_ok=True)
            os.makedirs(cache_file_dir, exist_ok=True)
            ok_bytes = b"\xff\xd8\xff\xe0" + b"0" * 100
            ok_md5 = hashlib.md5(ok_bytes).hexdigest()
            big_bytes = b"Z" * (2 * 1024 * 1024)  # 2 MB > max_media_mb=1
            big_md5 = hashlib.md5(big_bytes).hexdigest()
            ok_img = os.path.join(cache_img_dir, ok_md5 + ".jpg")
            big_file = os.path.join(cache_file_dir, big_md5 + ".zip")
            with open(ok_img, "wb") as f:
                f.write(ok_bytes)
            with open(big_file, "wb") as f:
                f.write(big_bytes)

            dcon = self._create_msg_table(data_msg)
            # 1) 图片 ok（带 md5 哈希）
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "101", "S:1688850000000001_2002", "2002", 1700000010, 14, b"\x00\x01" + ok_md5.encode("ascii"), ""),
            )
            # 2) 超大文件 skipped
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "102", "S:1688850000000001_2002", "2002", 1700000020, 15, b"\x00\x01" + big_md5.encode("ascii"), ""),
            )
            # 3) 缺失视频 missing
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "103", "S:1688850000000001_2002", "2002", 1700000030, 23, b"\x00\x01" + ("f" * 32).encode("ascii"), ""),
            )
            # 4) 带引用回复的文本消息
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (4, "104", "S:1688850000000001_2002", "2002", 1700000040, 2, "收到！", ""),
            )
            dcon.commit()
            dcon.close()

            # 构造 session.db 初始会话名 "Z_Old_Name"，随后改名为 "A_New_Name"
            s_db = os.path.join(dec_dir, "data", "session.db")
            scon = sqlite3.connect(s_db)
            scon.execute("CREATE TABLE conversation_table(id TEXT PRIMARY KEY, name TEXT)")
            scon.execute("INSERT INTO conversation_table VALUES('S:1688850000000001_2002', 'Z_Old_Name')")
            scon.commit()
            scon.close()

            archive_db = os.path.join(out_dir, "archive.db")
            b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1)
            st1 = b1.run()
            # 补一条带 quoted 的记录验证 markdown 导出
            b1.cur.execute("UPDATE messages SET quoted=? WHERE uid=?", ("原始引用内容", "wecom:S:1688850000000001_2002:svr:104"))
            b1.con.commit()
            b1.close()

            self.assertEqual(st1["media_ok"], 1)
            self.assertEqual(st1["media_skipped"], 1)
            self.assertEqual(st1["media_miss"], 1)  # skipped 不重复计入 media_miss

            # 改名为字典序更小的 A_New_Name 后重跑
            scon = sqlite3.connect(s_db)
            scon.execute("UPDATE conversation_table SET name='A_New_Name'")
            scon.commit()
            scon.close()

            b2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1)
            b2.run()
            md_path = os.path.join(out_dir, "chats.md")
            b2.export_markdown(md_path)
            b2.close()

            acon = sqlite3.connect(archive_db)
            # 验证 media 三态与 messages.media_kind
            media_rows = dict(acon.execute("SELECT uid, status FROM media").fetchall())
            self.assertEqual(media_rows["wecom:S:1688850000000001_2002:svr:101"], "ok")
            self.assertEqual(media_rows["wecom:S:1688850000000001_2002:svr:102"], "skipped")
            self.assertEqual(media_rows["wecom:S:1688850000000001_2002:svr:103"], "missing")

            mkinds = dict(acon.execute("SELECT uid, media_kind FROM messages").fetchall())
            self.assertEqual(mkinds["wecom:S:1688850000000001_2002:svr:102"], "file")
            self.assertEqual(mkinds["wecom:S:1688850000000001_2002:svr:103"], "video")

            # 验证会话改名同步 FTS 且不被字典序更大的旧名覆盖
            sess_name = acon.execute(
                "SELECT name FROM sessions WHERE talker='S:1688850000000001_2002'"
            ).fetchone()[0]
            self.assertEqual(sess_name, "A_New_Name")
            fts_names = {r[0] for r in acon.execute("SELECT talker_name FROM msg_fts").fetchall()}
            self.assertEqual(fts_names, {"A_New_Name"})
            acon.close()

            # 验证 chats.md 包含 quoted
            with open(md_path, "r", encoding="utf-8") as mf:
                md_text = mf.read()
            self.assertIn("（引用：原始引用内容）", md_text)

            # 验证长 uid _uid_tag 不撞名
            t1 = wecom_builder._uid_tag("wecom:prof:S:1688851111111111_1688859999999999:1")
            t2 = wecom_builder._uid_tag("wecom:prof:S:1688852222222222_1688859999999999:1")
            self.assertNotEqual(t1, t2)
            self.assertEqual(len(t1), 29)  # 8位md5 + '_' + 20位tail

    def test_wecom_media_index_and_cache_mapping_whitelist_and_symlink_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside.jpg")
            with open(outside, "wb") as f:
                f.write(b"\xff\xd8\xff\xe0" + b"OUTSIDE" * 100)

            container = os.path.join(tmp, "container")
            prof_dir = os.path.join(container, "Documents", "Profiles", "ABCD" * 8)
            data_root = os.path.join(container, "WXWork", "Data", "1688850000000001")
            acc = WeComAccount(
                vid="1688850000000001",
                container=container,
                data_root=data_root,
                profile_id="ABCD" * 8,
                profile_dir=prof_dir,
            )
            img_dir = os.path.join(prof_dir, "Caches", "Images")
            os.makedirs(img_dir, exist_ok=True)
            os.makedirs(acc.data_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)

            # 非白名单同容器文件：container/keys.json 与 Data/message.db
            keys_json = os.path.join(container, "keys.json")
            with open(keys_json, "wb") as f:
                f.write(b'{"k":"secret"}' + b" " * 64)
            msg_db = os.path.join(acc.data_dir, "message.db")
            with open(msg_db, "wb") as f:
                f.write(b"SQLite format 3\x00" + b"X" * 128)

            valid_jpg = os.path.join(img_dir, "valid.jpg")
            with open(valid_jpg, "wb") as f:
                f.write(b"\xff\xd8\xff\xe0" + b"VALID" * 20)
            sym_out = os.path.join(img_dir, "sym_out.jpg")
            os.symlink(outside, sym_out)
            sym_in = os.path.join(img_dir, "sym_in.jpg")
            os.symlink(valid_jpg, sym_in)

            cm_db = os.path.join(acc.cache_mapping_dir, "cm.db")
            con = sqlite3.connect(cm_db)
            con.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("1" * 32, outside, "1" * 32))
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("2" * 32, keys_json, "2" * 32))
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("3" * 32, msg_db, "3" * 32))
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("4" * 32, sym_out, "4" * 32))
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("5" * 32, sym_in, "5" * 32))
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("6" * 32, valid_jpg, "6" * 32))
            con.commit()
            con.close()

            idx = wecom_media.WeComMediaIndex(acc)
            self.assertEqual(idx.total_indexed, 1)
            self.assertEqual(idx.resolve(hashes=["6" * 32]), valid_jpg)
            for blocked_hash in ("1" * 32, "2" * 32, "3" * 32, "4" * 32, "5" * 32):
                self.assertIsNone(idx.resolve(hashes=[blocked_hash]))

    def test_non_positive_server_id_no_cross_session_drop_and_legacy_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(os.path.join(out_dir, "media"), exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 预置 1 条历史遗留 wecom:R:1:svr:-1 记录（带本地媒体）
            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            local_img = os.path.join("media", "legacy_neg.jpg")
            with open(os.path.join(out_dir, local_img), "wb") as f:
                f.write(b"\xff\xd8\xff\xe0legacy")
            b_init.cur.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "wecom:R:1:svr:-1", "R:1", "R:1", "2001", "2001",
                    0, 1700000100, 2, "text", "遗留负一消息", "", "", local_img, "image", "data:message_table", "",
                ),
            )
            b_init.cur.execute(
                "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(1,?,?,?)",
                ("遗留负一消息", "R:1", "wecom:R:1:svr:-1"),
            )
            b_init.cur.execute(
                "INSERT INTO media(id, uid, kind, name, src, out, size, status) VALUES(?,?,?,?,?,?,?,?)",
                ("wecom:R:1:svr:-1", "wecom:R:1:svr:-1", "image", "legacy_neg.jpg", "/tmp/l", local_img, 10, "ok"),
            )
            b_init.con.commit()
            b_init.close()

            # 源库跨多个会话包含 -1、"-99"、"0"、"" 与合法正整数 server_id
            dcon = self._create_msg_table(data_msg)
            rows = [
                (10, "-1", "R:1", "2001", 1700000100, 2, "遗留负一消息"),
                (11, "-1", "R:2", "2002", 1700000101, 2, "会话二负一消息"),
                (12, "-1", "R:3", "2003", 1700000102, 2, "会话三负一消息"),
                (13, "-99", "R:2", "2002", 1700000103, 2, "负九十九消息"),
                (14, "0", "R:3", "2003", 1700000104, 2, "零占位消息"),
                (15, "", "R:3", "2003", 1700000105, 2, "空串占位消息"),
                (16, "8888", "R:1", "2001", 1700000106, 2, "正常服务端消息"),
            ]
            for mid, svrid, cid, sid, ts, ct, txt in rows:
                dcon.execute(
                    "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                    (mid, svrid, cid, sid, ts, ct, txt, ""),
                )
            dcon.commit()
            dcon.close()

            b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st1 = b1.run()
            b1.close()
            self.assertEqual(st1["upgraded"], 1)
            self.assertEqual(st1["new"], 6)

            acon = sqlite3.connect(archive_db)
            uids = [r[0] for r in acon.execute("SELECT uid FROM messages ORDER BY uid").fetchall()]
            fts_uids = [r[0] for r in acon.execute("SELECT uid FROM msg_fts ORDER BY uid").fetchall()]
            self.assertEqual(len(uids), 7)
            self.assertNotIn("wecom:R:1:svr:-1", uids)
            self.assertIn("wecom:data:message_table:R:1:10", uids)
            self.assertIn("wecom:data:message_table:R:2:11", uids)
            self.assertIn("wecom:data:message_table:R:3:12", uids)
            self.assertIn("wecom:data:message_table:R:2:13", uids)
            self.assertIn("wecom:data:message_table:R:3:14", uids)
            self.assertIn("wecom:data:message_table:R:3:15", uids)
            self.assertIn("wecom:R:1:svr:8888", uids)
            self.assertEqual(uids, fts_uids)
            # 原地升级保留既有本地 media_path 与 media 表记录
            upgraded_mp = acon.execute(
                "SELECT media_path FROM messages WHERE uid='wecom:data:message_table:R:1:10'"
            ).fetchone()[0]
            self.assertEqual(upgraded_mp, local_img)
            m_row = acon.execute(
                "SELECT status, out FROM media WHERE uid='wecom:data:message_table:R:1:10'"
            ).fetchone()
            self.assertEqual(m_row, ("ok", local_img))
            acon.close()

            # 再次增量运行应完全幂等（new == 0）
            b2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st2 = b2.run()
            b2.close()
            self.assertEqual(st2["new"], 0)
            self.assertEqual(st2["dup"], 7)

    def test_special_char_paths_readonly_sqlite_uri(self):
        with tempfile.TemporaryDirectory() as tmp:
            special_root = os.path.join(tmp, "dir #1?a%20b")
            os.makedirs(special_root, exist_ok=True)
            acc = self._make_account(special_root)
            dec_dir = os.path.join(special_root, "dec #?% space")
            out_dir = os.path.join(special_root, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, prof_sess = self._init_dec_dirs(dec_dir)

            # 创建带特殊路径的解密库与 CacheMapping 库
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "5001", "R:99", "2001", 1700000200, 2, "特殊路径消息", ""),
            )
            dcon.commit()
            dcon.close()

            pcon = self._create_msg_table(prof_msg)
            pcon.commit()
            pcon.close()

            scon = sqlite3.connect(prof_sess)
            scon.execute("CREATE TABLE USER(RID TEXT, name TEXT, alias TEXT)")
            scon.execute("INSERT INTO USER VALUES('2001', '张三', '小张')")
            scon.commit()
            scon.close()

            img_dir = os.path.join(acc.profile_dir, "Caches", "Images")
            os.makedirs(img_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)
            sample_jpg = os.path.join(img_dir, "sample.jpg")
            with open(sample_jpg, "wb") as f:
                f.write(b"\xff\xd8\xff\xe0hello")

            cm_db = os.path.join(acc.cache_mapping_dir, "map #?%1.db")
            ccon = sqlite3.connect(cm_db)
            ccon.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            ccon.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("a" * 32, sample_jpg, "a" * 32))
            ccon.commit()
            ccon.close()

            idx = wecom_media.WeComMediaIndex(acc, decrypted_dir=dec_dir)
            self.assertEqual(idx.resolve(hashes=["a" * 32]), sample_jpg)

            archive_db = os.path.join(out_dir, "archive.db")
            b = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st = b.run()
            b.close()
            self.assertEqual(st["new"], 1)

    def test_wecom_ghost_empty_session_cleaned_after_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            dcon = self._create_msg_table(data_msg)
            dcon.commit()
            dcon.close()
            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (10, "600", "R:1", "u1", 1700000300, 2, "重复消息", ""),
            )
            pcon.commit()
            pcon.close()

            archive_db = os.path.join(out_dir, "archive.db")
            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            # 预置：R:1 有一对 prof+svr 重复（将被 _heal_legacy_prof_duplicates 清理 prof），
            # 同时 sessions 表残留一个未桥接空会话 ghost_unbridged
            for uid in ("wecom:prof:R:1:10", "wecom:R:1:svr:600"):
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, "R:1", "正常群", "u1", "u1", 0, 1700000300, 2, "text", "重复消息", "", "", "", "", "test", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)",
                    ("重复消息", "正常群", uid),
                )
            b_init.cur.execute(
                "INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts)"
                " VALUES('ghost_unbridged', '幽灵空会话', 1, 1700000000, 1700000000)"
            )
            b_init.con.commit()
            b_init.close()

            b = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b.run()
            b.close()

            acon = sqlite3.connect(archive_db)
            sessions = acon.execute("SELECT talker, msg_count FROM sessions ORDER BY talker").fetchall()
            acon.close()
            self.assertEqual(sessions, [("R:1", 1)])

    def test_wecom_incremental_media_backfill_missing_and_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)

            cache_img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2023-11")
            cache_file_dir = os.path.join(acc.profile_dir, "Caches", "Files", "2023-11")
            os.makedirs(cache_img_dir, exist_ok=True)
            os.makedirs(cache_file_dir, exist_ok=True)

            img_bytes = b"\xff\xd8\xff\xe0" + b"IMGDATA" * 30
            img_md5 = hashlib.md5(img_bytes).hexdigest()
            big_bytes = b"B" * (2 * 1024 * 1024)  # 2 MB > 1 MB
            big_md5 = hashlib.md5(big_bytes).hexdigest()
            later_big_bytes = b"C" * (2 * 1024 * 1024)
            later_big_md5 = hashlib.md5(later_big_bytes).hexdigest()

            # 首轮：仅落盘 big_file（超限 skipped），img 与 later_big 均 missing
            with open(os.path.join(cache_file_dir, big_md5 + ".zip"), "wb") as f:
                f.write(big_bytes)

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "701", "R:7", "2001", 1700000400, 14, b"\x00\x01" + img_md5.encode("ascii"), ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "702", "R:7", "2001", 1700000410, 15, b"\x00\x01" + big_md5.encode("ascii"), ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "703", "R:7", "2001", 1700000420, 15, b"\x00\x01" + later_big_md5.encode("ascii"), ""),
            )
            dcon.commit()
            dcon.close()

            archive_db = os.path.join(out_dir, "archive.db")
            b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1)
            st1 = b1.run()
            b1.close()
            self.assertEqual(st1["new"], 3)
            self.assertEqual(st1["media_ok"], 0)
            self.assertEqual(st1["media_skipped"], 1)
            self.assertEqual(st1["media_miss"], 2)

            # 第二轮：later_big 落盘但 max_media_mb 仍为 1 -> 状态由 missing 刷新为 skipped
            with open(os.path.join(cache_file_dir, later_big_md5 + ".zip"), "wb") as f:
                f.write(later_big_bytes)
            b2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1)
            st2 = b2.run()
            b2.close()
            self.assertEqual(st2["new"], 0)
            acon = sqlite3.connect(archive_db)
            st_map2 = dict(acon.execute("SELECT uid, status FROM media").fetchall())
            acon.close()
            self.assertEqual(st_map2["wecom:R:7:svr:703"], "skipped")

            # 第三轮：放入图片缓存并调大 max_media_mb=5 -> 全部补齐为 ok，new == 0
            with open(os.path.join(cache_img_dir, img_md5 + ".jpg"), "wb") as f:
                f.write(img_bytes)
            b3 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=5)
            st3 = b3.run()
            b3.close()
            self.assertEqual(st3["new"], 0)
            self.assertEqual(st3["dup"], 3)
            self.assertEqual(st3["media_ok"], 3)

            acon = sqlite3.connect(archive_db)
            mpaths = dict(acon.execute("SELECT uid, media_path FROM messages").fetchall())
            mstatus = dict(acon.execute("SELECT uid, status FROM media").fetchall())
            acon.close()
            for uid in ("wecom:R:7:svr:701", "wecom:R:7:svr:702", "wecom:R:7:svr:703"):
                self.assertTrue(mpaths[uid])
                self.assertTrue(os.path.isfile(os.path.join(out_dir, mpaths[uid])))
                self.assertEqual(mstatus[uid], "ok")

    def test_copy_media_file_and_normalize_target_filename_security(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = os.path.join(tmp, "src")
            media_dir = os.path.join(tmp, "media")
            os.makedirs(src_dir, exist_ok=True)
            os.makedirs(media_dir, exist_ok=True)

            src_jpg = os.path.join(src_dir, "sample.jpg")
            jpg_v1 = b"\xff\xd8\xff\xe0" + b"AAAA"
            jpg_v2 = b"\xff\xd8\xff\xe0" + b"BBBB"
            Path(src_jpg).write_bytes(jpg_v1)

            # 1) 拒绝非法 out_name
            for bad_name in ("", ".", "..", "../pwn.jpg", "/etc/passwd", "a/b.jpg", "a\\b.jpg", "a\x00b.jpg", "a\nb.jpg"):
                with self.assertRaises(ValueError, msg=repr(bad_name)):
                    wecom_media.copy_media_file(src_jpg, media_dir, bad_name)

            # 2) 拒绝软链 src
            sym_src = os.path.join(src_dir, "sym_src.jpg")
            os.symlink(src_jpg, sym_src)
            with self.assertRaises(OSError):
                wecom_media.copy_media_file(sym_src, media_dir, "out.jpg")

            # 3) 预置目标软链（指向外部文件）与悬空目标软链均不穿透外部
            outside = os.path.join(tmp, "outside.txt")
            Path(outside).write_bytes(b"KEEP_OUTSIDE")
            dst_sym = os.path.join(media_dir, "preset_link.jpg")
            os.symlink(outside, dst_sym)
            res = wecom_media.copy_media_file(src_jpg, media_dir, "preset_link.jpg")
            self.assertEqual(res, dst_sym)
            self.assertFalse(os.path.islink(dst_sym))
            self.assertEqual(Path(dst_sym).read_bytes(), jpg_v1)
            self.assertEqual(Path(outside).read_bytes(), b"KEEP_OUTSIDE")
            self.assertEqual(stat.S_IMODE(os.lstat(dst_sym).st_mode), 0o600)

            dangling_target = os.path.join(tmp, "never_created.txt")
            dst_dangling = os.path.join(media_dir, "dangling_link.jpg")
            os.symlink(dangling_target, dst_dangling)
            wecom_media.copy_media_file(src_jpg, media_dir, "dangling_link.jpg")
            self.assertFalse(os.path.islink(dst_dangling))
            self.assertFalse(os.path.lexists(dangling_target))
            self.assertEqual(Path(dst_dangling).read_bytes(), jpg_v1)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_dangling).st_mode), 0o600)

            # 4) 同名等长不同内容正确覆写，不再跳过残留旧内容
            Path(src_jpg).write_bytes(jpg_v2)
            wecom_media.copy_media_file(src_jpg, media_dir, "preset_link.jpg")
            self.assertEqual(Path(dst_sym).read_bytes(), jpg_v2)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_sym).st_mode), 0o600)

            # 5) 同名等长同内容跳过拷贝但权限从 0o644 收敛为 0o600
            os.chmod(dst_sym, 0o644)
            wecom_media.copy_media_file(src_jpg, media_dir, "preset_link.jpg")
            self.assertEqual(stat.S_IMODE(os.lstat(dst_sym).st_mode), 0o600)

            # 6) samefile 安全返回且收敛权限为 0o600
            os.chmod(dst_sym, 0o644)
            same_res = wecom_media.copy_media_file(dst_sym, media_dir, "preset_link.jpg")
            self.assertEqual(same_res, dst_sym)
            self.assertEqual(Path(dst_sym).read_bytes(), jpg_v2)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_sym).st_mode), 0o600)

            # 7) normalize_target_filename 边界清洗与魔数补正
            plain_src = os.path.join(src_dir, "plain_blob")
            Path(plain_src).write_bytes(b"plain text without magic")

            n1 = wecom_media.normalize_target_filename(src_jpg, "foo.", "../pwn")
            self.assertEqual(n1, "pwn_foo.jpg")
            self.assertNotIn("/", n1)
            self.assertNotIn("..", n1)
            self.assertFalse(n1.startswith("."))

            n2 = wecom_media.normalize_target_filename(src_jpg, "foo.---", "tag1")
            self.assertEqual(n2, "tag1_foo.jpg")

            n3 = wecom_media.normalize_target_filename(plain_src, "..", "..")
            self.assertEqual(n3, "item.bin")

            n4 = wecom_media.normalize_target_filename(src_jpg, r"C:\Users\alice\dir\bar.", "t1")
            self.assertEqual(n4, "t1_bar.jpg")

            n5 = wecom_media.normalize_target_filename(plain_src, r"C:\Users\alice\dir\report.pdf", "t2")
            self.assertEqual(n5, "t2_report.pdf")

    def test_detect_magic_ext_iso_bmff_and_raw_web_extensions_preserved(self):
        def _make_ftyp(major: bytes, compat: tuple[bytes, ...] = (), tail: bytes = b"") -> bytes:
            box_size = 16 + 4 * len(compat)
            return box_size.to_bytes(4, "big") + b"ftyp" + major + b"\x00\x00\x00\x00" + b"".join(compat) + tail

        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                ("heic.bin", _make_ftyp(b"heic", (b"mif1", b"heic")), ".heic"),
                ("heix.bin", _make_ftyp(b"heix", (b"mif1",)), ".heic"),
                ("mif1_heic.bin", _make_ftyp(b"mif1", (b"heic",)), ".heic"),
                ("avif.bin", _make_ftyp(b"avif", (b"mif1", b"avif")), ".avif"),
                ("avis.bin", _make_ftyp(b"avis", (b"mif1",)), ".avif"),
                ("m4a.bin", _make_ftyp(b"M4A ", (b"M4A ", b"mp42", b"isom")), ".m4a"),
                ("isom_m4a.bin", _make_ftyp(b"isom", (b"isom", b"M4A ")), ".m4a"),
                ("mov.bin", _make_ftyp(b"qt  ", (b"qt  ",)), ".mov"),
                ("m4v.bin", _make_ftyp(b"M4V ", (b"M4V ", b"mp42")), ".m4v"),
                ("3gp.bin", _make_ftyp(b"3gp5", (b"isom",)), ".3gp"),
                ("mp4.bin", _make_ftyp(b"isom", (b"isom", b"iso2", b"avc1")), ".mp4"),
                ("unknown_brand.bin", _make_ftyp(b"XXXX", (b"YYYY",)), ""),
                # 普通文本 1234ftypABCD：box_size 超界，必须拒绝
                ("fake_text.txt", b"1234ftypABCD0000isom", ""),
                # box_size=16 紧跟 mdat 里的 avif/heic/isom，不得越界扫入 mdat
                ("no_mdat_overread.bin", _make_ftyp(b"XXXX", (), tail=b"mdatavifheicisom"), ""),
            ]
            for fn, blob, expected in cases:
                p = os.path.join(tmp, fn)
                Path(p).write_bytes(blob)
                self.assertEqual(wecom_media.detect_magic_ext(p), expected, fn)

            # 伪 .png 的 HEIC/AVIF 纠偏为 .heic / .avif
            heic_p = os.path.join(tmp, "heic.bin")
            avif_p = os.path.join(tmp, "avif.bin")
            self.assertEqual(wecom_media.normalize_target_filename(heic_p, "photo.png", "m1"), "m1_photo.heic")
            self.assertEqual(wecom_media.normalize_target_filename(avif_p, "photo.png", "m2"), "m2_photo.avif")

            # 按裁决保留 .svg / .html / .htm 原扩展名落盘
            for ext_name, body in (
                ("icon.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
                ("doc.html", b"<!doctype html><html><body>ok</body></html>"),
                ("page.htm", b"<html><body>ok</body></html>"),
            ):
                p = os.path.join(tmp, ext_name)
                Path(p).write_bytes(body)
                out_name = wecom_media.normalize_target_filename(p, ext_name, "m3")
                self.assertTrue(out_name.endswith(os.path.splitext(ext_name)[1]), out_name)

    def test_seen_inodes_dedup_and_cache_mapping_priority_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "a" * 32 + "_HD")
            thumb_dir = os.path.join(acc.profile_dir, "Caches", "Video_Thumbnail")
            os.makedirs(img_dir, exist_ok=True)
            os.makedirs(thumb_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)

            hd_jpg = os.path.join(img_dir, "Origin.jpg")
            thumb_jpg = os.path.join(thumb_dir, "thumb.jpg")
            Path(hd_jpg).write_bytes(b"\xff\xd8\xff\xe0" + b"H" * 5000)
            Path(thumb_jpg).write_bytes(b"\xff\xd8\xff\xe0" + b"T" * 4500)

            # 构造 /private/var <-> /var 与大小写别名（若文件系统大小写不敏感）
            hd_real = os.path.realpath(hd_jpg)
            hd_upper = os.path.join(os.path.dirname(hd_real), "ORIGIN.JPG")
            alias_hd = hd_upper if os.path.exists(hd_upper) and os.path.samefile(hd_real, hd_upper) else hd_real

            shared_h = "b" * 32
            cm_db = os.path.join(acc.cache_mapping_dir, "cm.db")
            con = sqlite3.connect(cm_db)
            con.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            # 同 hash 映射缩略图与 _HD 别名，且 key == file_md5 检验去重
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", (shared_h, thumb_jpg, shared_h))
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", (shared_h, alias_hd, shared_h))
            con.commit()
            con.close()

            idx = wecom_media.WeComMediaIndex(acc)
            # 物理 inode 去重：只索引 2 个物理文件，Tier 4 唯一字节数匹配仍有效
            self.assertEqual(idx.total_indexed, 2)
            self.assertEqual(idx.resolve(size=5004, kind="image"), hd_jpg)

            # by_hash[shared_h] 中缩略图保持 prio=2，_HD 保持 prio=0，且每个物理文件只出现一次
            entries = idx.by_hash[shared_h]
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0][0], 0)
            self.assertTrue(os.path.samefile(entries[0][2], hd_jpg))
            self.assertEqual(entries[1][0], 2)
            self.assertTrue(os.path.samefile(entries[1][2], thumb_jpg))

    def test_tier2_cross_hash_prefers_exact_size_and_hd_over_thumb(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            h_thumb = "1" * 32
            h_hd = "2" * 32
            thumb_dir = os.path.join(acc.profile_dir, "Caches", "Video_Thumbnail", h_thumb)
            hd_dir = os.path.join(acc.profile_dir, "Caches", "Images", h_hd + "_HD")
            os.makedirs(thumb_dir, exist_ok=True)
            os.makedirs(hd_dir, exist_ok=True)

            thumb_p = os.path.join(thumb_dir, "0")
            hd_p = os.path.join(hd_dir, "0")
            Path(thumb_p).write_bytes(b"\xff\xd8\xff\xe0" + b"t" * 1000)
            Path(hd_p).write_bytes(b"\xff\xd8\xff\xe0" + b"h" * 9000)

            idx = wecom_media.WeComMediaIndex(acc)
            # 传入 [h_thumb, h_hd]：不再在第一个 hash 早退返回缩略图
            self.assertEqual(idx.resolve(size=9004, hashes=[h_thumb, h_hd], kind="image"), hd_p)
            self.assertEqual(idx.resolve(size=0, hashes=[h_thumb, h_hd], kind="image"), hd_p)

    def test_tier3_strict_size_tier4_kind_compat_and_builder_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)

            img_dir = os.path.join(acc.profile_dir, "Caches", "Images")
            file_dir = os.path.join(acc.profile_dir, "Caches", "Files")
            os.makedirs(img_dir, exist_ok=True)
            os.makedirs(file_dir, exist_ok=True)

            img_8k = os.path.join(img_dir, "only_8k.jpg")
            Path(img_8k).write_bytes(b"\xff\xd8\xff\xe0" + b"I" * 8188)  # 8192 bytes
            pdf_1k = os.path.join(file_dir, "report.pdf")
            Path(pdf_1k).write_bytes(b"%PDF-1.7\n" + b"P" * 1015)  # 1024 bytes

            idx = wecom_media.WeComMediaIndex(acc)
            # Tier 3：size > 0 无尺寸匹配时不回退尺寸不符同名文件
            self.assertIsNone(idx.resolve(size=2048, name="report.pdf", kind="file"))
            self.assertEqual(idx.resolve(size=1024, name="report.pdf", kind="file"), pdf_1k)
            self.assertEqual(idx.resolve(size=0, name="report.pdf", kind="file"), pdf_1k)

            # Tier 4：配合 kind 不将图片错配给 video / voice / file
            self.assertIsNone(idx.resolve(size=8192, kind="video"))
            self.assertIsNone(idx.resolve(size=8192, kind="voice"))
            self.assertIsNone(idx.resolve(size=8192, kind="file"))
            self.assertEqual(idx.resolve(size=8192, kind="image"), img_8k)
            self.assertEqual(idx.resolve(size=8192, kind="emoji"), img_8k)

            # WeComBuilder 端到端透传 kind：8192 字节视频消息不误配 8192 字节图片
            # 构造极简 protobuf（field 1=name "clip.mp4", field 2=size 8192）
            def _varint(v: int) -> bytes:
                out = bytearray()
                while v >= 0x80:
                    out.append((v & 0x7F) | 0x80)
                    v >>= 7
                out.append(v)
                return bytes(out)

            vid_blob = b"\x0a" + _varint(8) + b"clip.mp4" + b"\x10" + _varint(8192)
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "801", "R:8", "2001", 1700000500, 23, vid_blob, ""),
            )
            dcon.commit()
            dcon.close()

            archive_db = os.path.join(out_dir, "archive.db")
            b = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st = b.run()
            b.close()
            self.assertEqual(st["media_ok"], 0)
            self.assertEqual(st["media_miss"], 1)

    def test_shared_downloads_isolation_tier1_tier2_allowed_tier3_tier4_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dl_dir = os.path.join(acc.container, "Downloads")
            os.makedirs(dl_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)

            # 共享 Downloads 放两个文件：一个未映射（文件名含 32 位 hex），一个经本账号 CacheMapping 显式映射
            unmapped_h = "c" * 32
            unmapped_p = os.path.join(dl_dir, unmapped_h + ".pdf")
            unmapped_bytes = b"%PDF-1.7\n" + b"U" * 5000
            unmapped_md5 = hashlib.md5(unmapped_bytes).hexdigest()
            Path(unmapped_p).write_bytes(unmapped_bytes)

            mapped_h = "d" * 32
            mapped_p = os.path.join(dl_dir, "shared_mapped.pdf")
            mapped_bytes = b"%PDF-1.7\n" + b"M" * 6000
            Path(mapped_p).write_bytes(mapped_bytes)

            cm_db = os.path.join(acc.cache_mapping_dir, "cm.db")
            con = sqlite3.connect(cm_db)
            con.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            con.execute("INSERT INTO mapping VALUES(?, ?, ?)", (mapped_h, mapped_p, mapped_h))
            con.commit()
            con.close()

            idx = wecom_media.WeComMediaIndex(acc)
            # Tier 1（size + 内容 MD5）允许命中共享 Downloads
            self.assertEqual(idx.resolve(size=len(unmapped_bytes), hashes=[unmapped_md5], kind="file"), unmapped_p)
            # Tier 2：仅经本账号 CacheMapping 显式映射的允许命中；未映射的即使文件名含 32 位 hex 也不命中
            self.assertEqual(idx.resolve(hashes=[mapped_h], kind="file"), mapped_p)
            self.assertIsNone(idx.resolve(hashes=[unmapped_h], kind="file"))
            # Tier 3（文件名）与 Tier 4（仅字节数）严禁命中共享 Downloads
            self.assertIsNone(idx.resolve(size=len(mapped_bytes), name="shared_mapped.pdf", kind="file"))
            self.assertIsNone(idx.resolve(size=len(mapped_bytes), kind="file"))
            self.assertIsNone(idx.resolve(size=len(unmapped_bytes), kind="file"))

    def test_cache_mapping_symlink_blocked_and_immutable_wal_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            dec_cm_dir = os.path.join(dec_dir, "cache_mapping")
            img_dir = os.path.join(acc.profile_dir, "Caches", "Images")
            os.makedirs(img_dir, exist_ok=True)
            os.makedirs(acc.cache_mapping_dir, exist_ok=True)
            os.makedirs(dec_cm_dir, exist_ok=True)

            valid_img = os.path.join(img_dir, "ok.jpg")
            Path(valid_img).write_bytes(b"\xff\xd8\xff\xe0" + b"OK" * 100)

            # file_md5 拒绝软链（返回 ""）
            sym_img = os.path.join(img_dir, "sym.jpg")
            os.symlink(valid_img, sym_img)

            # 1) 外部伪造 CacheMapping 库 + 软链指向它，必须被拦截
            ext_db = os.path.join(tmp, "external_cm.db")
            econ = sqlite3.connect(ext_db)
            econ.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            econ.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("e" * 32, valid_img, "e" * 32))
            econ.commit()
            econ.close()

            os.symlink(ext_db, os.path.join(acc.cache_mapping_dir, "evil_acc.db"))
            os.symlink(ext_db, os.path.join(dec_cm_dir, "evil_dec.db"))

            # 2) WAL 活库（写入并 checkpoint 到主库后保留 WAL 模式，测试只读目录与持写锁均不新建 -shm/-wal）
            wal_db = os.path.join(acc.cache_mapping_dir, "wal_live.db")
            wcon = sqlite3.connect(wal_db)
            wcon.execute("PRAGMA journal_mode=WAL")
            wcon.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            wcon.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("f" * 32, valid_img, "f" * 32))
            wcon.commit()
            wcon.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            wcon.close()

            # 场景 A：无 -shm/-wal 且目录只读 0o500 时读取，源目录绝不新建 -shm/-wal
            for suffix in ("-shm", "-wal"):
                p = wal_db + suffix
                if os.path.exists(p):
                    os.unlink(p)
            os.chmod(acc.cache_mapping_dir, 0o500)
            try:
                idx_ro = wecom_media.WeComMediaIndex(acc, decrypted_dir=dec_dir)
                self.assertEqual(idx_ro.file_md5(sym_img), "")
                self.assertIsNone(idx_ro.resolve(hashes=["e" * 32]))
                self.assertEqual(idx_ro.resolve(hashes=["f" * 32]), valid_img)
                self.assertFalse(os.path.exists(wal_db + "-shm"))
                self.assertFalse(os.path.exists(wal_db + "-wal"))
            finally:
                os.chmod(acc.cache_mapping_dir, 0o700)

            # 场景 B：持锁 WAL 活库下仍能正常读取
            lock_con = sqlite3.connect(wal_db, isolation_level=None)
            try:
                lock_con.execute("BEGIN IMMEDIATE")
                idx_locked = wecom_media.WeComMediaIndex(acc, decrypted_dir=dec_dir)
                self.assertEqual(idx_locked.resolve(hashes=["f" * 32]), valid_img)
            finally:
                lock_con.execute("ROLLBACK")
                lock_con.close()

    def test_crit3_same_second_fp_budget_order_and_idempotency(self):
        """CRIT-3：同秒同指纹正序/乱序不丢消息、命中 wecom:prof:* 不扣预算、多轮增量幂等且 FTS 对齐。"""
        for order_name, prof_rows in [
            (
                "svr_first",
                [
                    (1, "101", "R:1", "2001", 1700000000, 2, "同秒消息"),
                    (2, "", "R:1", "2001", 1700000000, 2, "同秒消息"),
                ],
            ),
            (
                "no_svr_first_out_of_order",
                [
                    (2, "", "R:1", "2001", 1700000000, 2, "同秒消息"),
                    (1, "101", "R:1", "2001", 1700000000, 2, "同秒消息"),
                ],
            ),
        ]:
            with self.subTest(order=order_name), tempfile.TemporaryDirectory() as tmp:
                acc = self._make_account(tmp)
                dec_dir = os.path.join(tmp, "dec")
                out_dir = os.path.join(tmp, "out")
                os.makedirs(out_dir, exist_ok=True)
                data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
                archive_db = os.path.join(out_dir, "archive.db")

                dcon = self._create_msg_table(data_msg)
                dcon.execute(
                    "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                    (10, "101", "R:1", "2001", 1700000000, 2, "同秒消息", ""),
                )
                dcon.commit()
                dcon.close()

                pcon = self._create_msg_table(prof_msg)
                for mid, svrid, cid, sid, ts, ct, txt in prof_rows:
                    pcon.execute(
                        "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                        (mid, svrid, cid, sid, ts, ct, txt, ""),
                    )
                pcon.commit()
                pcon.close()

                b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
                st1 = b1.run()
                b1.close()
                self.assertEqual(st1["new"], 2)

                acon = sqlite3.connect(archive_db)
                uids1 = [r[0] for r in acon.execute("SELECT uid FROM messages ORDER BY uid").fetchall()]
                fts1 = [r[0] for r in acon.execute("SELECT uid FROM msg_fts ORDER BY uid").fetchall()]
                acon.close()
                self.assertEqual(len(uids1), 2)
                self.assertEqual(uids1, fts1)
                self.assertIn("wecom:R:1:svr:101", uids1)
                self.assertIn("wecom:prof:message_table:R:1:2", uids1)

                # 重跑完全幂等
                b2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
                st2 = b2.run()
                b2.close()
                self.assertEqual(st2["new"], 0)
                self.assertEqual(st2["upgraded"], 0)

                acon = sqlite3.connect(archive_db)
                uids2 = [r[0] for r in acon.execute("SELECT uid FROM messages ORDER BY uid").fetchall()]
                fts2 = [r[0] for r in acon.execute("SELECT uid FROM msg_fts ORDER BY uid").fetchall()]
                acon.close()
                self.assertEqual(uids2, uids1)
                self.assertEqual(fts2, uids1)

        # 命中已有 wecom:prof:* UID 时不扣减主库预算、不放行重复行 + 多轮增量（先 prof 后 data 再重跑）
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 第 1 轮：仅 prof，含 2 条同秒同内容无 svrid 消息
            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "", "R:1", "2001", 1700000500, 2, "重复内容", ""),
            )
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "", "R:1", "2001", 1700000500, 2, "重复内容", ""),
            )
            pcon.commit()
            pcon.close()

            b_p1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st_p1 = b_p1.run()
            b_p1.close()
            self.assertEqual(st_p1["new"], 2)

            # 第 2 轮：其中 1 条同步到 data（svrid=201），Info.db 仍保留 2 条无 svrid（其中 id=2 已在 archive.db，id=1 已升级为 svr:201）
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (100, "201", "R:1", "2001", 1700000500, 2, "重复内容", ""),
            )
            dcon.commit()
            dcon.close()

            b_p2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st_p2 = b_p2.run()
            b_p2.close()
            self.assertEqual(st_p2["upgraded"], 1)
            self.assertEqual(st_p2["new"], 0)

            # 第 3 轮：再重跑 100% 幂等且 msg_fts 对齐
            b_p3 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st_p3 = b_p3.run()
            b_p3.close()
            self.assertEqual(st_p3["new"], 0)
            self.assertEqual(st_p3["upgraded"], 0)

            acon = sqlite3.connect(archive_db)
            uids = [r[0] for r in acon.execute("SELECT uid FROM messages ORDER BY uid").fetchall()]
            fts_uids = [r[0] for r in acon.execute("SELECT uid FROM msg_fts ORDER BY uid").fetchall()]
            acon.close()
            self.assertEqual(uids, ["wecom:R:1:svr:201", "wecom:prof:message_table:R:1:2"])
            self.assertEqual(fts_uids, uids)

    def test_crit3_heal_guards_no_info_db_and_bad_svr(self):
        """CRIT-3：无 Info.db 重跑不误删未同步 prof；非法 svr:-1 不误删同指纹 prof。"""
        # 场景 A：无 Info.db 仅跑 data -> 存量 prof:2 不被误删
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "101", "R:1", "2001", 1700000100, 2, "同秒文本", ""),
            )
            dcon.commit()
            dcon.close()

            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            for uid in ("wecom:R:1:svr:101", "wecom:prof:R:1:2"):
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, "R:1", "R:1", "2001", "2001", 0, 1700000100, 2, "text", "同秒文本", "", "", "", "", "test", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)",
                    ("同秒文本", "R:1", uid),
                )
            b_init.con.commit()
            b_init.close()

            b_run = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b_run.run()
            b_run.close()

            acon = sqlite3.connect(archive_db)
            uids = {r[0] for r in acon.execute("SELECT uid FROM messages").fetchall()}
            acon.close()
            self.assertEqual(uids, {"wecom:R:1:svr:101", "wecom:prof:R:1:2"})

        # 场景 B：存量非法 svr:-1 + 同指纹 prof:2，提供 Info.db 重跑 -> prof:2 不被 bad_svr 误删
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            dcon = self._create_msg_table(data_msg)
            dcon.commit()
            dcon.close()
            pcon = self._create_msg_table(prof_msg)
            pcon.commit()
            pcon.close()

            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            for uid in ("wecom:R:1:svr:-1", "wecom:prof:R:1:2"):
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, "R:1", "R:1", "2001", "2001", 0, 1700000100, 2, "text", "负一碰撞", "", "", "", "", "test", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)",
                    ("负一碰撞", "R:1", uid),
                )
            b_init.con.commit()
            b_init.close()

            b_run = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b_run.run()
            b_run.close()

            acon = sqlite3.connect(archive_db)
            uids = {r[0] for r in acon.execute("SELECT uid FROM messages").fetchall()}
            acon.close()
            self.assertIn("wecom:prof:R:1:2", uids)

    def test_med2_cross_session_svrid_isolation_and_no_cross_media_backfill(self):
        """MED-2：跨会话同 svrid 两会话完整入库且私密附件绝不跨会话错回填。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2023-11")
            os.makedirs(img_dir, exist_ok=True)
            secret_bytes = b"\xff\xd8\xff\xe0" + b"SECRET_R200" * 20
            secret_md5 = hashlib.md5(secret_bytes).hexdigest()
            Path(os.path.join(img_dir, secret_md5 + ".jpg")).write_bytes(secret_bytes)

            # data 中会话 R:100 有 svrid=777 的缺图消息
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "777", "R:100", "2001", 1700000100, 14, b"\x00\x01" + ("e" * 32).encode("ascii"), ""),
            )
            dcon.commit()
            dcon.close()

            # prof 中会话 R:200 也有同 svrid=777 的私密图片消息（命中本地缓存）
            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "777", "R:200", "2002", 1700000105, 14, b"\x00\x01" + secret_md5.encode("ascii"), ""),
            )
            pcon.commit()
            pcon.close()

            b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st1 = b1.run()
            b1.close()
            self.assertEqual(st1["new"], 2)

            acon = sqlite3.connect(archive_db)
            rows = dict(acon.execute("SELECT uid, media_path FROM messages").fetchall())
            acon.close()
            self.assertIn("wecom:R:100:svr:777", rows)
            self.assertIn("wecom:R:200:svr:777", rows)
            # R:100 绝不被 R:200 的私密图片跨会话回填
            self.assertEqual(rows["wecom:R:100:svr:777"], "")
            self.assertTrue(rows["wecom:R:200:svr:777"])

    def test_med2_multi_table_msgid_sentinels_and_legacy_uid_compat(self):
        """MED-2：多消息表同 _msgid 与非正哨兵 -1/0/空串零碰撞；存量旧格式无 svrid UID 增量零重复。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 预置 1 条存量旧格式无 svrid UID（不带表名）：wecom:data:R:1:10
            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b_init.cur.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wecom:data:R:1:10", "R:1", "R:1", "2001", "2001", 0, 1700000010, 2, "text", "旧表消息10", "", "", "", "", "data:MESSAGE_1", ""),
            )
            b_init.cur.execute(
                "INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)",
                ("旧表消息10", "R:1", "wecom:data:R:1:10"),
            )
            b_init.con.commit()
            b_init.close()

            dcon = sqlite3.connect(data_msg)
            for tbl in ("MESSAGE_1", "MESSAGE_2"):
                dcon.execute(
                    f'CREATE TABLE "{tbl}"('
                    "message_id TEXT, server_id TEXT, conversation_id TEXT,"
                    " sender_id TEXT, send_time INTEGER, content_type INTEGER, content TEXT, extra_content TEXT)"
                )
            # MESSAGE_1: msgid=10（应复用旧 UID）, -1, 0, ""
            dcon.execute("INSERT INTO MESSAGE_1 VALUES('10', '', 'R:1', '2001', 1700000010, 2, '旧表消息10', '')")
            dcon.execute("INSERT INTO MESSAGE_1 VALUES('-1', '', 'R:1', '2001', 1700000011, 2, '表1负一', '')")
            dcon.execute("INSERT INTO MESSAGE_1 VALUES('0', '', 'R:1', '2001', 1700000012, 2, '表1零', '')")
            dcon.execute("INSERT INTO MESSAGE_1 VALUES('', '', 'R:1', '2001', 1700000013, 2, '表1空串', '')")
            # MESSAGE_2: 同 msgid=10（旧 UID 已被 MESSAGE_1 占用，必须落新表名 UID 不碰撞）+ 同哨兵 -1
            dcon.execute("INSERT INTO MESSAGE_2 VALUES('10', '', 'R:1', '2001', 1700000020, 2, '表2消息10', '')")
            dcon.execute("INSERT INTO MESSAGE_2 VALUES('-1', '', 'R:1', '2001', 1700000021, 2, '表2负一', '')")
            dcon.commit()
            dcon.close()

            b1 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st1 = b1.run()
            b1.close()
            self.assertEqual(st1["new"], 5)
            self.assertEqual(st1["dup"], 1)

            acon = sqlite3.connect(archive_db)
            rows = dict(acon.execute("SELECT uid, text FROM messages").fetchall())
            acon.close()
            self.assertEqual(len(rows), 6)
            self.assertEqual(rows["wecom:data:R:1:10"], "旧表消息10")
            self.assertEqual(rows["wecom:data:message_2:R:1:10"], "表2消息10")
            self.assertEqual(rows["wecom:data:message_1:R:1:r2"], "表1负一")
            self.assertEqual(rows["wecom:data:message_1:R:1:r3"], "表1零")
            self.assertEqual(rows["wecom:data:message_1:R:1:r4"], "表1空串")
            self.assertEqual(rows["wecom:data:message_2:R:1:r2"], "表2负一")

            # 重跑完全幂等
            b2 = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            st2 = b2.run()
            b2.close()
            self.assertEqual(st2["new"], 0)
            self.assertEqual(st2["dup"], 6)

    def test_med2_short_local_id_isolation_conv_col_order_unnamed_and_pick_col(self):
        """MED-2：短本地 ID 不污染 num_to_talker、CONVERSATION 列序/无名会话正确桥接、_pick_col 收紧。"""
        # 1) _pick_col 严格防误选
        self.assertIsNone(wecom_builder._pick_col(["conversation_id", "is_hidden", "corp_id"], ("id",)))
        self.assertIsNone(wecom_builder._pick_col(["conversation_id", "is_hidden", "corp_id"], ("RID", "LID", "id")))
        self.assertIsNone(
            wecom_builder._pick_col(["content_type", "extra_content", "local_extra_content"], ("content",))
        )
        self.assertEqual(
            wecom_builder._pick_col(["content_type", "extra_content", "raw_content"], ("content",)),
            "raw_content",
        )
        self.assertEqual(
            wecom_builder._pick_col(["conversation_id", "id"], ("id",)),
            "id",
        )

        # 2) 短本地 ID/LID 隔离与 CONVERSATION 列顺序/无名会话桥接
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # session.db 含长远端群号 106912345678 与短数字会话 R:101
            s_db = os.path.join(dec_dir, "data", "session.db")
            scon = sqlite3.connect(s_db)
            scon.execute("CREATE TABLE conversation_table(id TEXT PRIMARY KEY, name TEXT)")
            scon.execute("INSERT INTO conversation_table VALUES('R:106912345678', '主库群')")
            scon.execute("INSERT INTO conversation_table VALUES('R:101', '短号会话')")
            scon.commit()
            scon.close()

            # Info.db CONVERSATION 故意把 ID/LID 排在 RID 之前，且无 name 列（无名会话）
            pcon = self._create_msg_table(prof_msg)
            pcon.execute("CREATE TABLE CONVERSATION(ID INTEGER, LID INTEGER, RID TEXT)")
            pcon.execute("INSERT INTO CONVERSATION VALUES(101, 201, '106912345678')")
            pcon.execute("INSERT INTO CONVERSATION VALUES(301, 401, '106988888888')")
            # Info.db 消息使用本地短 ID=101 与 301
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "", "101", "2001", 1700000100, 2, "来自Info桥接主库", ""),
            )
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "", "301", "2002", 1700000101, 2, "无名仅Info会话", ""),
            )
            pcon.commit()
            pcon.close()

            # data/message.db 中存在 conv_id='101'（绝不能被 Info.db 的本地短 ID=101 错并到 R:106912345678）
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "5001", "101", "3001", 1700000102, 2, "主库短号消息", ""),
            )
            dcon.commit()
            dcon.close()

            b = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b.run()
            # 短本地 ID/LID 不污染全局 num_to_talker
            self.assertNotIn("101", b.num_to_talker)
            self.assertNotIn("201", b.num_to_talker)
            self.assertEqual(b.num_to_talker.get("106912345678"), "R:106912345678")
            self.assertEqual(b._prof_conv_to_talker.get("101"), "R:106912345678")
            self.assertEqual(b._prof_conv_to_talker.get("201"), "R:106912345678")
            # 无名会话且 ID 在 RID 前时，按 RID 优先级解析 canonical
            self.assertEqual(b._prof_conv_to_talker.get("301"), "106988888888")
            b.close()

            acon = sqlite3.connect(archive_db)
            by_text = dict(acon.execute("SELECT text, talker FROM messages").fetchall())
            acon.close()
            self.assertEqual(by_text["来自Info桥接主库"], "R:106912345678")
            self.assertEqual(by_text["无名仅Info会话"], "106988888888")
            self.assertEqual(by_text["主库短号消息"], "101")

    def test_med16_same_run_media_backfill_fts_rowid_plan_and_upgraded_stats(self):
        """MED-16：同轮 data 新入库与 prof->svr 升级缺媒体即时回填、FTS5 rowid 删除计划与 upgraded 计数。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2023-11")
            os.makedirs(img_dir, exist_ok=True)
            img1 = b"\xff\xd8\xff\xe0" + b"IMG1" * 20
            img1_md5 = hashlib.md5(img1).hexdigest()
            img2 = b"\xff\xd8\xff\xe0" + b"IMG2" * 20
            img2_md5 = hashlib.md5(img2).hexdigest()
            Path(os.path.join(img_dir, img1_md5 + ".jpg")).write_bytes(img1)
            Path(os.path.join(img_dir, img2_md5 + ".jpg")).write_bytes(img2)

            # 预置 1 条缺媒体的存量 prof 记录（待本轮 data 升级为 svr:902 后仍缺媒体，再由同轮 prof 回填）
            # 以及 1 对冗余 prof+svr（验证 _heal_legacy_prof_duplicates 走 rowid 删除）
            b_init = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            b_init.cur.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wecom:prof:R:9:2", "R:9", "R:9", "2001", "2001", 0, 1700000200, 14, "image", "[图片]", "", "", "", "image", "prof:message_table", ""),
            )
            b_init.cur.execute("INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(1, '[图片]', 'R:9', 'wecom:prof:R:9:2')")
            b_init.cur.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wecom:prof:R:9:99", "R:9", "R:9", "2001", "2001", 0, 1700000300, 2, "text", "待自愈", "", "", "", "", "prof:message_table", ""),
            )
            b_init.cur.execute("INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(2, '待自愈', 'R:9', 'wecom:prof:R:9:99')")
            b_init.cur.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("wecom:R:9:svr:903", "R:9", "R:9", "2001", "2001", 0, 1700000300, 2, "text", "待自愈", "", "", "", "", "data:message_table", ""),
            )
            b_init.cur.execute("INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(3, '待自愈', 'R:9', 'wecom:R:9:svr:903')")
            b_init.con.commit()
            b_init.close()

            # data: 新入库 svr:901（缺图） + 升级 prof:R:9:2 -> svr:902（仍缺图）
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "901", "R:9", "2001", 1700000100, 14, b"\x00\x01" + ("a" * 32).encode("ascii"), ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "902", "R:9", "2001", 1700000200, 14, b"\x00\x01" + ("b" * 32).encode("ascii"), ""),
            )
            dcon.commit()
            dcon.close()

            # prof: 带真实图片哈希的 svr:901 与 svr:902，以及 1 条 svr:903（用于触发自愈清理 prof:R:9:99）
            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "901", "R:9", "2001", 1700000100, 14, b"\x00\x01" + img1_md5.encode("ascii"), ""),
            )
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "902", "R:9", "2001", 1700000200, 14, b"\x00\x01" + img2_md5.encode("ascii"), ""),
            )
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "903", "R:9", "2001", 1700000300, 2, "待自愈", ""),
            )
            pcon.commit()
            pcon.close()

            b = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            traced_sql: list[str] = []
            b.con.set_trace_callback(traced_sql.append)
            st = b.run()
            b.con.set_trace_callback(None)

            # 验证 EXPLAIN QUERY PLAN：FTS5 按 rowid 删除走 VIRTUAL TABLE INDEX 0:= 定位，
            # 区别于 WHERE uid=? 的全表扫描（VIRTUAL TABLE INDEX 0:）
            rowid_plan = " ".join(
                str(r) for r in b.con.execute("EXPLAIN QUERY PLAN DELETE FROM msg_fts WHERE rowid=1").fetchall()
            ).upper()
            uid_plan = " ".join(
                str(r) for r in b.con.execute("EXPLAIN QUERY PLAN DELETE FROM msg_fts WHERE uid='x'").fetchall()
            ).upper()
            self.assertIn("INDEX 0:=", rowid_plan)
            self.assertNotIn("INDEX 0:=", uid_plan)
            b.close()

            # 同轮全部即时回填，media_miss 不虚增，upgraded 独立计数不虚增 new
            self.assertEqual(st["new"], 1)
            self.assertEqual(st["upgraded"], 1)
            self.assertEqual(st["media_ok"], 2)
            self.assertEqual(st["media_miss"], 0)

            # 对齐状态下绝不触发 DELETE FROM msg_fts WHERE uid=? 全表扫描，且确实走了 rowid 删除
            self.assertTrue(any("DELETE FROM msg_fts WHERE rowid=" in s for s in traced_sql))
            self.assertFalse(any("DELETE FROM msg_fts WHERE uid=" in s for s in traced_sql))

            acon = sqlite3.connect(archive_db)
            mpaths = dict(acon.execute("SELECT uid, media_path FROM messages").fetchall())
            fts_uids = {r[0] for r in acon.execute("SELECT uid FROM msg_fts").fetchall()}
            acon.close()
            self.assertTrue(mpaths["wecom:R:9:svr:901"])
            self.assertTrue(mpaths["wecom:R:9:svr:902"])
            self.assertNotIn("wecom:prof:R:9:99", mpaths)
            self.assertEqual(fts_uids, {"wecom:R:9:svr:901", "wecom:R:9:svr:902", "wecom:R:9:svr:903"})

    def test_i43_transaction_atomicity_init_leak_and_context_manager(self):
        """验收 1：run() 异常经 finally: b.close() 完整回滚；__init__ 失败无连接泄漏；with 上下文管理器与重复 close 幂等。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, prof_sess = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 构造联系人库与消息库
            scon = sqlite3.connect(prof_sess)
            scon.execute("CREATE TABLE USER(RID TEXT, name TEXT, alias TEXT)")
            scon.execute("INSERT INTO USER VALUES('2001', '张三', '小张')")
            scon.commit()
            scon.close()

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "101", "R:1", "2001", 1700000100, 2, "待回滚消息", ""),
            )
            dcon.commit()
            dcon.close()

            # 1) run() 在 _rebuild_sessions 阶段抛异常，随后 finally: b.close() 关闭
            b = wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            try:
                with mock.patch.object(b, "_rebuild_sessions", side_effect=RuntimeError("boom")):
                    with self.assertRaises(RuntimeError):
                        b.run()
            finally:
                b.close()
                # 重复 close() 幂等不报错
                b.close()

            # 所有表必须完整回滚，零半成品脏数据（contacts 也未提前 commit）
            acon = sqlite3.connect(archive_db)
            for tbl in ("contacts", "messages", "msg_fts", "sessions", "meta"):
                cnt = acon.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                self.assertEqual(cnt, 0, f"{tbl} 未完整回滚")
            acon.close()

            # 2) __init__ 遇损坏 archive.db 或内部初始化失败时立即关闭 self.con
            corrupt_db = os.path.join(out_dir, "corrupt.db")
            Path(corrupt_db).write_bytes(b"NOT A SQLITE DATABASE" * 50)
            opened_cons: list[sqlite3.Connection] = []
            real_connect = sqlite3.connect

            def tracking_connect(*args, **kwargs):
                c = real_connect(*args, **kwargs)
                opened_cons.append(c)
                return c

            with mock.patch("wxarchive.wecom.builder.sqlite3.connect", side_effect=tracking_connect):
                with self.assertRaises(sqlite3.DatabaseError):
                    wecom_builder.WeComBuilder(acc, dec_dir, out_dir, corrupt_db)
            self.assertEqual(len(opened_cons), 1)
            with self.assertRaises(sqlite3.ProgrammingError):
                opened_cons[0].execute("SELECT 1")

            opened_cons.clear()
            with mock.patch("wxarchive.wecom.builder.sqlite3.connect", side_effect=tracking_connect):
                with mock.patch.object(
                    wecom_media, "WeComMediaIndex", side_effect=RuntimeError("index fail")
                ):
                    with self.assertRaises(RuntimeError):
                        wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db)
            self.assertEqual(len(opened_cons), 1)
            with self.assertRaises(sqlite3.ProgrammingError):
                opened_cons[0].execute("SELECT 1")

            # 3) 支持 with WeComBuilder(...) as b: 上下文管理器
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b_ctx:
                st = b_ctx.run()
                self.assertEqual(st["new"], 1)
            self.assertTrue(b_ctx._closed)
            b_ctx.close()  # 退出后再 close 仍幂等

            acon = sqlite3.connect(archive_db)
            self.assertEqual(acon.execute("SELECT COUNT(*) FROM contacts").fetchone()[0], 1)
            self.assertEqual(acon.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 1)
            self.assertEqual(acon.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1)
            self.assertEqual(acon.execute("SELECT COUNT(*) FROM meta").fetchone()[0], 4)
            acon.close()

    def test_i43_dynamic_sql_identifier_quoting_no_injection(self):
        """验收 2：_quote_ident 校验与源库含双引号/UNION SELECT 的表名、列名、排序列防 SQL 注入。"""
        self.assertEqual(wecom_builder._quote_ident('a"b'), '"a""b"')
        for bad in ("", "a\x00b", None, 123):
            with self.assertRaises(ValueError):
                wecom_builder._quote_ident(bad)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, prof_sess = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 1) Session.db USER 含带双引号与 UNION SELECT 载荷的列名
            evil_name_col = 'name" FROM USER UNION SELECT "pwn_id","pwn_name","pwn_alias" --'
            scon = sqlite3.connect(prof_sess)
            scon.execute(
                f'CREATE TABLE "USER"("RID" TEXT, "{evil_name_col.replace(chr(34), chr(34)*2)}" TEXT, "alias" TEXT)'
            )
            scon.execute('INSERT INTO "USER" VALUES(?, ?, ?)', ("2001", "正常同事", "别名A"))
            scon.commit()
            scon.close()

            # 2) user.db 含带双引号的列名
            u_db = os.path.join(dec_dir, "data", "user.db")
            evil_ucol = 'real_name" FROM user_table UNION SELECT "x","pwn_user" --'
            ucon = sqlite3.connect(u_db)
            ucon.execute(
                f'CREATE TABLE "user_table"("user_id" TEXT, "{evil_ucol.replace(chr(34), chr(34)*2)}" TEXT)'
            )
            ucon.execute('INSERT INTO "user_table" VALUES(?, ?)', ("2002", "正常用户"))
            ucon.commit()
            ucon.close()

            # 3) session.db 含带双引号与 UNION SELECT 的 conversation 表名及列名
            s_db = os.path.join(dec_dir, "data", "session.db")
            evil_stbl = 'conversation" UNION SELECT "pwn_conv","pwn_title" --'
            evil_scol = 'display_name" FROM sqlite_master --'
            sess_con = sqlite3.connect(s_db)
            sess_con.execute(
                f'CREATE TABLE "{evil_stbl.replace(chr(34), chr(34)*2)}"('
                f'"conversation_id" TEXT, "{evil_scol.replace(chr(34), chr(34)*2)}" TEXT)'
            )
            sess_con.execute(
                f'INSERT INTO "{evil_stbl.replace(chr(34), chr(34)*2)}" VALUES(?, ?)',
                ("R:777", "安全群名"),
            )
            sess_con.commit()
            sess_con.close()

            # 4) message.db 含带双引号与 UNION SELECT 的表名、列名与排序列
            evil_mtbl = 'message" UNION SELECT 1,"pwn","pwn",1700000999,"pwn",1,"999",2,"" --'
            evil_time_col = 'send_time" ASC; SELECT 1 --'
            mcon = sqlite3.connect(data_msg)
            mcon.execute(
                f'CREATE TABLE "{evil_mtbl.replace(chr(34), chr(34)*2)}"('
                f'"message_id" INTEGER, "server_id" TEXT, "conversation_id" TEXT, "sender_id" TEXT,'
                f' "{evil_time_col.replace(chr(34), chr(34)*2)}" INTEGER, "content_type" INTEGER,'
                f' "content" TEXT, "extra_content" TEXT)'
            )
            mcon.execute(
                f'INSERT INTO "{evil_mtbl.replace(chr(34), chr(34)*2)}" VALUES(?,?,?,?,?,?,?,?)',
                (1, "801", "R:777", "2001", 1700000500, 2, "正常消息正文", ""),
            )
            mcon.commit()
            mcon.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b:
                st = b.run()
                self.assertEqual(b.warnings, [])
            self.assertEqual(st["new"], 1)

            acon = sqlite3.connect(archive_db)
            contacts = dict(acon.execute("SELECT username, name FROM contacts").fetchall())
            msgs = acon.execute("SELECT talker, talker_name, text FROM messages").fetchall()
            acon.close()
            self.assertEqual(contacts.get("2001"), "别名A")
            self.assertEqual(contacts.get("2002"), "正常用户")
            self.assertNotIn("pwn_id", contacts)
            self.assertNotIn("x", contacts)
            self.assertEqual(msgs, [("R:777", "安全群名", "正常消息正文")])

    def test_i43_record_submedia_preserve_safe_media_root_and_timestamps(self):
        """验收 3：嵌套 record 升级/自愈保留子图、非法/越界/软链旧媒体拦截、多精度时间戳归一化与 export_markdown 零崩溃。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            media_dir = os.path.join(out_dir, "media")
            os.makedirs(media_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 准备合法已落盘子图 + 越界敏感文件 + 指向外部的软链
            outer_img = os.path.join("media", "outer_sub.jpg")
            inner_img = os.path.join("media", "inner_sub.jpg")
            Path(os.path.join(out_dir, outer_img)).write_bytes(b"\xff\xd8\xff\xe0OUTER")
            Path(os.path.join(out_dir, inner_img)).write_bytes(b"\xff\xd8\xff\xe0INNER")

            keys_parent = os.path.join(tmp, "keys.json")
            Path(keys_parent).write_text('{"secret":"parent"}', encoding="utf-8")
            keys_sibling = os.path.join(out_dir, "keys.json")
            Path(keys_sibling).write_text('{"secret":"sibling"}', encoding="utf-8")
            sym_in_media = os.path.join(media_dir, "evil_link.jpg")
            os.symlink(keys_parent, sym_in_media)

            # 预置存量 archive.db：
            # A) 1 条 prof 嵌套 record（已落盘外层+内层子图 + 1 个越界软链子项）等待 prof->svr 升级
            rec_old_upgrade = {
                "title": "嵌套转发A",
                "items": [
                    {"kind": "image", "text": "[图片]", "media_path": outer_img},
                    {"kind": "image", "text": "[图片]", "media_path": "media/evil_link.jpg"},
                    {
                        "kind": "record",
                        "record": {
                            "title": "内层A",
                            "items": [{"kind": "image", "text": "[图片]", "media_path": inner_img}],
                        },
                    },
                ],
            }
            rec_new_missing = {
                "title": "嵌套转发A",
                "items": [
                    {"kind": "image", "text": "[图片]"},
                    {"kind": "image", "text": "[图片]"},
                    {
                        "kind": "record",
                        "record": {"title": "内层A", "items": [{"kind": "image", "text": "[图片]"}]},
                    },
                ],
            }
            # B) 1 对待自愈的嵌套 record（prof 持子图，svr 缺失子图）
            rec_heal_prof = {
                "title": "自愈转发B",
                "items": [
                    {"kind": "image", "text": "[图片]", "media_path": outer_img},
                    {
                        "kind": "record",
                        "record": {
                            "title": "内层B",
                            "items": [{"kind": "image", "text": "[图片]", "media_path": inner_img}],
                        },
                    },
                ],
            }
            rec_heal_svr = {
                "title": "自愈转发B",
                "items": [
                    {"kind": "image", "text": "[图片]"},
                    {
                        "kind": "record",
                        "record": {"title": "内层B", "items": [{"kind": "image", "text": "[图片]"}]},
                    },
                ],
            }

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b_init:
                # 1) prof->svr 升级的嵌套 record
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "wecom:prof:R:1:1", "R:1", "R:1", "2001", "2001", 0, 1700000100, 4,
                        "record", "[聊天记录] 嵌套转发A", "", "", "", "", "prof:message_table",
                        json.dumps(rec_old_upgrade, ensure_ascii=False),
                    ),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(1, '[聊天记录] 嵌套转发A', 'R:1', 'wecom:prof:R:1:1')"
                )
                # 2) prof->svr 升级的越界顶层 media_path（../keys.json 与 media/evil_link.jpg 与 keys.json）
                for ridx, (puid, bad_mp, txt) in enumerate(
                    [
                        ("wecom:prof:R:1:2", "../keys.json", "越界图1"),
                        ("wecom:prof:R:1:3", "media/evil_link.jpg", "软链图2"),
                        ("wecom:prof:R:1:4", "keys.json", "同级图3"),
                    ],
                    start=2,
                ):
                    b_init.cur.execute(
                        "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                        " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (puid, "R:1", "R:1", "2001", "2001", 0, 1700000100 + ridx, 14, "image", txt, "", "", bad_mp, "image", "prof:message_table", ""),
                    )
                    b_init.cur.execute(
                        "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?, ?, 'R:1', ?)",
                        (ridx, txt, puid),
                    )
                # 3) 自愈路径：嵌套 record（prof 有子图 + svr 缺子图）与越界顶层媒体自愈
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "wecom:prof:R:1:5", "R:1", "R:1", "2001", "2001", 0, 1700000200, 4,
                        "record", "[聊天记录] 自愈转发B", "", "", "", "", "prof:message_table",
                        json.dumps(rec_heal_prof, ensure_ascii=False),
                    ),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(5, '[聊天记录] 自愈转发B', 'R:1', 'wecom:prof:R:1:5')"
                )
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "wecom:R:1:svr:505", "R:1", "R:1", "2001", "2001", 0, 1700000200, 4,
                        "record", "[聊天记录] 自愈转发B", "", "", "", "", "data:message_table",
                        json.dumps(rec_heal_svr, ensure_ascii=False),
                    ),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(6, '[聊天记录] 自愈转发B', 'R:1', 'wecom:R:1:svr:505')"
                )
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("wecom:prof:R:1:6", "R:1", "R:1", "2001", "2001", 0, 1700000210, 14, "image", "自愈越界", "", "", "../keys.json", "image", "prof:message_table", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(7, '自愈越界', 'R:1', 'wecom:prof:R:1:6')"
                )
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("wecom:R:1:svr:506", "R:1", "R:1", "2001", "2001", 0, 1700000210, 14, "image", "自愈越界", "", "", "", "image", "data:message_table", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(8, '自愈越界', 'R:1', 'wecom:R:1:svr:506')"
                )
                # 4) 历史超界时间戳行（供测试 export_markdown 零崩溃与 _rebuild_sessions 过滤 ts > 0）
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("wecom:legacy:badts:1", "R:BADTS", "异常时间群", "2001", "2001", 0, 99999999999999999, 2, "text", "超界历史消息", "", "", "", "", "legacy", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(9, '超界历史消息', 'R:BADTS', 'wecom:legacy:badts:1')"
                )
                b_init.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                    " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("wecom:legacy:badts:0", "R:ZERO", "零时间群", "2001", "2001", 0, 0, 2, "text", "零时间历史消息", "", "", "", "", "legacy", ""),
                )
                b_init.cur.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(10, '零时间历史消息', 'R:ZERO', 'wecom:legacy:badts:0')"
                )
                b_init.con.commit()

            # 源库 data/message.db：触发 prof->svr 升级 + 毫秒/微秒/纳秒/超界时间戳
            dcon = self._create_msg_table(data_msg)
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (1, "501", "R:1", "2001", 1700000100, 4, "MOCK_REC_A", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (2, "502", "R:1", "2001", 1700000102, 14, "MOCK_IMG_1", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (3, "503", "R:1", "2001", 1700000103, 14, "MOCK_IMG_2", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (4, "504", "R:1", "2001", 1700000104, 14, "MOCK_IMG_3", ""))
            # 毫秒 / 微秒 / 纳秒 / 超界时间戳
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (10, "601", "R:TS", "2001", 1700000301123, 2, "毫秒消息", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (11, "602", "R:TS", "2001", 1700000302123456, 2, "微秒消息", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (12, "603", "R:TS", "2001", 1700000303123456789, 2, "纳秒消息", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (13, "604", "R:TS", "2001", 9000000000000000000, 2, "超界消息", ""))
            dcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (14, "605", "R:TS", "2001", 90000000000, 2, "超界秒消息", ""))
            dcon.commit()
            dcon.close()

            # 源库 Info.db：触发自愈（存在与 svr:505、svr:506 相同的 svr 行）
            pcon = self._create_msg_table(prof_msg)
            pcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (5, "505", "R:1", "2001", 1700000200, 4, "MOCK_REC_B", ""))
            pcon.execute("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", (6, "506", "R:1", "2001", 1700000210, 14, "MOCK_HEAL_IMG", ""))
            pcon.commit()
            pcon.close()

            real_parse = wecom_builder.wecom_parser.parse_message

            def fake_parse(ct, content, extra=None):
                if content == "MOCK_REC_A":
                    return {
                        "kind": "record", "text": "[聊天记录] 嵌套转发A", "url": "", "title": "嵌套转发A",
                        "quoted": "", "media_items": [], "record": json.loads(json.dumps(rec_new_missing)),
                    }
                if content == "MOCK_REC_B":
                    return {
                        "kind": "record", "text": "[聊天记录] 自愈转发B", "url": "", "title": "自愈转发B",
                        "quoted": "", "media_items": [], "record": json.loads(json.dumps(rec_heal_svr)),
                    }
                if content in ("MOCK_IMG_1", "MOCK_IMG_2", "MOCK_IMG_3", "MOCK_HEAL_IMG"):
                    txt_map = {
                        "MOCK_IMG_1": "越界图1", "MOCK_IMG_2": "软链图2",
                        "MOCK_IMG_3": "同级图3", "MOCK_HEAL_IMG": "自愈越界",
                    }
                    return {
                        "kind": "image", "text": txt_map[content], "url": "", "title": "",
                        "quoted": "", "media_items": [{"kind": "image", "hashes": ["0" * 32], "size": 0, "name": ""}],
                        "record": None,
                    }
                return real_parse(ct, content, extra)

            md_path = os.path.join(out_dir, "out.md")
            with mock.patch.object(wecom_builder.wecom_parser, "parse_message", side_effect=fake_parse):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b:
                    b.run()
                    b.export_markdown(md_path)

            # 校验时间戳归一化辅助函数边界
            self.assertEqual(wecom_builder._normalize_wecom_ts(True), 0)
            self.assertEqual(wecom_builder._normalize_wecom_ts(False), 0)
            self.assertEqual(wecom_builder._normalize_wecom_ts(float("nan")), 0)
            self.assertEqual(wecom_builder._normalize_wecom_ts(float("inf")), 0)
            self.assertEqual(wecom_builder._normalize_wecom_ts(-5), 0)
            self.assertEqual(wecom_builder._normalize_wecom_ts(1700000303123456789), 1700000303)
            self.assertEqual(wecom_builder._normalize_wecom_ts(10 ** 25), 0)

            acon = sqlite3.connect(archive_db)
            rows = {r[0]: (r[1], r[2], r[3]) for r in acon.execute("SELECT uid, media_path, extra, ts FROM messages").fetchall()}
            zero_sess = acon.execute("SELECT first_ts, last_ts FROM sessions WHERE talker='R:ZERO'").fetchone()
            acon.close()

            # 1) 升级后的嵌套 record 保留合法外层与内层子图，但拒绝软链子项
            rec_a = json.loads(rows["wecom:R:1:svr:501"][1])
            self.assertEqual(rec_a["items"][0].get("media_path"), outer_img)
            self.assertFalse(rec_a["items"][1].get("media_path"))
            self.assertEqual(rec_a["items"][2]["record"]["items"][0].get("media_path"), inner_img)

            # 2) 自愈后的嵌套 record 完整保留外层与内层子图，且旧 prof 已清理
            self.assertNotIn("wecom:prof:R:1:5", rows)
            rec_b = json.loads(rows["wecom:R:1:svr:505"][1])
            self.assertEqual(rec_b["items"][0].get("media_path"), outer_img)
            self.assertEqual(rec_b["items"][1]["record"]["items"][0].get("media_path"), inner_img)

            # 3) 越界与软链顶层 media_path 在升级和自愈路径均被拦截
            for uid in ("wecom:R:1:svr:502", "wecom:R:1:svr:503", "wecom:R:1:svr:504", "wecom:R:1:svr:506"):
                self.assertEqual(rows[uid][0], "", f"{uid} 不应继承非法 media_path")

            # 4) 毫秒/微秒/纳秒归一化入库，超界跳过
            self.assertEqual(rows["wecom:R:TS:svr:601"][2], 1700000301)
            self.assertEqual(rows["wecom:R:TS:svr:602"][2], 1700000302)
            self.assertEqual(rows["wecom:R:TS:svr:603"][2], 1700000303)
            self.assertNotIn("wecom:R:TS:svr:604", rows)
            self.assertNotIn("wecom:R:TS:svr:605", rows)
            self.assertEqual(zero_sess, (0, 0))

            # 5) export_markdown 对历史超界/零时间零崩溃
            md_txt = Path(md_path).read_text(encoding="utf-8")
            self.assertIn("超界历史消息", md_txt)
            self.assertIn("未知", md_txt)

    def test_i43_warnings_corrupt_table_cache_race_voice_emoji_and_deep_record(self):
        """验收 4：4 处 sqlite3.Error 告警、单表损坏隔离、缓存竞态容错、voice/emoji 增量回填、深嵌套与环检测。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, prof_sess = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 1) 构造 4 个损坏的联系人/会话库（覆盖 load_contacts x2 + load_sessions x2）
            Path(prof_sess).write_bytes(b"CORRUPT_SESSION_DB" * 20)
            Path(os.path.join(dec_dir, "data", "user.db")).write_bytes(b"CORRUPT_USER_DB" * 20)
            Path(os.path.join(dec_dir, "data", "session.db")).write_bytes(b"CORRUPT_DATA_SESS" * 20)
            Path(prof_msg).write_bytes(b"CORRUPT_INFO_DB" * 20)

            # 2) data/message.db：含正常消息表（voice ct=16 + emoji ct=29 + 正常图片）与一张读取报错的坏表
            voice_bytes = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom" + b"V" * 100
            voice_md5 = hashlib.md5(voice_bytes).hexdigest()
            emoji_bytes = b"GIF89a" + b"E" * 100
            emoji_md5 = hashlib.md5(emoji_bytes).hexdigest()
            race_bytes = b"\xff\xd8\xff\xe0" + b"R" * 100
            race_md5 = hashlib.md5(race_bytes).hexdigest()

            img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2023-11")
            os.makedirs(img_dir, exist_ok=True)
            race_path = os.path.join(img_dir, race_md5 + ".jpg")
            Path(race_path).write_bytes(race_bytes)

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "901", "R:VE", "2001", 1700000100, 16, b"\x00\x01" + voice_md5.encode("ascii"), ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "902", "R:VE", "2001", 1700000110, 29, b"\x00\x01" + emoji_md5.encode("ascii"), ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "903", "R:VE", "2001", 1700000120, 14, b"\x00\x01" + race_md5.encode("ascii"), ""),
            )
            # 再建一张结构合法的表 message_bad，测试单表查询失败时跳过坏表并记告警
            dcon.execute(
                "CREATE TABLE message_bad("
                "message_id INTEGER, server_id TEXT, conversation_id TEXT,"
                " sender_id TEXT, send_time INTEGER, content_type INTEGER, content TEXT, extra_content TEXT)"
            )
            dcon.commit()
            dcon.close()

            # 先单独测试 4 处 load_contacts / load_sessions sqlite3.Error 全部产生告警
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b_warn:
                    b_warn.load_contacts()
                    b_warn.load_sessions()
                    self.assertEqual(len(b_warn.warnings), 4)
                    self.assertGreaterEqual(len(caught), 4)

            # 移除损坏的 Info.db，测试 _ingest_db 单表损坏隔离 + 缓存竞态 OSError/ValueError 降级 + voice/emoji 首轮 missing
            os.unlink(prof_msg)
            real_cols = wecom_builder._cols

            def flaky_cols(con, tbl):
                if tbl == "message_bad":
                    raise sqlite3.DatabaseError("malformed table")
                return real_cols(con, tbl)

            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                with mock.patch.object(wecom_builder, "_cols", side_effect=flaky_cols), \
                     mock.patch.object(wecom_media, "copy_media_file", side_effect=OSError("vanished")):
                    with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b1:
                        st1 = b1.run()
                        self.assertTrue(any("message_bad" in w for w in b1.warnings))
                        self.assertTrue(any("复制企业微信媒体失败" in w for w in b1.warnings))
            self.assertEqual(st1["new"], 3)
            self.assertEqual(st1["media_ok"], 0)
            # 新口径：仅 image/video/file 计入 media_miss；未命中的 voice/emoji 不记 missing
            self.assertEqual(st1["media_miss"], 1)

            # ValueError 同样安全降级不中断归档
            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                with mock.patch.object(wecom_media, "copy_media_file", side_effect=ValueError("bad name")):
                    with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b_val:
                        rel_p, src_p = b_val._save_media_meta(
                            "t", {"hashes": [race_md5], "size": 0, "name": "", "kind": "image"}, 1700000120
                        )
                        self.assertEqual((rel_p, src_p), ("", ""))
                        self.assertTrue(any("bad name" in w for w in b_val.warnings))

            # _safe_file_size 对不存在文件返回 0 不抛异常
            self.assertEqual(wecom_builder._safe_file_size(os.path.join(tmp, "gone.bin")), 0)

            acon = sqlite3.connect(archive_db)
            st_map1 = dict(acon.execute("SELECT uid, status FROM media").fetchall())
            mk_map1 = dict(acon.execute("SELECT uid, media_kind FROM messages").fetchall())
            acon.close()
            self.assertNotIn("wecom:R:VE:svr:901", st_map1)
            self.assertNotIn("wecom:R:VE:svr:902", st_map1)
            self.assertEqual(mk_map1["wecom:R:VE:svr:901"], "")
            self.assertEqual(mk_map1["wecom:R:VE:svr:902"], "")
            self.assertEqual(st_map1["wecom:R:VE:svr:903"], "missing")

            # 次轮：可直播音频 (.m4a) 与静态表情 (.gif) 缓存落盘，增量回填为 ok
            voice_dir = os.path.join(acc.profile_dir, "Caches", "Voices", "2023-11")
            os.makedirs(voice_dir, exist_ok=True)
            Path(os.path.join(voice_dir, voice_md5 + ".m4a")).write_bytes(voice_bytes)
            Path(os.path.join(img_dir, emoji_md5 + ".gif")).write_bytes(emoji_bytes)

            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b2:
                    st2 = b2.run()
            self.assertEqual(st2["new"], 0)
            self.assertEqual(st2["media_ok"], 3)

            acon = sqlite3.connect(archive_db)
            st_map2 = dict(acon.execute("SELECT uid, status FROM media").fetchall())
            mpaths2 = dict(acon.execute("SELECT uid, media_path FROM messages").fetchall())
            acon.close()
            for uid in ("wecom:R:VE:svr:901", "wecom:R:VE:svr:902", "wecom:R:VE:svr:903"):
                self.assertEqual(st_map2[uid], "ok")
                self.assertTrue(os.path.isfile(os.path.join(out_dir, mpaths2[uid])))

            # 3) 1200 层深嵌套 record 与循环引用 record 安全截断、不抛 RecursionError
            deep_new: dict = {"title": "leaf", "items": [{"kind": "image", "text": "[图片]"}]}
            deep_old: dict = {"title": "leaf", "items": [{"kind": "image", "text": "[图片]", "media_path": "media/x.jpg"}]}
            for _ in range(1200):
                deep_new = {"title": "n", "items": [{"kind": "record", "record": deep_new}]}
                deep_old = {"title": "n", "items": [{"kind": "record", "record": deep_old}]}

            cyc_a: dict = {"title": "cyc", "items": ["not_a_dict"]}
            cyc_a["items"].append({"kind": "record", "record": cyc_a})
            cyc_b: dict = {"title": "cyc", "items": ["not_a_dict"]}
            cyc_b["items"].append({"kind": "record", "record": cyc_b})

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b_rec:
                b_rec._resolve_record_tree_media("u1", 1700000100, deep_new)
                b_rec._resolve_record_tree_media("u2", 1700000100, cyc_a)
                b_rec._resolve_record_tree_media("u3", 1700000100, "not_a_dict")
                self.assertFalse(b_rec._merge_record_media(deep_new, deep_old))
                self.assertFalse(b_rec._merge_record_media(cyc_a, cyc_b))
                self.assertFalse(b_rec._merge_record_media("bad", cyc_b))

    def test_wecom_is_safe_archive_media_rejects_media_dir_symlink_and_deep_extra_recursion(self):
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)

            # 1) media/ 目录自身为外部软链时，_is_safe_archive_media 必须拒绝
            outside = os.path.join(tmp, "outside_dir")
            os.makedirs(outside, exist_ok=True)
            Path(os.path.join(outside, "leak.png")).write_bytes(b"\x89PNG\r\n\x1a\n" + b"X" * 16)

            out_sym = os.path.join(tmp, "out_sym")
            os.makedirs(out_sym, exist_ok=True)
            os.symlink(outside, os.path.join(out_sym, "media"))
            sym_db = os.path.join(out_sym, "archive.db")

            with wecom_builder.WeComBuilder(acc, dec_dir, out_sym, sym_db) as b_sym:
                self.assertFalse(b_sym._is_safe_archive_media("media/leak.png"))

            # 正常实目录 media/ 放行
            out_ok = os.path.join(tmp, "out_ok")
            os.makedirs(os.path.join(out_ok, "media"), exist_ok=True)
            Path(os.path.join(out_ok, "media", "ok.png")).write_bytes(b"\x89PNG\r\n\x1a\n" + b"Y" * 16)
            ok_db = os.path.join(out_ok, "archive.db")
            with wecom_builder.WeComBuilder(acc, dec_dir, out_ok, ok_db) as b_ok:
                self.assertTrue(b_ok._is_safe_archive_media("media/ok.png"))

            # 2) 万层嵌套 extra JSON 在原地升级与历史重复自愈中均不抛未捕获 RecursionError
            deep_extra = '{"a":' * 10000 + '1' + '}' * 10000

            # 构造升级路径（wecom:prof:R:9:10 -> wecom:R:9:svr:9001）与重复自愈路径（wecom:prof:R:9:20 + wecom:R:9:svr:9002）
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (10, "9001", "R:9", "2001", 1700000500, 4, "MOCK_DEEP_REC", ""),
            )
            dcon.commit()
            dcon.close()

            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (20, "9002", "R:9", "2001", 1700000510, 4, "MOCK_DEEP_REC", ""),
            )
            pcon.commit()
            pcon.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_ok, ok_db) as b_seed:
                for uid, ts in (
                    ("wecom:prof:R:9:10", 1700000500),
                    ("wecom:prof:R:9:20", 1700000510),
                    ("wecom:R:9:svr:9002", 1700000510),
                ):
                    b_seed.cur.execute(
                        "INSERT INTO messages(uid, talker, talker_name, sender, sender_name,"
                        " is_self, ts, local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                        " VALUES(?,?,?,?,?,0,?,4,'record','[聊天记录] 深层测试','','','','','test',?)",
                        (uid, "R:9", "R:9", "2001", "2001", ts, deep_extra),
                    )
                    b_seed.cur.execute(
                        "INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)",
                        ("[聊天记录] 深层测试", "R:9", uid),
                    )
                b_seed.con.commit()

            real_parse = wecom_builder.wecom_parser.parse_message

            def _fake_parse(ct, content, extra=None):
                if content == "MOCK_DEEP_REC":
                    return {
                        "kind": "record",
                        "text": "[聊天记录] 深层测试",
                        "url": "",
                        "title": "深层测试",
                        "quoted": "",
                        "media_items": [],
                        "record": {"title": "深层测试", "items": [{"kind": "text", "text": "ok"}]},
                    }
                return real_parse(ct, content, extra)

            with mock.patch.object(wecom_builder.wecom_parser, "parse_message", side_effect=_fake_parse):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_ok, ok_db) as b_run:
                    st = b_run.run()
            self.assertGreaterEqual(st["upgraded"], 1)

            acon = sqlite3.connect(ok_db)
            uids = sorted(r[0] for r in acon.execute("SELECT uid FROM messages").fetchall())
            acon.close()
            self.assertIn("wecom:R:9:svr:9001", uids)
            self.assertIn("wecom:R:9:svr:9002", uids)
            self.assertNotIn("wecom:prof:R:9:10", uids)
            self.assertNotIn("wecom:prof:R:9:20", uids)

    def test_i70_dynamic_subpath_kind_hint_cache_mapping_url_file_db_and_strict_type_hd(self):
        """Issue #70 验收 2-5：扩展目录动态 kind_hint、URL/file.db 映射、视频零拿封面充数与图片 _HD 原图优先。"""
        with tempfile.TemporaryDirectory() as tmp:
            container = os.path.join(tmp, "container")
            vid = "1688857000000001"
            pid = "ABCD" * 8
            data_root = os.path.join(container, "Library", "Application Support", "WXWork", "Data", vid)
            prof_dir = os.path.join(container, "Documents", "Profiles", pid)
            dec_dir = os.path.join(tmp, "dec")
            dec_data_dir = os.path.join(dec_dir, "data")
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(data_root, "CacheMapping"), exist_ok=True)
            os.makedirs(dec_data_dir, exist_ok=True)

            acc = WeComAccount(
                vid=vid,
                container=container,
                data_root=data_root,
                profile_id=pid,
                profile_dir=prof_dir,
            )

            # ---- 验收 2：Caches/ 任意未预列名子目录 + WXWork/Data/<vid>/Cache/Video 与 Cache/普通文件 ----
            custom_video_dir = os.path.join(prof_dir, "Caches", "UnlistedVideoBucket", "b" * 32, "nested")
            os.makedirs(custom_video_dir, exist_ok=True)
            custom_mp4_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42" + b"V" * 5000
            custom_mp4 = os.path.join(custom_video_dir, "0")
            Path(custom_mp4).write_bytes(custom_mp4_bytes)

            cache_vid_dir = os.path.join(data_root, "Cache", "Video", "2024-05")
            os.makedirs(cache_vid_dir, exist_ok=True)
            cache_vid_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42" + b"C" * 5200
            cache_vid = os.path.join(cache_vid_dir, "demo_clip.mp4")
            Path(cache_vid).write_bytes(cache_vid_bytes)

            cache_pdf_dir = os.path.join(data_root, "Cache", "2024-05")
            os.makedirs(cache_pdf_dir, exist_ok=True)
            cache_pdf_bytes = b"%PDF-1.7\n" + b"P" * 5300
            cache_pdf = os.path.join(cache_pdf_dir, "spec_report.pdf")
            Path(cache_pdf).write_bytes(cache_pdf_bytes)

            # ---- 验收 3：CacheMapping URL 键（含 MD5(url) 命名缓存）+ decrypted/data/file.db 映射与越界/软链拦截 ----
            url_direct = "https://imunion.weixin.qq.com/cgi-bin/tpdownloadmedia?authkey=AAA&fileid=F100"
            url_md5_only = "https://imunion.weixin.qq.com/cgi-bin/tpdownloadmedia?authkey=BBB&fileid=F200"
            url_md5_hex = hashlib.md5(url_md5_only.encode("utf-8")).hexdigest()

            url_img_dir = os.path.join(prof_dir, "Caches", "Images", "2024-05")
            os.makedirs(url_img_dir, exist_ok=True)
            url_direct_fp = os.path.join(url_img_dir, "from_cm_url.jpg")
            Path(url_direct_fp).write_bytes(b"\xff\xd8\xff\xe0" + b"U1" * 100)

            url_md5_fp = os.path.join(url_img_dir, url_md5_hex + ".jpg")
            Path(url_md5_fp).write_bytes(b"\xff\xd8\xff\xe0" + b"U2" * 100)

            file_db_target_dir = os.path.join(prof_dir, "Files", "2024-05")
            os.makedirs(file_db_target_dir, exist_ok=True)
            file_db_target = os.path.join(file_db_target_dir, "contract.pdf")
            Path(file_db_target).write_bytes(b"%PDF-1.4\n" + b"F" * 300)

            # 越界文件与软链靶标
            outside_file = os.path.join(tmp, "outside_secret.pdf")
            Path(outside_file).write_bytes(b"%PDF-1.4\nSECRET")
            sym_in_files = os.path.join(file_db_target_dir, "sym_secret.pdf")
            os.symlink(outside_file, sym_in_files)

            cm_db = os.path.join(acc.cache_mapping_dir, "url_map.db")
            ccon = sqlite3.connect(cm_db)
            ccon.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            ccon.execute("INSERT INTO mapping VALUES(?, ?, ?)", (url_direct, url_direct_fp, ""))
            ccon.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("blocked_cm_out", outside_file, ""))
            ccon.execute("INSERT INTO mapping VALUES(?, ?, ?)", ("blocked_cm_sym", sym_in_files, ""))
            ccon.commit()
            ccon.close()

            fdb_path = os.path.join(dec_data_dir, "file.db")
            fcon = sqlite3.connect(fdb_path)
            fcon.execute(
                "CREATE TABLE file_info("
                "id INTEGER PRIMARY KEY, file_id TEXT, server_id TEXT, msg_id TEXT,"
                " download_url TEXT, local_path TEXT, file_md5 TEXT)"
            )
            fcon.execute("CREATE VIRTUAL TABLE file_fts USING fts5(local_path, file_id)")
            file_db_url = "https://imunion.weixin.qq.com/cgi-bin/tpdownloadmedia?authkey=CCC&fileid=F300"
            file_db_hash = "c" * 32
            fcon.execute(
                "INSERT INTO file_info VALUES(?, ?, ?, ?, ?, ?, ?)",
                (1, "wxfile_id_778899", "99887766", "55443322", file_db_url, file_db_target, file_db_hash),
            )
            fcon.execute(
                "INSERT INTO file_info VALUES(?, ?, ?, ?, ?, ?, ?)",
                (2, "blocked_fdb_out", "111111", "222222", "", outside_file, "d" * 32),
            )
            fcon.execute(
                "INSERT INTO file_info VALUES(?, ?, ?, ?, ?, ?, ?)",
                (3, "blocked_fdb_sym", "333333", "444444", "", sym_in_files, "e" * 32),
            )
            fcon.commit()
            fcon.close()

            # ---- 验收 4：视频绝不返回首帧缩略图/JPEG 封面；有真 mp4 时稳定返回 mp4 ----
            v_only_thumb_hash = "1" * 32
            v_thumb_dir = os.path.join(prof_dir, "Caches", "Video_Thumbnail", v_only_thumb_hash)
            os.makedirs(v_thumb_dir, exist_ok=True)
            v_thumb_bytes = b"\xff\xd8\xff\xe0" + b"T" * 6000
            v_thumb_md5 = hashlib.md5(v_thumb_bytes).hexdigest()
            v_thumb_fp = os.path.join(v_thumb_dir, v_thumb_md5 + ".jpg")
            Path(v_thumb_fp).write_bytes(v_thumb_bytes)

            v_both_hash = "2" * 32
            v_both_thumb_dir = os.path.join(prof_dir, "Caches", "Video_Thumbnail", v_both_hash)
            v_both_real_dir = os.path.join(prof_dir, "Caches", "Videos", v_both_hash)
            os.makedirs(v_both_thumb_dir, exist_ok=True)
            os.makedirs(v_both_real_dir, exist_ok=True)
            v_both_jpg = os.path.join(v_both_thumb_dir, "0.jpg")
            Path(v_both_jpg).write_bytes(b"\xff\xd8\xff\xe0" + b"J" * 4000)
            v_both_mp4 = os.path.join(v_both_real_dir, "clip.mp4")
            Path(v_both_mp4).write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42" + b"M" * 8000)

            # ---- 验收 5：图片 _HD 原图优先，不被缩略图/中图精确 size 降级 ----
            hd_hash = "3" * 32
            img_mid_dir = os.path.join(prof_dir, "Caches", "Images", hd_hash)
            img_hd_dir = os.path.join(prof_dir, "Caches", "Images", hd_hash + "_HD")
            os.makedirs(img_mid_dir, exist_ok=True)
            os.makedirs(img_hd_dir, exist_ok=True)
            mid_bytes = b"\xff\xd8\xff\xe0" + b"S" * 1500
            hd_bytes = b"\xff\xd8\xff\xe0" + b"H" * 12000
            mid_fp = os.path.join(img_mid_dir, "0")
            hd_fp = os.path.join(img_hd_dir, "0")
            Path(mid_fp).write_bytes(mid_bytes)
            Path(hd_fp).write_bytes(hd_bytes)

            idx = wecom_media.WeComMediaIndex(acc, decrypted_dir=dec_dir)

            # 验收 2 断言
            self.assertEqual(idx.resolve(hashes=["b" * 32], kind="video"), custom_mp4)
            self.assertEqual(idx.resolve(size=len(cache_vid_bytes), name="demo_clip.mp4", kind="video"), cache_vid)
            self.assertEqual(idx.resolve(size=len(cache_vid_bytes), kind="video"), cache_vid)
            self.assertEqual(idx.resolve(size=len(cache_pdf_bytes), name="spec_report.pdf", kind="file"), cache_pdf)
            self.assertEqual(idx.resolve(size=len(cache_pdf_bytes), kind="file"), cache_pdf)

            # 验收 3 断言
            self.assertEqual(idx.resolve(kind="image", lookup_keys=[url_direct]), url_direct_fp)
            self.assertEqual(idx.resolve(kind="image", lookup_keys=[url_md5_only]), url_md5_fp)
            self.assertEqual(idx.resolve(kind="file", lookup_keys=["wxfile_id_778899"]), file_db_target)
            self.assertEqual(idx.resolve(kind="file", lookup_keys=["99887766"]), file_db_target)
            self.assertEqual(idx.resolve(kind="file", lookup_keys=["55443322"]), file_db_target)
            self.assertEqual(idx.resolve(kind="file", lookup_keys=[file_db_url]), file_db_target)
            self.assertEqual(idx.resolve(hashes=[file_db_hash], kind="file"), file_db_target)
            for blocked_k in ("blocked_cm_out", "blocked_cm_sym", "blocked_fdb_out", "blocked_fdb_sym"):
                self.assertIsNone(idx.resolve(lookup_keys=[blocked_k]))
            for blocked_h in ("d" * 32, "e" * 32):
                self.assertIsNone(idx.resolve(hashes=[blocked_h]))

            # 验收 4 断言：视频仅有缩略图/JPEG 封面（即使 size+MD5 或 by_hash 完全命中）严格返回 None
            self.assertIsNone(idx.resolve(size=len(v_thumb_bytes), hashes=[v_thumb_md5], kind="video"))
            self.assertIsNone(idx.resolve(hashes=[v_only_thumb_hash], kind="video"))
            self.assertEqual(idx.resolve(hashes=[v_both_hash], kind="video"), v_both_mp4)

            # 验收 5 断言：图片同哈希同时存在精确 size 中图与更大 _HD 原图时稳定返回 _HD 原图
            self.assertEqual(idx.resolve(size=len(mid_bytes), hashes=[hd_hash], kind="image"), hd_fp)

            # 额外安全断言：file.db 自身为软链时严格拒绝加载
            sym_dec = os.path.join(tmp, "dec_sym")
            os.makedirs(os.path.join(sym_dec, "data"), exist_ok=True)
            os.symlink(fdb_path, os.path.join(sym_dec, "data", "file.db"))
            idx_sym = wecom_media.WeComMediaIndex(acc, decrypted_dir=sym_dec)
            self.assertIsNone(idx_sym.resolve(kind="file", lookup_keys=["wxfile_id_778899"]))

    def test_i71_imunion_lookup_record_hd_upgrade_video_heal_and_voice_transcript(self):
        """Issue #71 验收 1-4：imunion 剥离+lookup_keys、合并转发/_HD 自愈、视频首帧纠偏、语音口径与转文字。"""
        from wxarchive import viewer as viewer_mod

        def _enc_varint(v: int) -> bytes:
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    break
            return bytes(out)

        def _pb_varint(fno: int, val: int) -> bytes:
            return _enc_varint((fno << 3) | 0) + _enc_varint(val)

        def _pb_bytes(fno: int, data: bytes) -> bytes:
            return _enc_varint((fno << 3) | 2) + _enc_varint(len(data)) + data

        def _pb_str(fno: int, text: str) -> bytes:
            return _pb_bytes(fno, text.encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _prof_sess = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 1) 验收 1：imunion 长链经 CacheMapping / MD5(url) 命中图片，同时顶层与子项 url 均剥离为空
            imunion_url1 = "https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia?param=v1_direct_img"
            imunion_url2 = "https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia?param=v1_fwd_img"
            img1_bytes = b"\xff\xd8\xff\xe0" + b"A" * 2000
            img1_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2024-01")
            os.makedirs(img1_dir, exist_ok=True)
            img1_fp = os.path.join(img1_dir, "mapped_img1.jpg")
            Path(img1_fp).write_bytes(img1_bytes)

            cm_dir = os.path.join(dec_dir, "cache_mapping")
            os.makedirs(cm_dir, exist_ok=True)
            cm_con = sqlite3.connect(os.path.join(cm_dir, "cm.db"))
            cm_con.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            cm_con.execute("INSERT INTO mapping VALUES(?, ?, ?)", (imunion_url1, img1_fp, ""))
            cm_con.commit()
            cm_con.close()

            # 普通图片消息带 imunion URL
            img1_pb = _pb_str(2, "pic1.jpg") + _pb_varint(4, len(img1_bytes)) + _pb_str(3, imunion_url1)

            # 多层合并转发子图带 imunion URL（首轮未缓存，次轮新增 _HD）
            fwd_img_pb = _pb_bytes(50, _pb_str(3, imunion_url2))
            sub1 = _pb_varint(2, 1700001000) + _pb_varint(5, 14) + _pb_str(11, "外部伙伴") + _pb_bytes(15, fwd_img_pb)
            sub2 = _pb_varint(2, 1700001010) + _pb_varint(5, 0) + _pb_str(11, "我") + _pb_bytes(101, _pb_bytes(1, _pb_bytes(2, _pb_str(1, "转发正文"))))
            fwd_blob = _pb_bytes(1, sub1) + _pb_bytes(1, sub2) + _pb_str(2, "互通转发")

            # 2) 验收 2：低清缩略图后续升级 _HD 原图
            up_hash = "aa" * 16
            low_bytes = b"\x89PNG\r\n\x1a\n" + b"L" * 1200
            low_dir = os.path.join(acc.profile_dir, "Caches", "Images", up_hash)
            os.makedirs(low_dir, exist_ok=True)
            Path(os.path.join(low_dir, "thumb.png")).write_bytes(low_bytes)
            up_img_pb = _pb_str(10, up_hash) + _pb_varint(4, len(low_bytes))

            # 3) 验收 3：视频消息（首轮无真视频，稍后人为注入首帧封面污染，再测纠偏与升级）
            vid_hash = "bb" * 16
            vid_pb = _pb_str(2, "clip.mp4") + _pb_varint(4, 15) + _pb_str(10, vid_hash)

            # 4) 验收 4：语音消息（一条 .silk 不可播 + voice_records.db 转文字；一条 .m4a 可播 + extra_content 转文字）
            silk_hash = "cc" * 16
            silk_bytes = b"\x02#!SILK_V3" + b"S" * 120
            voice_dir = os.path.join(acc.profile_dir, "Caches", "Voices", "2024-01")
            os.makedirs(voice_dir, exist_ok=True)
            Path(os.path.join(voice_dir, silk_hash + ".silk")).write_bytes(silk_bytes)
            voice_silk_pb = _pb_str(10, silk_hash) + _pb_varint(4, len(silk_bytes))

            m4a_hash = "dd" * 16
            m4a_bytes = b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom" + b"M" * 200
            Path(os.path.join(voice_dir, m4a_hash + ".m4a")).write_bytes(m4a_bytes)
            voice_m4a_pb = _pb_str(10, m4a_hash) + _pb_varint(4, len(m4a_bytes))
            voice_m4a_extra = json.dumps({"voice_text": "来自extra_content的语音转文字"})

            # XML <img/> 与 raw_extra 携带媒体信息
            xml_img_hash = "ee" * 16
            xml_img_bytes = b"\xff\xd8\xff\xe0" + b"X" * 500
            Path(os.path.join(img1_dir, xml_img_hash + ".jpg")).write_bytes(xml_img_bytes)
            xml_img_str = f'<msg><img hdmd5="{xml_img_hash}" length="{len(xml_img_bytes)}"/></msg>'

            dcon = self._create_msg_table(data_msg)
            rows = [
                (1, "7101", "R:I71", "2001", 1700001001, 14, img1_pb, ""),
                (2, "7102", "R:I71", "2001", 1700001002, 4, fwd_blob, ""),
                (3, "7103", "R:I71", "2001", 1700001003, 14, up_img_pb, ""),
                (4, "7104", "R:I71", "2001", 1700001004, 23, vid_pb, ""),
                (5, "7105", "R:I71", "2001", 1700001005, 16, voice_silk_pb, ""),
                (6, "7106", "R:I71", "2001", 1700001006, 16, voice_m4a_pb, voice_m4a_extra),
                (7, "7107", "R:I71", "2001", 1700001007, 14, xml_img_str, ""),
            ]
            dcon.executemany("INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)", rows)
            dcon.commit()
            dcon.close()

            # 首轮运行
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b1:
                st1 = b1.run()
            self.assertEqual(st1["new"], 7)

            acon = sqlite3.connect(archive_db)
            m_rows = {
                r[0]: r[1:]
                for r in acon.execute(
                    "SELECT uid, kind, text, url, media_path, media_kind, extra FROM messages"
                ).fetchall()
            }
            media_rows = {r[0]: r[1:] for r in acon.execute("SELECT uid, kind, out, status FROM media").fetchall()}

            # 验收 1 首轮校验：imunion url 已剥离，CacheMapping 命中落盘，XML <img/> 命中落盘
            self.assertEqual(m_rows["wecom:R:I71:svr:7101"][2], "")
            self.assertTrue(m_rows["wecom:R:I71:svr:7101"][3].endswith(".jpg"))
            self.assertTrue(m_rows["wecom:R:I71:svr:7107"][3].endswith(".jpg"))

            # 验收 4 首轮校验：.silk 语音不落盘、无 media_kind、无 media missing；.m4a 落盘且有 extra_content 转文字
            self.assertEqual(m_rows["wecom:R:I71:svr:7105"][3], "")
            self.assertEqual(m_rows["wecom:R:I71:svr:7105"][4], "")
            self.assertNotIn("wecom:R:I71:svr:7105", media_rows)
            self.assertTrue(m_rows["wecom:R:I71:svr:7106"][3].endswith(".m4a"))
            self.assertEqual(media_rows["wecom:R:I71:svr:7106"][2], "ok")
            self.assertIn("来自extra_content的语音转文字", m_rows["wecom:R:I71:svr:7106"][1])

            # 人为构造旧版存量脏数据：
            # a) 7102 record 残留 imunion url
            rec_dirty = json.loads(m_rows["wecom:R:I71:svr:7102"][5])
            rec_dirty["items"][0]["url"] = imunion_url2
            acon.execute(
                "UPDATE messages SET extra=? WHERE uid='wecom:R:I71:svr:7102'",
                (json.dumps(rec_dirty, ensure_ascii=False),),
            )
            # b) 7104 video 误指向首帧封面 .jpg
            dirty_cover_rel = "media/dirty_video_cover.jpg"
            dirty_cover_abs = os.path.join(out_dir, dirty_cover_rel)
            Path(dirty_cover_abs).write_bytes(b"\xff\xd8\xff\xe0" + b"C" * 300)
            acon.execute(
                "UPDATE messages SET media_path=?, media_kind='video' WHERE uid='wecom:R:I71:svr:7104'",
                (dirty_cover_rel,),
            )
            acon.execute(
                "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                " VALUES('wecom:R:I71:svr:7104','wecom:R:I71:svr:7104','video','dirty_video_cover.jpg','',?,304,'ok')",
                (dirty_cover_rel,),
            )
            # c) 7105 voice 误写旧 .silk 附件与 missing/ok 脏状态
            dirty_silk_rel = "media/dirty_voice.silk"
            dirty_silk_abs = os.path.join(out_dir, dirty_silk_rel)
            Path(dirty_silk_abs).write_bytes(silk_bytes)
            acon.execute(
                "UPDATE messages SET media_path=?, media_kind='voice' WHERE uid='wecom:R:I71:svr:7105'",
                (dirty_silk_rel,),
            )
            acon.execute(
                "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                " VALUES('wecom:R:I71:svr:7105','wecom:R:I71:svr:7105','voice','dirty_voice.silk','',?,130,'ok')",
                (dirty_silk_rel,),
            )
            acon.commit()
            acon.close()

            old_low_rel = m_rows["wecom:R:I71:svr:7103"][3]
            old_low_abs = os.path.join(out_dir, old_low_rel)
            self.assertTrue(os.path.isfile(old_low_abs))

            # 次轮前：新增转发子图 _HD（经 MD5(imunion_url2) 命中）、新增普通图片 _HD（JPEG 更大原图）、新增 voice_records.db 转文字
            url2_md5 = hashlib.md5(imunion_url2.encode("utf-8")).hexdigest()
            fwd_hd_dir = os.path.join(acc.profile_dir, "Caches", "Images", url2_md5 + "_HD")
            os.makedirs(fwd_hd_dir, exist_ok=True)
            Path(os.path.join(fwd_hd_dir, "0")).write_bytes(b"\xff\xd8\xff\xe0" + b"H" * 8000)

            up_hd_dir = os.path.join(acc.profile_dir, "Caches", "Images", up_hash + "_HD")
            os.makedirs(up_hd_dir, exist_ok=True)
            hd_jpg_bytes = b"\xff\xd8\xff\xe0" + b"H" * 9000
            Path(os.path.join(up_hd_dir, "orig.jpg")).write_bytes(hd_jpg_bytes)

            vr_dir = os.path.join(dec_dir, "profile", "VOICE_RECORDS")
            os.makedirs(vr_dir, exist_ok=True)
            vcon = sqlite3.connect(os.path.join(vr_dir, "voice_records.db"))
            vcon.execute("CREATE TABLE voice_trans(server_id TEXT, trans_text TEXT)")
            vcon.execute("INSERT INTO voice_trans VALUES(?, ?)", ("7105", "这是来自语音库的增量转写正文"))
            vcon.commit()
            vcon.close()

            # 次轮同步（此时仍无真视频缓存）
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b2:
                st2 = b2.run()
            self.assertEqual(st2["new"], 0)

            acon = sqlite3.connect(archive_db)
            total_cnt = acon.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            self.assertEqual(total_cnt, 7)  # 零重复消息

            # 验收 2：转发子图回填 + imunion 清洗；普通图片升级为 _HD .jpg 且孤儿旧 .png 已被清理
            rec_healed = json.loads(
                acon.execute("SELECT extra FROM messages WHERE uid='wecom:R:I71:svr:7102'").fetchone()[0]
            )
            self.assertEqual(rec_healed["items"][0]["url"], "")
            self.assertTrue(rec_healed["items"][0].get("media_path", "").endswith(".jpg"))

            new_hd_rel = acon.execute("SELECT media_path FROM messages WHERE uid='wecom:R:I71:svr:7103'").fetchone()[0]
            self.assertTrue(new_hd_rel.endswith(".jpg"))
            self.assertEqual(os.path.getsize(os.path.join(out_dir, new_hd_rel)), len(hd_jpg_bytes))
            self.assertFalse(os.path.exists(old_low_abs))

            # 验收 3①：无真视频缓存时，首帧封面污染被清空、恢复 missing 且删除孤儿首帧图
            v_mp, v_mk = acon.execute(
                "SELECT media_path, media_kind FROM messages WHERE uid='wecom:R:I71:svr:7104'"
            ).fetchone()
            v_st, v_out = acon.execute("SELECT status, out FROM media WHERE uid='wecom:R:I71:svr:7104'").fetchone()
            self.assertEqual((v_mp, v_mk, v_st, v_out), ("", "video", "missing", ""))
            self.assertFalse(os.path.exists(dirty_cover_abs))

            # 验收 4：.silk 脏状态清理 + 孤儿 .silk 删除 + voice_records.db 增量转文字写入 messages.text 与 msg_fts
            s_text, s_mp, s_mk = acon.execute(
                "SELECT text, media_path, media_kind FROM messages WHERE uid='wecom:R:I71:svr:7105'"
            ).fetchone()
            self.assertEqual((s_mp, s_mk), ("", ""))
            self.assertIn("这是来自语音库的增量转写正文", s_text)
            self.assertIsNone(acon.execute("SELECT 1 FROM media WHERE uid='wecom:R:I71:svr:7105'").fetchone())
            self.assertFalse(os.path.exists(dirty_silk_abs))
            fts_hit = acon.execute(
                "SELECT uid FROM msg_fts WHERE msg_fts MATCH '\"增量转写正文\"'"
            ).fetchall()
            self.assertEqual([r[0] for r in fts_hit], ["wecom:R:I71:svr:7105"])
            acon.close()

            # 第三轮：新增真 .mp4 视频缓存，验证自动升级为真视频，并用 viewer.build 验证输出
            vid_dir = os.path.join(acc.profile_dir, "Caches", "Videos", vid_hash)
            os.makedirs(vid_dir, exist_ok=True)
            real_mp4_bytes = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41" + b"V" * 4096
            Path(os.path.join(vid_dir, "clip.mp4")).write_bytes(real_mp4_bytes)

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b3:
                st3 = b3.run()
            self.assertEqual(st3["new"], 0)

            acon = sqlite3.connect(archive_db)
            v_mp3, v_mk3 = acon.execute(
                "SELECT media_path, media_kind FROM messages WHERE uid='wecom:R:I71:svr:7104'"
            ).fetchone()
            v_st3 = acon.execute("SELECT status FROM media WHERE uid='wecom:R:I71:svr:7104'").fetchone()[0]
            acon.close()
            self.assertTrue(v_mp3.endswith(".mp4"))
            self.assertEqual((v_mk3, v_st3), ("video", "ok"))

            # viewer.build 验证：不含 imunion 长链、不含 .silk、视频为 .mp4、音频为 .m4a、语音无 media_kind
            html_out = os.path.join(out_dir, "index.html")
            viewer_mod.build(archive_db, html_out)
            html_text = Path(html_out).read_text(encoding="utf-8")
            self.assertNotIn("imunion.weixin.qq.com", html_text)
            self.assertNotIn(".silk", html_text)
            self.assertIn("<video src=", html_text)
            self.assertIn("<audio src=", html_text)
            self.assertIn(v_mp3, html_text)
            self.assertIn(m_rows["wecom:R:I71:svr:7106"][3], html_text)

    def test_i71_voice_records_rejects_intermediate_dir_symlink_escape(self):
        """BLOCKER-01 回归：voice_records.db 任一中间目录为外部软链时必须拒绝读取。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            archive_db = os.path.join(out_dir, "archive.db")

            # 外部目标目录及其 voice_records.db
            outside_vr = os.path.join(tmp, "outside_vr")
            os.makedirs(outside_vr, exist_ok=True)
            ext_db = os.path.join(outside_vr, "voice_records.db")
            vcon = sqlite3.connect(ext_db)
            vcon.execute("CREATE TABLE voice_trans(server_id TEXT, trans_text TEXT)")
            vcon.execute("INSERT INTO voice_trans VALUES(?, ?)", ("8101", "外部敏感转文字"))
            vcon.commit()
            vcon.close()

            # 场景 A：decrypted/profile/VOICE_RECORDS 为指向外部的目录软链
            dec_a = os.path.join(tmp, "dec_a")
            os.makedirs(os.path.join(dec_a, "profile"), exist_ok=True)
            os.symlink(outside_vr, os.path.join(dec_a, "profile", "VOICE_RECORDS"))
            with wecom_builder.WeComBuilder(acc, dec_a, out_dir, archive_db) as ba:
                ba.load_voice_records()
                self.assertEqual(ba._voice_transcripts, {})

            # 场景 B：decrypted/profile 本身为指向外部的目录软链
            outside_prof = os.path.join(tmp, "outside_prof")
            os.makedirs(os.path.join(outside_prof, "VOICE_RECORDS"), exist_ok=True)
            ext_db_b = os.path.join(outside_prof, "VOICE_RECORDS", "voice_records.db")
            vcon = sqlite3.connect(ext_db_b)
            vcon.execute("CREATE TABLE voice_trans(server_id TEXT, trans_text TEXT)")
            vcon.execute("INSERT INTO voice_trans VALUES(?, ?)", ("8102", "外部目录转文字"))
            vcon.commit()
            vcon.close()

            dec_b = os.path.join(tmp, "dec_b")
            os.makedirs(dec_b, exist_ok=True)
            os.symlink(outside_prof, os.path.join(dec_b, "profile"))
            with wecom_builder.WeComBuilder(acc, dec_b, out_dir, archive_db) as bb:
                bb.load_voice_records()
                self.assertEqual(bb._voice_transcripts, {})

    def test_i71_voice_heal_migrates_prof_dedup_budget_without_duplicate(self):
        """SHOULD_FIX-01 回归：存量语音增量补全转文字后迁移指纹预算，prof 无 svrid 副本不重复入库。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            voice_md5 = "dd" * 16
            voice_pb = bytes([(10 << 3) | 2, len(voice_md5)]) + voice_md5.encode("utf-8")
            # 首轮：主库入库一条尚无转文字的语音消息
            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (101, "9101", "R:VHEAL", "2001", 1700002000, 16, voice_pb, ""),
            )
            dcon.commit()
            dcon.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b1:
                st1 = b1.run()
            self.assertEqual(st1["new"], 1)

            acon = sqlite3.connect(archive_db)
            row1 = acon.execute("SELECT uid, text FROM messages").fetchall()
            acon.close()
            self.assertEqual(row1, [("wecom:R:VHEAL:svr:9101", "[语音]")])

            # 次轮：新增 voice_records.db（按 voice_md5 命中转文字）+ prof/Info.db 无 svrid 副本
            vr_dir = os.path.join(dec_dir, "profile", "VOICE_RECORDS")
            os.makedirs(vr_dir, exist_ok=True)
            vcon = sqlite3.connect(os.path.join(vr_dir, "voice_records.db"))
            vcon.execute("CREATE TABLE voice_trans(file_md5 TEXT, trans_text TEXT)")
            vcon.execute("INSERT INTO voice_trans VALUES(?, ?)", (voice_md5, "跨库去重增量转写正文"))
            vcon.commit()
            vcon.close()

            pcon = self._create_msg_table(prof_msg)
            pcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (501, "", "R:VHEAL", "2001", 1700002000, 16, voice_pb, ""),
            )
            pcon.commit()
            pcon.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b2:
                st2 = b2.run()
            self.assertEqual(st2["new"], 0)

            acon = sqlite3.connect(archive_db)
            rows2 = acon.execute("SELECT uid, text FROM messages").fetchall()
            fts_hit = acon.execute(
                "SELECT uid FROM msg_fts WHERE msg_fts MATCH '\"跨库去重增量转写正文\"'"
            ).fetchall()
            acon.close()
            self.assertEqual(rows2, [("wecom:R:VHEAL:svr:9101", "[语音]\n跨库去重增量转写正文")])
            self.assertEqual([r[0] for r in fts_hit], ["wecom:R:VHEAL:svr:9101"])

    def test_i74_file_table4_metadata_bridge_and_direct_path_resolution(self):
        """Issue #74：file_table4 无路径列元数据桥接（imunion 长链 BLOB/TEXT、306a fileid、info_extension f2+f8、msgid）与共享 Downloads 隔离。"""
        def _enc_varint(v: int) -> bytes:
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    break
            return bytes(out)

        def _pb_bytes(fno: int, data: bytes) -> bytes:
            return _enc_varint((fno << 3) | 2) + _enc_varint(len(data)) + data

        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
            os.makedirs(os.path.join(acc.container, "Downloads"), exist_ok=True)

            # 1) Cache/Image/2026-03/<f2>_283 无后缀 JPEG（经 690+ 字节 imunion BLOB 长链、info_extension f2+f8 与 msgid:1001:0 / msgid:1001 命中）
            cache_img_dir = os.path.join(acc.cache_dir, "Image", "2026-03")
            os.makedirs(cache_img_dir, exist_ok=True)
            img1_cache_hash = "11223344556677889900aabbccddeeff"
            img1_bytes = b"\xff\xd8\xff\xe0" + b"J" * 3200
            img1_md5 = hashlib.md5(img1_bytes).hexdigest()
            img1_fp = os.path.join(cache_img_dir, f"{img1_cache_hash}_283")
            Path(img1_fp).write_bytes(img1_bytes)
            imunion_blob_url = (
                "https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia?param=v1_"
                + ("A" * 640)
            )
            self.assertGreater(len(imunion_blob_url), 690)
            info_ext_1 = _pb_bytes(2, img1_cache_hash.encode("ascii")) + _pb_bytes(8, img1_md5.encode("ascii"))

            # 2) Profile/Caches/Images/<hash>_HD 原图（经 690+ 字节 imunion TEXT 长链与 msgid:1002:1 命中，且不注册 msgid:1002）
            img2_hash = "aabbccddeeff00112233445566778899"
            img2_mid_dir = os.path.join(acc.profile_dir, "Caches", "Images", img2_hash)
            img2_hd_dir = os.path.join(acc.profile_dir, "Caches", "Images", img2_hash + "_HD")
            os.makedirs(img2_mid_dir, exist_ok=True)
            os.makedirs(img2_hd_dir, exist_ok=True)
            img2_mid_bytes = b"\xff\xd8\xff\xe0" + b"M" * 1500
            img2_hd_bytes = b"\xff\xd8\xff\xe0" + b"H" * 7000
            Path(os.path.join(img2_mid_dir, "0")).write_bytes(img2_mid_bytes)
            img2_hd_fp = os.path.join(img2_hd_dir, "orig.jpg")
            Path(img2_hd_fp).write_bytes(img2_hd_bytes)
            imunion_text_url = (
                "https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia?param=v1_"
                + ("B" * 650)
            )
            self.assertGreater(len(imunion_text_url), 690)
            info_ext_2 = _pb_bytes(2, img2_hash.encode("ascii"))

            # 3) Profile/Caches/Files/<f2>/spec.pdf（经 214 字节 306a... fileid BLOB 命中）
            pdf_cache_hash = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
            pdf_dir = os.path.join(acc.profile_dir, "Caches", "Files", pdf_cache_hash)
            os.makedirs(pdf_dir, exist_ok=True)
            pdf_bytes = b"%PDF-1.7\n" + b"P" * 4500
            pdf_md5 = hashlib.md5(pdf_bytes).hexdigest()
            pdf_fp = os.path.join(pdf_dir, "spec.pdf")
            Path(pdf_fp).write_bytes(pdf_bytes)
            fileid_306a = "306a020100046330610201000204" + ("9a" * 93)
            self.assertEqual(len(fileid_306a), 214)
            info_ext_3 = _pb_bytes(2, pdf_cache_hash.encode("ascii")) + _pb_bytes(8, pdf_md5.encode("ascii"))

            # 4) 共享 Downloads/ 隔离校验：未校验同名/同哈希文件绝不串号；精确 size + 内容 MD5 才允许命中
            dl_dir = os.path.join(acc.container, "Downloads")
            dl_fake_hash = "deadbeefdeadbeefdeadbeefdeadbeef"
            dl_fake_bytes = b"\xff\xd8\xff\xe0" + b"F" * 5120
            dl_fake_fp = os.path.join(dl_dir, f"{dl_fake_hash}.jpg")
            Path(dl_fake_fp).write_bytes(dl_fake_bytes)

            dl_ok_bytes = b"\xff\xd8\xff\xe0" + b"V" * 5120
            dl_ok_md5 = hashlib.md5(dl_ok_bytes).hexdigest()
            dl_ok_fp = os.path.join(dl_dir, "verified_shared.jpg")
            Path(dl_ok_fp).write_bytes(dl_ok_bytes)

            # 构建真实的 file_table4（18 列，无本地磁盘路径列）
            fdb_path = os.path.join(dec_dir, "data", "file.db")
            con = sqlite3.connect(fdb_path)
            con.execute(
                """CREATE TABLE file_table4 (
                    origin INTEGER, message_id INTEGER, file_index INTEGER,
                    message_type INTEGER, extension_type INTEGER,
                    server_id BLOB, server_type INTEGER,
                    name TEXT, size INTEGER, receive_time INTEGER,
                    sender_id INTEGER, conversation_id INTEGER, collection_id INTEGER,
                    info_extension BLOB, url BLOB, flags INTEGER,
                    md5 BLOB, last_modify_time INTEGER
                )"""
            )
            con.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    1, 1001, 0, 14, 0,
                    b"", 0,
                    "photo_1.jpg", len(img1_bytes), 1700000100,
                    2001, 3001, 0,
                    info_ext_1, imunion_blob_url.encode("utf-8"), 0,
                    img1_md5.encode("ascii"), 1700000100,
                ),
            )
            con.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    1, 1002, 1, 14, 0,
                    b"", 0,
                    "photo_2.jpg", len(img2_mid_bytes), 1700000200,
                    2001, 3001, 0,
                    info_ext_2, imunion_text_url, 0,
                    b"", 1700000200,
                ),
            )
            con.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    1, 1003, 0, 15, 0,
                    fileid_306a.encode("ascii"), 1,
                    "spec.pdf", len(pdf_bytes), 1700000300,
                    2001, 3001, 0,
                    info_ext_3, b"", 0,
                    pdf_md5.encode("ascii"), 1700000300,
                ),
            )
            # 共享 Downloads 伪造串号行：仅含文件名哈希与 size，但真实内容 MD5 不匹配
            con.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    1, 1004, 0, 14, 0,
                    b"shared_fake_key", 1,
                    f"{dl_fake_hash}.jpg", len(dl_fake_bytes), 1700000400,
                    2001, 3001, 0,
                    _pb_bytes(2, dl_fake_hash.encode("ascii")), b"", 0,
                    b"0" * 32, 1700000400,
                ),
            )
            # 共享 Downloads 精确校验行：size + 真实内容 MD5 一致
            con.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    1, 1005, 0, 14, 0,
                    b"shared_ok_key", 1,
                    "verified_shared.jpg", len(dl_ok_bytes), 1700000500,
                    2001, 3001, 0,
                    b"", b"", 0,
                    dl_ok_md5.encode("ascii"), 1700000500,
                ),
            )
            con.commit()
            con.close()

            idx = wecom_media.WeComMediaIndex(acc, decrypted_dir=dec_dir)

            # 1) 690+ 字节 imunion BLOB 长链 + msgid:1001:0 / msgid:1001 命中无后缀 JPEG
            self.assertEqual(idx.resolve(kind="image", lookup_keys=[imunion_blob_url]), img1_fp)
            self.assertEqual(idx.resolve(kind="image", lookup_keys=["msgid:1001:0"]), img1_fp)
            self.assertEqual(idx.resolve(kind="image", lookup_keys=["msgid:1001"]), img1_fp)

            # 2) 690+ 字节 imunion TEXT 长链 + msgid:1002:1 命中 _HD 原图，且不误注册 msgid:1002
            self.assertEqual(idx.resolve(kind="image", lookup_keys=[imunion_text_url]), img2_hd_fp)
            self.assertEqual(idx.resolve(kind="image", lookup_keys=["msgid:1002:1"]), img2_hd_fp)
            self.assertIsNone(idx.resolve(kind="image", lookup_keys=["msgid:1002"]))

            # 3) 214 字节 306a... fileid BLOB 命中 Profile/Caches/Files 原文件
            self.assertEqual(idx.resolve(kind="file", lookup_keys=[fileid_306a]), pdf_fp)

            # 4) 共享 Downloads/ 隔离：未校验串号返回 None；精确 size + 内容 MD5 校验通过才返回
            self.assertIsNone(idx.resolve(kind="image", lookup_keys=["shared_fake_key"]))
            self.assertEqual(idx.resolve(kind="image", lookup_keys=["shared_ok_key"]), dl_ok_fp)

            # 5) lookup_keys 本机路径优先采纳与安全拦截（白名单外/软链/kind 冲突/未校验共享 Downloads 一律拒绝）
            self.assertEqual(idx.resolve(kind="image", lookup_keys=[img1_fp]), img1_fp)
            self.assertIsNone(idx.resolve(kind="video", lookup_keys=[img1_fp]))
            outside_img = os.path.join(tmp, "outside.jpg")
            Path(outside_img).write_bytes(img1_bytes)
            self.assertIsNone(idx.resolve(kind="image", lookup_keys=[outside_img]))
            sym_img = os.path.join(cache_img_dir, "sym_escape.jpg")
            os.symlink(outside_img, sym_img)
            self.assertIsNone(idx.resolve(kind="image", lookup_keys=[sym_img]))
            # 共享 Downloads 直接路径：缺少 size+MD5 校验拒绝，提供精确 size+MD5 通过
            self.assertIsNone(idx.resolve(kind="image", lookup_keys=[dl_ok_fp]))
            self.assertEqual(
                idx.resolve(size=len(dl_ok_bytes), hashes=[dl_ok_md5], kind="image", lookup_keys=[dl_ok_fp]),
                dl_ok_fp,
            )

    def test_issue75_video_f202_msgid_bridge_voice_heal_and_corp_name(self) -> None:
        """Issue #75 端到端回归：f202 白名单/越界校验、file_table4 msgid 桥接与子图自愈、三附加列语音时长/转文字自愈、meta['corp_name'] 落盘。"""
        import base64

        def _enc_varint(v: int) -> bytes:
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    break
            return bytes(out)

        def _pb_varint(fno: int, val: int) -> bytes:
            return _enc_varint((fno << 3) | 0) + _enc_varint(val)

        def _pb_bytes(fno: int, data: bytes) -> bytes:
            return _enc_varint((fno << 3) | 2) + _enc_varint(len(data)) + data

        def _pb_str(fno: int, s: str) -> bytes:
            return _pb_bytes(fno, s.encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            container = os.path.join(tmp, "Library", "Containers", "com.tencent.WeWorkMac", "Data")
            vid = "1688850000007501"
            pid = "1234567890ABCDEF1234567890ABCDEF"
            data_root = os.path.join(container, "Library", "Application Support", "WXWork", "Data", vid)
            profile_dir = os.path.join(container, "Documents", "Profiles", pid)
            cache_img_dir = os.path.join(profile_dir, "Caches", "Images", "2026-12")
            cache_vid_dir = os.path.join(profile_dir, "Caches", "Videos", "2026-12")
            dec_dir = os.path.join(tmp, "decrypted")
            dec_data_dir = os.path.join(dec_dir, "data")
            out_dir = os.path.join(tmp, "out")
            for d in (data_root, cache_img_dir, cache_vid_dir, dec_data_dir, out_dir):
                os.makedirs(d, exist_ok=True)

            # 写入 io_data.json 含 corp_info
            corp_pb = _pb_str(1, "星辰科技有限公司")
            Path(os.path.join(profile_dir, "io_data.json")).write_text(
                json.dumps({"corp_info": base64.b64encode(corp_pb).decode("ascii")}),
                encoding="utf-8",
            )

            # 合成媒体文件
            mp4_allowed_bytes = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2" + b"V" * 6000
            mp4_allowed_fp = os.path.join(cache_vid_dir, "allowed_clip.mp4")
            Path(mp4_allowed_fp).write_bytes(mp4_allowed_bytes)

            mp4_outside_bytes = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2" + b"O" * 6500
            mp4_outside_fp = os.path.join(tmp, "outside_clip.mp4")
            Path(mp4_outside_fp).write_bytes(mp4_outside_bytes)

            img_top_bytes = b"\xff\xd8\xff\xe0" + b"T" * 5000
            img_top_md5 = hashlib.md5(img_top_bytes).hexdigest()
            img_top_fp = os.path.join(cache_img_dir, "top_no_ext")
            Path(img_top_fp).write_bytes(img_top_bytes)

            fwd_img0_bytes = b"\xff\xd8\xff\xe0" + b"0" * 5100
            fwd_img0_md5 = hashlib.md5(fwd_img0_bytes).hexdigest()
            Path(os.path.join(cache_img_dir, "fwd_img0")).write_bytes(fwd_img0_bytes)

            fwd_img1_bytes = b"\xff\xd8\xff\xe0" + b"1" * 5200
            fwd_img1_md5 = hashlib.md5(fwd_img1_bytes).hexdigest()
            Path(os.path.join(cache_img_dir, "fwd_img1")).write_bytes(fwd_img1_bytes)

            # 合成 file.db (file_table4) 桥接顶层图片 (msgid=501, file_index=0) 与合并转发子图 (msgid=502, file_index=0/1)
            file_db = os.path.join(dec_data_dir, "file.db")
            fcon = sqlite3.connect(file_db)
            fcon.execute(
                "CREATE TABLE file_table4 ("
                "message_id INTEGER, file_index INTEGER, name TEXT, size INTEGER, md5 BLOB)"
            )
            fcon.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?)",
                (501, 0, "top_photo.jpg", len(img_top_bytes), img_top_md5.encode("ascii")),
            )
            fcon.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?)",
                (502, 0, "fwd_zero.jpg", len(fwd_img0_bytes), fwd_img0_md5.encode("ascii")),
            )
            fcon.execute(
                "INSERT INTO file_table4 VALUES (?,?,?,?,?)",
                (502, 1, "fwd_one.jpg", len(fwd_img1_bytes), fwd_img1_md5.encode("ascii")),
            )
            fcon.commit()
            fcon.close()

            # 合成 message.db（含三附加列：extra_content、local_extra_content、local_extra_content_translate_info）
            msg_db = os.path.join(dec_data_dir, "message.db")
            mcon = sqlite3.connect(msg_db)
            mcon.execute(
                "CREATE TABLE message_table ("
                "message_id INTEGER, server_id INTEGER, conversation_id TEXT, sender_id TEXT,"
                " send_time INTEGER, content_type INTEGER, content BLOB,"
                " extra_content BLOB, local_extra_content BLOB, local_extra_content_translate_info BLOB)"
            )
            # msg 501: 顶层图片（消息体不含 md5/size，仅靠 file_table4 msgid:501:0 桥接找回）
            img_top_pb = _pb_str(2, "306a_long_img_key_" + ("x" * 600))
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?,?)",
                (501, 9501, "conv_75", "peer_1", 1700001001, 14, img_top_pb, None, None, None),
            )
            # msg 502: 合并转发含 2 张子图，sub0 时间晚于 sub1（排序后位置对调，校验 file_index 不串图）
            sub0 = (
                _pb_varint(2, 1700001020)
                + _pb_varint(5, 14)
                + _pb_str(11, "甲")
                + _pb_bytes(15, _pb_str(2, "306a_fwd_sub0_" + ("a" * 550)))
            )
            sub1 = (
                _pb_varint(2, 1700001010)
                + _pb_varint(5, 14)
                + _pb_str(11, "乙")
                + _pb_bytes(15, _pb_str(2, "306a_fwd_sub1_" + ("b" * 550)))
            )
            fwd_blob = _pb_bytes(1, sub0) + _pb_bytes(1, sub1) + _pb_str(2, "转发图片组")
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?,?)",
                (502, 9502, "conv_75", "peer_1", 1700001002, 4, fwd_blob, None, None, None),
            )
            # msg 503: 真实 ct=23 视频（f202 指向合法容器白名单路径）
            vid_ok_pb = (
                _pb_str(1, "/video_allowed.mp4")
                + _pb_varint(4, 10)
                + _pb_varint(5, 720)
                + _pb_varint(6, 1280)
                + _pb_str(202, mp4_allowed_fp)
            )
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?,?)",
                (503, 9503, "conv_75", "peer_1", 1700001003, 23, vid_ok_pb, None, None, None),
            )
            # msg 504: 真实 ct=23 视频（f202 指向白名单外越界路径，必须拒绝）
            vid_bad_pb = (
                _pb_str(1, "/video_outside.mp4")
                + _pb_varint(4, 10)
                + _pb_str(202, mp4_outside_fp)
            )
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?,?)",
                (504, 9504, "conv_75", "peer_1", 1700001004, 23, vid_bad_pb, None, None, None),
            )
            # msg 505: 语音 ct=16（f7=8 秒，转文字在第三列 local_extra_content_translate_info）
            voice_pb = _pb_varint(7, 8) + _pb_str(10, "f" * 32)
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    505, 9505, "conv_75", "peer_1", 1700001005, 16, voice_pb,
                    b"", None, _pb_str(1, "请把合同发到邮箱"),
                ),
            )
            mcon.commit()
            mcon.close()

            acc = WeComAccount(
                vid=vid,
                container=container,
                data_root=data_root,
                profile_id=pid,
                profile_dir=profile_dir,
            )
            archive_db = os.path.join(out_dir, "archive.db")

            # 预先写入存量脏/缺记录，验证原地自愈闭环
            from wxarchive import archive as archive_mod

            pre_con = sqlite3.connect(archive_db)
            pre_con.executescript(archive_mod.SCHEMA)
            # 1) 存量普通图片缺失 media_path
            pre_con.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "wecom:conv_75:svr:9501", "conv_75", "conv_75", "peer_1", "peer_1", 0, 1700001001,
                    14, "image", "[图片]", "", "", "", "image", "data:message_table", "",
                ),
            )
            # 2) 存量合并转发子图均缺 media_path
            pre_rec = {
                "title": "转发图片组",
                "items": [
                    {"sender": "乙", "time": "", "kind": "image", "title": "", "text": "[图片]", "url": ""},
                    {"sender": "甲", "time": "", "kind": "image", "title": "", "text": "[图片]", "url": ""},
                ],
            }
            pre_con.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "wecom:conv_75:svr:9502", "conv_75", "conv_75", "peer_1", "peer_1", 0, 1700001002,
                    4, "record", "[聊天记录] 转发图片组", "", "", "", "", "data:message_table",
                    json.dumps(pre_rec, ensure_ascii=False),
                ),
            )
            # 3) 存量无时长 [语音]
            pre_con.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "wecom:conv_75:svr:9505", "conv_75", "conv_75", "peer_1", "peer_1", 0, 1700001005,
                    16, "voice", "[语音]", "", "", "", "", "data:message_table", "",
                ),
            )
            for rid, uid_s, txt_s in pre_con.execute("SELECT rowid, uid, text FROM messages"):
                pre_con.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
                    (rid, txt_s, "conv_75", uid_s),
                )
            pre_con.commit()
            pre_con.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b:
                b.run()

            vcon = sqlite3.connect(archive_db)
            try:
                rows = {
                    r[0]: r[1:]
                    for r in vcon.execute("SELECT uid, kind, text, media_path, extra FROM messages")
                }
                # 顶层图片自愈回填成功
                img_mp = rows["wecom:conv_75:svr:9501"][2]
                self.assertTrue(img_mp.startswith("media/"))
                self.assertEqual(
                    hashlib.md5(Path(os.path.join(out_dir, img_mp)).read_bytes()).hexdigest(),
                    img_top_md5,
                )

                # 合并转发子图按 file_index 精准自愈不串图（items[0] 是 sub1 -> fwd_img1, items[1] 是 sub0 -> fwd_img0）
                healed_rec = json.loads(rows["wecom:conv_75:svr:9502"][3])
                mp_first = healed_rec["items"][0]["media_path"]
                mp_second = healed_rec["items"][1]["media_path"]
                self.assertEqual(
                    hashlib.md5(Path(os.path.join(out_dir, mp_first)).read_bytes()).hexdigest(),
                    fwd_img1_md5,
                )
                self.assertEqual(
                    hashlib.md5(Path(os.path.join(out_dir, mp_second)).read_bytes()).hexdigest(),
                    fwd_img0_md5,
                )

                # f202 白名单视频直取成功；越界路径被拒绝
                vid_ok_mp = rows["wecom:conv_75:svr:9503"][2]
                self.assertTrue(vid_ok_mp.startswith("media/") and vid_ok_mp.endswith(".mp4"))
                self.assertEqual(
                    Path(os.path.join(out_dir, vid_ok_mp)).read_bytes(),
                    mp4_allowed_bytes,
                )
                self.assertEqual(rows["wecom:conv_75:svr:9504"][2], "")

                # 存量无时长 [语音] 自愈升级为 [语音 8″] + 转文字，且 FTS5 可检索
                self.assertEqual(rows["wecom:conv_75:svr:9505"][1], "[语音 8″]\n请把合同发到邮箱")
                fts_hits = vcon.execute(
                    "SELECT uid FROM msg_fts WHERE msg_fts MATCH '合同发'"
                ).fetchall()
                self.assertEqual([r[0] for r in fts_hits], ["wecom:conv_75:svr:9505"])

                # meta['corp_name'] 写入来自 account.corp_name()
                meta = dict(vcon.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta.get("corp_name"), "星辰科技有限公司")
            finally:
                vcon.close()

            # 重跑一次且 io_data.json 缺失时，保留存量 meta['corp_name']，语音不重复拼接
            os.unlink(os.path.join(profile_dir, "io_data.json"))
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b2:
                b2.run()
            vcon2 = sqlite3.connect(archive_db)
            try:
                meta2 = dict(vcon2.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta2.get("corp_name"), "星辰科技有限公司")
                vtxt = vcon2.execute(
                    "SELECT text FROM messages WHERE uid='wecom:conv_75:svr:9505'"
                ).fetchone()[0]
                self.assertEqual(vtxt, "[语音 8″]\n请把合同发到邮箱")
            finally:
                vcon2.close()

            # 兜底测试：无 corp_name() 方法的测试桩对象，从 decrypted/data/user.db 的 corp 业务表提取企业名
            user_db = os.path.join(dec_data_dir, "user.db")
            ucon = sqlite3.connect(user_db)
            ucon.execute("CREATE TABLE corp_info_table (corp_id INTEGER, corp_name TEXT)")
            ucon.execute("INSERT INTO corp_info_table VALUES (1970324999, '银河数据有限公司')")
            ucon.commit()
            ucon.close()

            class _StubAccount:
                def __init__(self, real_acc):
                    self.vid = real_acc.vid
                    self.profile_id = real_acc.profile_id
                    self.container = real_acc.container
                    self.data_root = real_acc.data_root
                    self.profile_dir = real_acc.profile_dir
                    self.cache_dir = real_acc.cache_dir
                    self.emotion_dir = real_acc.emotion_dir

                def is_me(self, s):
                    return str(s) == self.vid

                def conv_name_hints(self):
                    return {}

                def media_roots(self):
                    return []

                def cache_mapping_dbs(self):
                    return []

            archive_db_stub = os.path.join(out_dir, "archive_stub.db")
            with wecom_builder.WeComBuilder(_StubAccount(acc), dec_dir, out_dir, archive_db_stub) as b3:
                b3.run()
            vcon3 = sqlite3.connect(archive_db_stub)
            try:
                meta3 = dict(vcon3.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta3.get("corp_name"), "银河数据有限公司")
            finally:
                vcon3.close()

    def test_i80_company_db_corp_name_fallback(self):
        """Issue #80：无 Profile 时优先从 decrypted/data/company.db 提取企业名（Protobuf BLOB/Base64/多行账号关联/文本列/外部表隔离/软链安全）。"""
        import base64

        def _varint(v: int) -> bytes:
            out = bytearray()
            while v >= 0x80:
                out.append((v & 0x7F) | 0x80)
                v >>= 7
            out.append(v)
            return bytes(out)

        def _pb_bytes(fno: int, b: bytes) -> bytes:
            return _varint((fno << 3) | 2) + _varint(len(b)) + b

        def _pb_varint(fno: int, v: int) -> bytes:
            return _varint((fno << 3) | 0) + _varint(v)

        with tempfile.TemporaryDirectory() as tmp:
            vid = "1688858000000080"
            data_root = os.path.join(tmp, "WXWork", "Data", vid)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            # 无 Profile 目录场景
            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=data_root,
                profile_id="",
                profile_dir="",
            )
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "8001", "R:80", "2001", 1700000800, 2, "测试消息", ""),
            )
            dcon.commit()
            dcon.close()

            # 同时放置空 user.db（模拟真实 virtual_corp_remark_name_v2 为 0 行）
            dec_data_dir = os.path.join(dec_dir, "data")
            user_db = os.path.join(dec_data_dir, "user.db")
            ucon = sqlite3.connect(user_db)
            ucon.execute("CREATE TABLE virtual_corp_remark_name_v2 (corp_id INTEGER, remark_name TEXT)")
            ucon.commit()
            ucon.close()

            # 1) company.db 含 self_corp_list_table(corpany_id, self_corp_info) 原始 Protobuf BLOB（带超大字段）
            #    以及 external_company_table_v2（外部公司不得干扰）
            comp_db = os.path.join(dec_data_dir, "company.db")
            ccon = sqlite3.connect(comp_db)
            ccon.execute("CREATE TABLE self_corp_list_table (corpany_id INTEGER, self_corp_info BLOB)")
            ccon.execute("CREATE TABLE external_company_table_v2 (corp_id INTEGER, name TEXT, short_name TEXT)")
            ccon.execute("INSERT INTO external_company_table_v2 VALUES (999999, '外部客户集团', '外部客户')")
            raw_pb = _pb_bytes(1, "苍穹科技有限公司".encode("utf-8")) + _pb_bytes(10, b"\xaa" * 50_000)
            ccon.execute("INSERT INTO self_corp_list_table VALUES (?, ?)", (1970324980, raw_pb))
            ccon.commit()
            ccon.close()

            archive_db1 = os.path.join(out_dir, "archive_1.db")
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db1) as b1:
                b1.run()
            vcon1 = sqlite3.connect(archive_db1)
            try:
                meta1 = dict(vcon1.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta1.get("corp_name"), "苍穹科技有限公司")
            finally:
                vcon1.close()

            # 2) 多行 self_corp_list_table（Base64 文本负载）：按账号 vid 精准匹配对应企业，不串号
            ccon = sqlite3.connect(comp_db)
            ccon.execute("DELETE FROM self_corp_list_table")
            pb_other = _pb_bytes(1, "别家企业".encode("utf-8")) + _pb_varint(5, 1688859999999999)
            pb_mine = _pb_bytes(1, "星河创新中心".encode("utf-8")) + _pb_varint(5, int(vid))
            ccon.execute(
                "INSERT INTO self_corp_list_table VALUES (?, ?)",
                (1970324981, base64.b64encode(pb_other).decode("ascii")),
            )
            ccon.execute(
                "INSERT INTO self_corp_list_table VALUES (?, ?)",
                (1970324982, base64.b64encode(pb_mine).decode("ascii")),
            )
            ccon.commit()
            ccon.close()

            archive_db2 = os.path.join(out_dir, "archive_2.db")
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db2) as b2:
                b2.run()
            vcon2 = sqlite3.connect(archive_db2)
            try:
                meta2 = dict(vcon2.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta2.get("corp_name"), "星河创新中心")
            finally:
                vcon2.close()

            # 3) 仅含文本列 short_name / name 的 self_corp_info_table 兼容，且仅有 external_company_table_v2 时不误取外部公司
            ccon = sqlite3.connect(comp_db)
            ccon.execute("DROP TABLE self_corp_list_table")
            ccon.execute("CREATE TABLE self_corp_profile (corp_id INTEGER, short_name TEXT, name TEXT)")
            ccon.execute("INSERT INTO self_corp_profile VALUES (1970324983, '明月科技', '明月科技有限公司')")
            ccon.commit()
            ccon.close()

            archive_db3 = os.path.join(out_dir, "archive_3.db")
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db3) as b3:
                b3.run()
            vcon3 = sqlite3.connect(archive_db3)
            try:
                meta3 = dict(vcon3.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta3.get("corp_name"), "明月科技")
            finally:
                vcon3.close()

            # 4) 仅剩 external_company_table_v2 时不误取外部公司；软链 company.db 拒绝并安全回退 user.db
            ccon = sqlite3.connect(comp_db)
            ccon.execute("DROP TABLE self_corp_profile")
            ccon.commit()
            ccon.close()

            archive_db4 = os.path.join(out_dir, "archive_4.db")
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db4) as b4:
                b4.run()
            vcon4 = sqlite3.connect(archive_db4)
            try:
                meta4 = dict(vcon4.execute("SELECT k, v FROM meta"))
                self.assertNotIn("corp_name", meta4)
            finally:
                vcon4.close()

            # 软链 company.db 指向外部合法库应被拒绝，并回退读取 user.db
            ext_comp = os.path.join(tmp, "outside_company.db")
            os.replace(comp_db, ext_comp)
            os.symlink(ext_comp, comp_db)
            ucon = sqlite3.connect(user_db)
            ucon.execute("CREATE TABLE corp_info_table (corp_id INTEGER, corp_name TEXT)")
            ucon.execute("INSERT INTO corp_info_table VALUES (1970324984, '兜底企业')")
            ucon.commit()
            ucon.close()

            archive_db5 = os.path.join(out_dir, "archive_5.db")
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db5) as b5:
                b5.run()
            vcon5 = sqlite3.connect(archive_db5)
            try:
                meta5 = dict(vcon5.execute("SELECT k, v FROM meta"))
                self.assertEqual(meta5.get("corp_name"), "兜底企业")
            finally:
                vcon5.close()

    def test_i81_voice_records_decrypt_multiformat_and_cross_db_heal(self):
        """Issue #81：extra_keys 解密 voice_records.db + 多格式语音转文字提取 + 无 svrid Info.db 跨库原地自愈。"""
        def _varint(v: int) -> bytes:
            out = bytearray()
            while v >= 0x80:
                out.append((v & 0x7F) | 0x80)
                v >>= 7
            out.append(v)
            return bytes(out)

        def _pb_bytes(fno: int, b: bytes) -> bytes:
            return _varint((fno << 3) | 2) + _varint(len(b)) + b

        def _pb_str(fno: int, s: str) -> bytes:
            return _pb_bytes(fno, s.encode("utf-8"))

        def _pb_varint(fno: int, v: int) -> bytes:
            return _varint((fno << 3) | 0) + _varint(v)

        with tempfile.TemporaryDirectory() as tmp:
            vid = "1688858100000081"
            pid = "C" * 32
            container = os.path.join(tmp, "container")
            data_root = os.path.join(container, "Library", "Application Support", "WXWork", "Data", vid)
            profile_dir = os.path.join(container, "Documents", "Profiles", pid)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "VOICE_RECORDS"), exist_ok=True)

            acc = WeComAccount(
                vid=vid,
                container=container,
                data_root=data_root,
                profile_id=pid,
                profile_dir=profile_dir,
            )

            # 1) 构造 3 把独立密钥的加密库并验证 missing_profile_db_labels 与 decrypt_account 凭 extra_keys 解开 voice_records.db
            k_db = bytes.fromhex("10" * 16)
            k_prof = bytes.fromhex("20" * 16)
            k_voice = bytes.fromhex("30" * 16)

            plain_msg_src = os.path.join(tmp, "plain_msg_src.db")
            con = sqlite3.connect(plain_msg_src)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            con.commit()
            con.close()
            _encrypt_plain_db(plain_msg_src, acc.message_db, k_db)
            _encrypt_plain_db(plain_msg_src, acc.profile_info_db, k_prof)

            # 构造真实多格式 voice_records.db，并加密到 acc.profile_voice_db
            plain_vr_src = os.path.join(tmp, "plain_vr_src.db")
            vr_con = sqlite3.connect(plain_vr_src)
            vr_con.execute("PRAGMA page_size=4096")
            # 表 1: (id BLOB, data BLOB) — id 为 30680201... fileid BLOB，data 为含非 UTF-8 字节的 Protobuf（验证无损读取）
            fileid_blob_key = b"30680201000461305f020100020400001234"
            pb_trans_1 = (
                _pb_bytes(1, b"\x80\xfe\xff\x90\x01\x02")
                + _pb_str(2, "2026_12_18_19_00_00_001.silk")
                + _pb_str(3, "明天下午两点在三楼会议室评审")
            )
            vr_con.execute("CREATE TABLE vr_blob_kv (id BLOB, data BLOB)")
            vr_con.execute("INSERT INTO vr_blob_kv VALUES (?, ?)", (fileid_blob_key, pb_trans_1))

            # 表 2: (key TEXT, pb_content TEXT) — TEXT 亲和列存原始二进制 Protobuf，key 为 .silk 词干
            silk_stem = "2026_12_18_19_32_50_581"
            pb_trans_2 = _pb_bytes(1, b"\xff\xfe\x80\x81") + _pb_str(4, "合同附件我已经同步到群文件了")
            vr_con.execute("CREATE TABLE vr_silk_kv (key TEXT, pb_content TEXT)")
            vr_con.execute("INSERT INTO vr_silk_kv VALUES (?, ?)", (silk_stem, pb_trans_2))

            # 表 3: (cache_key TEXT, value TEXT) — 64 位 hex（对应 extra_content 32B 二进制键）+ JSON 格式转文字
            bin32_key = bytes.fromhex("ab" * 32)
            vr_con.execute("CREATE TABLE vr_json_kv (cache_key TEXT, value TEXT)")
            vr_con.execute(
                "INSERT INTO vr_json_kv VALUES (?, ?)",
                (bin32_key.hex(), json.dumps({"code": 0, "trans_text": "这个方案今晚下班前发我"}, ensure_ascii=False)),
            )

            # 表 4: (client_id TEXT, info TEXT) — 十六进制包裹的 XML 转文字
            xml_payload = "<msg><voicetrans>收到马上安排部署</voicetrans></msg>".encode("utf-8").hex()
            vr_con.execute("CREATE TABLE vr_client_kv (client_id TEXT, info TEXT)")
            vr_con.execute("INSERT INTO vr_client_kv VALUES (?, ?)", ("cli_voice_8104", xml_payload))
            vr_con.commit()
            vr_con.close()
            _encrypt_plain_db(plain_vr_src, acc.profile_voice_db, k_voice)

            rec_missing = {"db_key": k_db.hex(), "profile_key": k_prof.hex()}
            self.assertEqual(
                wecom_crypto.missing_profile_db_labels(acc, rec_missing),
                ["VOICE_RECORDS/voice_records.db"],
            )

            rec_full = {"db_key": k_db.hex(), "profile_key": k_prof.hex(), "extra_keys": [k_voice.hex()]}
            self.assertEqual(wecom_crypto.missing_profile_db_labels(acc, rec_full), [])

            dec_dir = os.path.join(tmp, "dec")
            ok_cnt, failed = wecom_crypto.decrypt_account(acc, dec_dir, rec_full, verbose=False)
            self.assertEqual(failed, [])
            self.assertEqual(ok_cnt, 3)
            self.assertTrue(os.path.isfile(os.path.join(dec_dir, "profile", "VOICE_RECORDS", "voice_records.db")))

            # 2) 用合成主库 message.db + Info.db（含非消息语音辅助表 & 无 svrid 带转文字语音行）验证全链路提取与存量自愈
            data_msg = os.path.join(dec_dir, "data", "message.db")
            prof_msg = os.path.join(dec_dir, "profile", "Messages1", "Info.db")
            os.unlink(data_msg)
            os.unlink(prof_msg)

            mcon = sqlite3.connect(data_msg)
            mcon.execute(
                "CREATE TABLE message_table ("
                "message_id INTEGER, server_id INTEGER, client_id TEXT, conversation_id TEXT, sender_id TEXT,"
                " send_time INTEGER, content_type INTEGER, content BLOB, extra_content BLOB)"
            )
            # msg 1: 关联 vr_blob_kv (30680201... fileid BLOB) — 存量已有 [语音 6″]，验证原地自愈
            v1_pb = _pb_varint(7, 6) + _pb_str(3, fileid_blob_key.decode("ascii"))
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?)",
                (8101, 98101, "", "conv_81", "peer_81", 1700008101, 16, v1_pb, None),
            )
            # msg 2: 关联 vr_silk_kv (.silk 词干关联)
            v2_pb = _pb_varint(7, 12) + _pb_str(2, silk_stem + ".silk") + _pb_varint(4, 2048)
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?)",
                (8102, 98102, "", "conv_81", "peer_81", 1700008102, 16, v2_pb, None),
            )
            # msg 3: 关联 vr_json_kv (extra_content 内 32B 二进制键 -> 64 位 hex)
            v3_pb = _pb_varint(7, 9) + _pb_str(10, "e" * 32)
            v3_extra = _pb_bytes(5, bin32_key)
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?)",
                (8103, 98103, "", "conv_81", "peer_81", 1700008103, 16, v3_pb, v3_extra),
            )
            # msg 4: 关联 vr_client_kv (client_id)
            v4_pb = _pb_varint(7, 5)
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?)",
                (8104, 98104, "cli_voice_8104", "conv_81", "peer_81", 1700008104, 16, v4_pb, None),
            )
            # msg 5: 关联 Info.db 非消息辅助表 voice_asr_cache (主键 id 整数，无其他键列)
            v5_pb = _pb_varint(7, 4)
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?)",
                (8105, 98105, "", "conv_81", "peer_81", 1700008105, 16, v5_pb, None),
            )
            # msg 6: 主库无转文字语音，由 Info.db 无 svrid 语音行跨库原地合并自愈，不产生重复 wecom:prof:* 行
            v6_pb = _pb_varint(7, 15)
            mcon.execute(
                "INSERT INTO message_table VALUES (?,?,?,?,?,?,?,?,?)",
                (8106, 98106, "", "conv_81", "peer_81", 1700008106, 16, v6_pb, None),
            )
            mcon.commit()
            mcon.close()

            pcon = sqlite3.connect(prof_msg)
            pcon.execute(
                "CREATE TABLE MESSAGE ("
                "id INTEGER, conversation_id TEXT, sender_id TEXT,"
                " send_time INTEGER, content_type INTEGER, content BLOB, extra_content BLOB)"
            )
            # 无 svrid 的 Info.db 语音行，携带转文字正文，与主库 msg 6 同 (talker, sender_id, ts, 'voice')
            p6_pb = _pb_varint(7, 15) + _pb_str(12, "请确认一下最终报价单")
            pcon.execute(
                "INSERT INTO MESSAGE VALUES (?,?,?,?,?,?,?)",
                (7001, "conv_81", "peer_81", 1700008106, 16, p6_pb, None),
            )
            # Info.db 非消息辅助表 voice_asr_cache
            pcon.execute("CREATE TABLE voice_asr_cache (id INTEGER, data TEXT)")
            pcon.execute("INSERT INTO voice_asr_cache VALUES (?, ?)", (98105, "好的我五分钟后回电"))
            pcon.commit()
            pcon.close()

            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            archive_db = os.path.join(out_dir, "archive.db")

            # 预置存量 [语音 6″]（msg 1）验证原地自愈
            from wxarchive import archive as archive_mod

            pre = sqlite3.connect(archive_db)
            pre.executescript(archive_mod.SCHEMA)
            pre.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "wecom:conv_81:svr:98101", "conv_81", "conv_81", "peer_81", "peer_81", 0, 1700008101,
                    16, "voice", "[语音 6″]", "", "", "", "", "data:message_table", "",
                ),
            )
            rid = pre.execute("SELECT rowid FROM messages WHERE uid='wecom:conv_81:svr:98101'").fetchone()[0]
            pre.execute(
                "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
                (rid, "[语音 6″]", "conv_81", "wecom:conv_81:svr:98101"),
            )
            pre.commit()
            pre.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b:
                b.run()

            vcon = sqlite3.connect(archive_db)
            try:
                rows = dict(vcon.execute("SELECT uid, text FROM messages").fetchall())
                self.assertEqual(rows["wecom:conv_81:svr:98101"], "[语音 6″]\n明天下午两点在三楼会议室评审")
                self.assertEqual(rows["wecom:conv_81:svr:98102"], "[语音 12″]\n合同附件我已经同步到群文件了")
                self.assertEqual(rows["wecom:conv_81:svr:98103"], "[语音 9″]\n这个方案今晚下班前发我")
                self.assertEqual(rows["wecom:conv_81:svr:98104"], "[语音 5″]\n收到马上安排部署")
                self.assertEqual(rows["wecom:conv_81:svr:98105"], "[语音 4″]\n好的我五分钟后回电")
                self.assertEqual(rows["wecom:conv_81:svr:98106"], "[语音 15″]\n请确认一下最终报价单")

                # 无重复 wecom:prof:* 行
                prof_uids = [u for u in rows if u.startswith("wecom:prof:")]
                self.assertEqual(prof_uids, [])
                self.assertEqual(len(rows), 6)

                # FTS5 同步更新，存量自愈与跨库合并正文均可检索
                hits_1 = [r[0] for r in vcon.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '三楼会议室'")]
                self.assertEqual(hits_1, ["wecom:conv_81:svr:98101"])
                hits_6 = [r[0] for r in vcon.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '最终报价单'")]
                self.assertEqual(hits_6, ["wecom:conv_81:svr:98106"])
            finally:
                vcon.close()

    def test_i85_legacy_misclassified_audio_file_and_record_heal(self):
        """Issue #85：存量误标为 voice 的 .mp3（已落盘/未缓存）与合并转发子项原地纠偏为 file 并刷新 FTS。"""
        from wxarchive import archive as archive_mod

        def _varint(v: int) -> bytes:
            out = bytearray()
            while v >= 0x80:
                out.append((v & 0x7F) | 0x80)
                v >>= 7
            out.append(v)
            return bytes(out)

        def _pb_bytes(fno: int, b: bytes) -> bytes:
            return _varint((fno << 3) | 2) + _varint(len(b)) + b

        def _pb_str(fno: int, s: str) -> bytes:
            return _pb_bytes(fno, s.encode("utf-8"))

        def _pb_varint(fno: int, v: int) -> bytes:
            return _varint((fno << 3) | 0) + _varint(v)

        def _media_pb(name: str, size: int, md5_hex: str) -> bytes:
            return _pb_str(2, name) + _pb_varint(4, size) + _pb_str(10, md5_hex)

        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(os.path.join(out_dir, "media"), exist_ok=True)
            data_msg, _, _ = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 准备已安全落盘的存量音频文件
            cached_rel = "media/demo_cached.mp3"
            rec_rel = "media/rec_bgm.mp3"
            Path(os.path.join(out_dir, cached_rel)).write_bytes(b"ID3" + b"\x00" * 128)
            Path(os.path.join(out_dir, rec_rel)).write_bytes(b"ID3" + b"\x01" * 128)

            # 构造源库 data/message.db：ctype=102 两个 .mp3 + ctype=4 合并转发内 sub_ct=15 .mp3
            pb_cached = _media_pb("demo.mp3", 131, "a" * 32)
            pb_missing = _media_pb("missing.mp3", 4096, "b" * 32)
            sub_audio = (
                _pb_varint(2, 1700008503)
                + _pb_varint(5, 15)
                + _pb_str(11, "甲")
                + _pb_bytes(15, _media_pb("bgm.mp3", 131, "c" * 32))
            )
            sub_txt = (
                _pb_varint(2, 1700008504)
                + _pb_varint(5, 0)
                + _pb_str(11, "乙")
                + _pb_bytes(101, _pb_bytes(1, _pb_bytes(2, _pb_str(1, "请试听"))))
            )
            pb_record = _pb_bytes(1, sub_audio) + _pb_bytes(1, sub_txt) + _pb_str(2, "音频资料")

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "8501", "R:85", "2001", 1700008501, 102, pb_cached, ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "8502", "R:85", "2001", 1700008502, 102, pb_missing, ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "8503", "R:85", "2001", 1700008505, 4, pb_record, ""),
            )
            dcon.commit()
            dcon.close()

            # 预置旧版误标存量 archive.db
            uid_cached = "wecom:R:85:svr:8501"
            uid_missing = "wecom:R:85:svr:8502"
            uid_record = "wecom:R:85:svr:8503"
            old_rec_json = json.dumps({
                "title": "音频资料",
                "items": [
                    {
                        "sender": "甲",
                        "time": "2023-11-15 00:35:03",
                        "kind": "voice",
                        "title": "bgm.mp3",
                        "text": "[语音] bgm.mp3",
                        "url": "",
                        "media_path": rec_rel,
                    },
                    {
                        "sender": "乙",
                        "time": "2023-11-15 00:35:04",
                        "kind": "text",
                        "title": "",
                        "text": "请试听",
                        "url": "",
                    },
                ],
            }, ensure_ascii=False)
            pre = sqlite3.connect(archive_db)
            pre.executescript(archive_mod.SCHEMA)
            pre.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    uid_cached, "R:85", "R:85", "2001", "2001", 0, 1700008501,
                    102, "voice", "[语音] demo.mp3", "", "", cached_rel, "voice", "data:message_table", "",
                ),
            )
            pre.execute(
                "INSERT INTO media(id, uid, kind, name, src, out, size, status) VALUES(?,?,?,?,?,?,?,?)",
                (uid_cached, uid_cached, "voice", "demo_cached.mp3", "", cached_rel, 131, "ok"),
            )
            pre.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    uid_missing, "R:85", "R:85", "2001", "2001", 0, 1700008502,
                    102, "voice", "[语音] missing.mp3", "", "", "", "", "data:message_table", "",
                ),
            )
            pre.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path, media_kind, src_table, extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    uid_record, "R:85", "R:85", "2001", "2001", 0, 1700008505,
                    4, "record", "[聊天记录] 音频资料\n甲: [语音] bgm.mp3", "", "", "", "",
                    "data:message_table", old_rec_json,
                ),
            )
            for rowid, uid_v, txt_v in pre.execute("SELECT rowid, uid, text FROM messages"):
                pre.execute(
                    "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
                    (rowid, txt_v, "R:85", uid_v),
                )
            pre.commit()
            pre.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b:
                b.run()
                self.assertEqual(b.warnings, [])

            acon = sqlite3.connect(archive_db)
            try:
                r1 = acon.execute(
                    "SELECT kind, text, media_path, media_kind FROM messages WHERE uid=?",
                    (uid_cached,),
                ).fetchone()
                self.assertEqual(r1, ("file", "[文件] demo.mp3", cached_rel, "file"))
                self.assertTrue(os.path.isfile(os.path.join(out_dir, cached_rel)))
                m1 = acon.execute("SELECT kind, out, status FROM media WHERE uid=?", (uid_cached,)).fetchone()
                self.assertEqual(m1, ("file", cached_rel, "ok"))

                r2 = acon.execute(
                    "SELECT kind, text, media_path, media_kind FROM messages WHERE uid=?",
                    (uid_missing,),
                ).fetchone()
                self.assertEqual(r2, ("file", "[文件] missing.mp3", "", "file"))
                m2 = acon.execute("SELECT kind, status FROM media WHERE uid=?", (uid_missing,)).fetchone()
                self.assertEqual(m2, ("file", "missing"))

                r3 = acon.execute(
                    "SELECT kind, text, extra FROM messages WHERE uid=?",
                    (uid_record,),
                ).fetchone()
                self.assertEqual(r3[0], "record")
                self.assertIn("[文件] bgm.mp3", r3[1])
                self.assertNotIn("[语音] bgm.mp3", r3[1])
                rec_obj = json.loads(r3[2])
                self.assertEqual(rec_obj["items"][0]["kind"], "file")
                self.assertEqual(rec_obj["items"][0]["text"], "[文件] bgm.mp3")
                self.assertEqual(rec_obj["items"][0]["media_path"], rec_rel)
                self.assertTrue(os.path.isfile(os.path.join(out_dir, rec_rel)))

                # msg_fts（trigram 需 >=3 字符）同步刷新
                fts_file_hits = {
                    r[0] for r in acon.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '\"[文件]\"'")
                }
                self.assertEqual(fts_file_hits, {uid_cached, uid_missing, uid_record})
                fts_voice_hits = [
                    r[0] for r in acon.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '\"[语音]\"'")
                ]
                self.assertEqual(fts_voice_hits, [])
            finally:
                acon.close()

            # 再次重跑保持幂等
            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b2:
                st2 = b2.run()
                self.assertEqual(st2["new"], 0)
                self.assertEqual(b2.warnings, [])

    def test_i85_info_db_f20_f7_voice_transcript_short_conv_bridge_and_icu_vtab(self):
        """Issue #85：Info.db 真实列名 + f20.f7 语音转文字精准回填 + 短号应用会话零分裂 + icu 虚表零告警。"""
        def _varint(v: int) -> bytes:
            out = bytearray()
            while v >= 0x80:
                out.append((v & 0x7F) | 0x80)
                v >>= 7
            out.append(v)
            return bytes(out)

        def _pb_bytes(fno: int, b: bytes) -> bytes:
            return _varint((fno << 3) | 2) + _varint(len(b)) + b

        def _pb_str(fno: int, s: str) -> bytes:
            return _pb_bytes(fno, s.encode("utf-8"))

        def _pb_varint(fno: int, v: int) -> bytes:
            return _varint((fno << 3) | 0) + _varint(v)

        with tempfile.TemporaryDirectory() as tmp:
            vid = "1688858500000085"
            peer_vid = "1688858500000099"
            pid = "D" * 32
            container = os.path.join(tmp, "container")
            data_root = os.path.join(container, "Library", "Application Support", "WXWork", "Data", vid)
            profile_dir = os.path.join(container, "Documents", "Profiles", pid)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)
            acc = WeComAccount(
                vid=vid,
                profile_id=pid,
                container=container,
                data_root=data_root,
                data_dir=os.path.join(data_root, "Data"),
                profile_dir=profile_dir,
                cache_mapping_dir=os.path.join(data_root, "CacheMapping"),
            )

            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, prof_msg, data_sess = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            peer_talker = f"S:{vid}_{peer_vid}"
            # 1) data/session.db
            scon = sqlite3.connect(data_sess)
            scon.execute("CREATE TABLE conversation_table (id TEXT, name TEXT)")
            scon.execute("INSERT INTO conversation_table VALUES (?, ?)", (peer_talker, "王五"))
            scon.execute("INSERT INTO conversation_table VALUES (?, ?)", ("Y:10001", "企业通知"))
            scon.execute("INSERT INTO conversation_table VALUES (?, ?)", ("APPROVAL", "审批"))
            scon.execute("INSERT INTO conversation_table VALUES (?, ?)", ("WORK_JOURNAL", "汇报"))
            scon.commit()
            scon.close()

            # 2) data/message.db（主库：两条语音 + 三条短号应用会话消息）
            dcon = self._create_msg_table(data_msg)
            v1_pb = _pb_varint(7, 7) + _pb_str(10, "1" * 32)
            v1_main_extra = _pb_str(1002, "主库高字段路由") + _pb_varint(3045, 1)
            v2_pb = _pb_varint(7, 5) + _pb_str(10, "2" * 32)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "95001", peer_talker, peer_vid, 1700009501, 16, v1_pb, v1_main_extra),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "95002", peer_talker, peer_vid, 1700009502, 16, v2_pb, b""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "95003", "Y:10001", "10001", 1700009503, 2, "放假通知", ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (4, "95004", "APPROVAL", "20002", 1700009504, 2, "请假审批通过", ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (5, "95005", "WORK_JOURNAL", "30003", 1700009505, 2, "周报已提交", ""),
            )
            dcon.commit()
            dcon.close()

            # 3) profile/Messages1/Info.db（真实列名 + fts3(TOKENIZE icu) 虚表与影子表 + 短号 CONVERSATION）
            pcon = sqlite3.connect(prof_msg)
            pcon.execute("CREATE TABLE CONVERSATION (LID INTEGER, RID INTEGER, name TEXT)")
            pcon.execute("INSERT INTO CONVERSATION VALUES (?, ?, ?)", (10, int(peer_vid), "王五"))
            pcon.execute("INSERT INTO CONVERSATION VALUES (?, ?, ?)", (11, 10001, ""))
            pcon.execute("INSERT INTO CONVERSATION VALUES (?, ?, ?)", (12, 20002, "审批"))
            pcon.execute("INSERT INTO CONVERSATION VALUES (?, ?, ?)", (13, 30003, ""))

            pcon.execute(
                "CREATE TABLE MESSAGE ("
                "LID INTEGER, RID INTEGER, message_type INTEGER, conv_id INTEGER, seq INTEGER,"
                " sender_id INTEGER, content_type INTEGER, send_time INTEGER, url TEXT, content BLOB,"
                " isread INTEGER, flag INTEGER, extras BLOB, devinfo BLOB, refer BLOB, extracontent BLOB, fw_id INTEGER)"
            )
            f20_ok = _pb_str(1, "1234567890123456") + _pb_varint(2, 1700009501) + _pb_str(7, "方案已确认请按计划推进")
            extras_with_trans = (
                _pb_varint(3, int(peer_vid))
                + _pb_str(4, "王五")
                + _pb_varint(57, 1)
                + _pb_bytes(20, f20_ok)
            )
            extras_no_trans = _pb_varint(3, int(peer_vid)) + _pb_str(4, "王五") + _pb_varint(57, 1)
            pcon.execute(
                "INSERT INTO MESSAGE VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (501, 95001, 0, 10, 1, int(peer_vid), 16, 1700009501, "", v1_pb, 1, 0, extras_with_trans, b"", b"", b"", 0),
            )
            pcon.execute(
                "INSERT INTO MESSAGE VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (502, 95002, 0, 10, 2, int(peer_vid), 16, 1700009502, "", v2_pb, 1, 0, extras_no_trans, b"", b"", b"", 0),
            )
            pcon.execute(
                "INSERT INTO MESSAGE VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (503, 95003, 0, 11, 3, 10001, 2, 1700009503, "", "放假通知".encode("utf-8"), 1, 0, b"", b"", b"", b"", 0),
            )
            pcon.execute(
                "INSERT INTO MESSAGE VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (504, 95004, 0, 12, 4, 20002, 2, 1700009504, "", "请假审批通过".encode("utf-8"), 1, 0, b"", b"", b"", b"", 0),
            )
            pcon.execute(
                "INSERT INTO MESSAGE VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (505, 95005, 0, 13, 5, 30003, 2, 1700009505, "", "周报已提交".encode("utf-8"), 1, 0, b"", b"", b"", b"", 0),
            )
            # 注入真实企微风格的 fts3(TOKENIZE icu) 虚表与影子表，验证 _tables 完整过滤零告警
            pcon.execute("CREATE TABLE FTS_MESSAGE_content (docid INTEGER PRIMARY KEY, c0content)")
            pcon.execute("PRAGMA writable_schema=ON")
            pcon.execute(
                "INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql)"
                " VALUES('table', 'FTS_MESSAGE', 'FTS_MESSAGE', 0,"
                " 'CREATE VIRTUAL TABLE FTS_MESSAGE USING fts3(content, TOKENIZE icu)')"
            )
            pcon.execute("PRAGMA writable_schema=OFF")
            pcon.commit()
            pcon.close()

            with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db) as b:
                b.run()
                self.assertEqual(b.warnings, [])
                # 短号严禁污染全局 num_to_talker
                for short_id in ("10", "11", "12", "13", "10001", "20002", "30003"):
                    self.assertNotIn(short_id, b.num_to_talker)

            acon = sqlite3.connect(archive_db)
            try:
                rows = dict(acon.execute("SELECT uid, text FROM messages").fetchall())
                self.assertEqual(len(rows), 5)
                self.assertEqual(
                    rows[f"wecom:{peer_talker}:svr:95001"],
                    "[语音 7″]\n方案已确认请按计划推进",
                )
                self.assertNotIn("王五", rows[f"wecom:{peer_talker}:svr:95001"])
                self.assertEqual(rows[f"wecom:{peer_talker}:svr:95002"], "[语音 5″]")
                self.assertNotIn("王五", rows[f"wecom:{peer_talker}:svr:95002"])

                # 短号应用会话零重复分裂
                sessions = {r[0] for r in acon.execute("SELECT talker FROM sessions")}
                self.assertEqual(sessions, {peer_talker, "Y:10001", "APPROVAL", "WORK_JOURNAL"})

                # FTS5 可检索语音转写正文
                hits = [r[0] for r in acon.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '按计划推进'")]
                self.assertEqual(hits, [f"wecom:{peer_talker}:svr:95001"])
            finally:
                acon.close()

    def test_wecom_builder_noop_skip_and_change_detection(self):
        """连续两次无变更 WeComBuilder.run() 返回 changed=False 且不刷新 built_at；新增/自愈/企业名或联系人变更返回 changed=True。"""
        with tempfile.TemporaryDirectory() as tmp:
            acc = self._make_account(tmp)
            dec_dir = os.path.join(tmp, "dec")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            data_msg, _prof_msg, _prof_sess = self._init_dec_dirs(dec_dir)
            archive_db = os.path.join(out_dir, "archive.db")

            # 创建含同优先级多列（name + real_name）的 user.db，验证次轮不误判 changed
            user_db = os.path.join(dec_dir, "data", "user.db")
            ucon = sqlite3.connect(user_db)
            ucon.execute("CREATE TABLE user_table(id TEXT, name TEXT, real_name TEXT)")
            ucon.execute("INSERT INTO user_table VALUES('2001', 'Alice', 'Alice Real')")
            ucon.commit()
            ucon.close()

            # 创建含超限文件与缺失图片的 message.db
            big_bytes = b"%PDF-1.7\n" + b"B" * (2 * 1024 * 1024)
            big_md5 = hashlib.md5(big_bytes).hexdigest()
            big_dir = os.path.join(acc.profile_dir, "Caches", "Files", "2023-11")
            os.makedirs(big_dir, exist_ok=True)
            Path(os.path.join(big_dir, "big.pdf")).write_bytes(big_bytes)

            img_bytes = b"\x89PNG\r\n\x1a\n" + b"I" * 80
            img_md5 = hashlib.md5(img_bytes).hexdigest()

            dcon = self._create_msg_table(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (1, "101", "R:NOOP", "2001", 1700000100, 2, b"hello", ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (2, "102", "R:NOOP", "2001", 1700000110, 14, b"\x00\x01" + img_md5.encode("ascii"), ""),
            )
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (3, "103", "R:NOOP", "2001", 1700000120, 15, f"big.pdf|{len(big_bytes)}|{big_md5}".encode("utf-8"), ""),
            )
            dcon.commit()
            dcon.close()

            # 1) 首轮构建
            with mock.patch.object(acc, "corp_name", return_value="旧企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b1:
                    st1 = b1.run()
            self.assertIs(st1["changed"], True)
            self.assertEqual(st1["new"], 3)

            sentinel_ts = "2020-01-01T00:00:00"
            acon = sqlite3.connect(archive_db)
            acon.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            acon.commit()
            acon.close()

            # 2) 无变更二次构建（含 user_table 同优先级多列 & 超限跳过文件）：changed=False 且 built_at 不变
            before_stat = os.lstat(archive_db)
            with mock.patch.object(acc, "corp_name", return_value="旧企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b2:
                    st2 = b2.run()
            after_stat = os.lstat(archive_db)
            self.assertIs(st2["changed"], False)
            self.assertEqual(st2["new"], 0)
            self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)
            acon = sqlite3.connect(archive_db)
            self.assertEqual(acon.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            acon.close()

            # 3) 企业名变更：changed=True
            with mock.patch.object(acc, "corp_name", return_value="新企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b3:
                    st3 = b3.run()
            self.assertIs(st3["changed"], True)
            acon = sqlite3.connect(archive_db)
            self.assertEqual(acon.execute("SELECT v FROM meta WHERE k='corp_name'").fetchone()[0], "新企业")
            self.assertNotEqual(acon.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            acon.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            acon.commit()
            acon.close()

            # 4) 联系人变更：changed=True
            ucon = sqlite3.connect(user_db)
            ucon.execute("UPDATE user_table SET real_name='Alice Updated' WHERE id='2001'")
            ucon.commit()
            ucon.close()
            with mock.patch.object(acc, "corp_name", return_value="新企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b4:
                    st4 = b4.run()
            self.assertIs(st4["changed"], True)
            acon = sqlite3.connect(archive_db)
            self.assertEqual(acon.execute("SELECT name FROM contacts WHERE username='2001'").fetchone()[0], "Alice Updated")
            acon.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            acon.commit()
            acon.close()

            # 5) 媒体自愈（补入缺失图片）：changed=True
            img_dir = os.path.join(acc.profile_dir, "Caches", "Images", "2023-11")
            os.makedirs(img_dir, exist_ok=True)
            Path(os.path.join(img_dir, img_md5 + ".png")).write_bytes(img_bytes)
            with mock.patch.object(acc, "corp_name", return_value="新企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b5:
                    st5 = b5.run()
            self.assertIs(st5["changed"], True)
            self.assertEqual(st5["media_ok"], 1)
            acon = sqlite3.connect(archive_db)
            self.assertNotEqual(acon.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            acon.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            acon.commit()
            acon.close()

            # 6) 新增消息：changed=True
            dcon = sqlite3.connect(data_msg)
            dcon.execute(
                "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                (4, "104", "R:NOOP", "2001", 1700000130, 2, b"new msg", ""),
            )
            dcon.commit()
            dcon.close()
            with mock.patch.object(acc, "corp_name", return_value="新企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b6:
                    st6 = b6.run()
            self.assertIs(st6["changed"], True)
            self.assertEqual(st6["new"], 1)
            acon = sqlite3.connect(archive_db)
            acon.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            acon.commit()
            acon.close()

            # 7) 再次无变更同步：changed=False
            with mock.patch.object(acc, "corp_name", return_value="新企业"):
                with wecom_builder.WeComBuilder(acc, dec_dir, out_dir, archive_db, max_media_mb=1) as b7:
                    st7 = b7.run()
            self.assertIs(st7["changed"], False)
            acon = sqlite3.connect(archive_db)
            self.assertEqual(acon.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            acon.close()


class WeComCryptoDiagnosticsTest(unittest.TestCase):
    """Issue #89：diagnose_db_file 与 diagnose_profile_dbs 脱敏诊断与失败阶段区分测试。"""

    def test_diagnose_db_file_formats_wal_shm_and_fail_stages_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            secret_text = "CONFIDENTIAL_WECOM_BODY_XYZ"
            plain_db = os.path.join(tmp, "plain.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
            con.execute("INSERT INTO t(id, body) VALUES(1, ?)", (secret_text,))
            con.commit()
            con.close()
            plain_p1 = Path(plain_db).read_bytes()[: wecom_crypto.PAGE_SIZE]

            k_ok = bytes.fromhex("0123456789abcdef0123456789abcdef")
            k_wrong = bytes.fromhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

            # 1) 明文 SQLite + WAL + SHM
            Path(plain_db + "-wal").write_bytes(b"\x00" * 64)
            Path(plain_db + "-shm").write_bytes(b"\x00" * 32)
            d_plain = wecom_crypto.diagnose_db_file(plain_db, [k_ok])
            self.assertEqual(d_plain["format"], "sqlite")
            self.assertEqual(d_plain["page_size"], 4096)
            self.assertTrue(d_plain["has_wal"])
            self.assertEqual(d_plain["wal_size"], 64)
            self.assertTrue(d_plain["has_shm"])
            self.assertTrue(d_plain["matched"])
            self.assertEqual(d_plain["fail_stage"], "")

            # 2) 加密库：无候选 / 首块不匹配 / 整页根页字节校验拒收 / 正常匹配
            enc_ok = os.path.join(tmp, "enc_ok.db")
            Path(enc_ok).write_bytes(wecom_crypto.encrypt_page(k_ok, plain_p1, 1))

            d_nocand = wecom_crypto.diagnose_db_file(enc_ok, [])
            self.assertEqual(d_nocand["format"], "wecom-aes128")
            self.assertEqual(d_nocand["page_size"], 4096)
            self.assertFalse(d_nocand["matched"])
            self.assertEqual(d_nocand["fail_stage"], "no_candidates")

            d_mismatch = wecom_crypto.diagnose_db_file(enc_ok, [k_wrong])
            self.assertFalse(d_mismatch["matched"])
            self.assertEqual(d_mismatch["candidates_tried"], 1)
            self.assertEqual(d_mismatch["first_block_mismatch"], 1)
            self.assertEqual(d_mismatch["full_page_rejected"], 0)
            self.assertEqual(d_mismatch["fail_stage"], "first_block_mismatch")

            d_matched = wecom_crypto.diagnose_db_file(enc_ok, [k_wrong, k_ok])
            self.assertTrue(d_matched["matched"])
            self.assertEqual(d_matched["candidates_tried"], 2)
            self.assertEqual(d_matched["first_block_mismatch"], 1)
            self.assertEqual(d_matched["fail_stage"], "")

            bad_root_p1 = bytearray(plain_p1)
            bad_root_p1[100] = 0x7F
            enc_bad_root = os.path.join(tmp, "enc_bad_root.db")
            Path(enc_bad_root).write_bytes(wecom_crypto.encrypt_page(k_ok, bytes(bad_root_p1), 1))
            d_full_rej = wecom_crypto.diagnose_db_file(enc_bad_root, [k_wrong, k_ok])
            self.assertFalse(d_full_rej["matched"])
            self.assertEqual(d_full_rej["candidates_tried"], 2)
            self.assertEqual(d_full_rej["first_block_mismatch"], 1)
            self.assertEqual(d_full_rej["full_page_rejected"], 1)
            self.assertEqual(d_full_rej["fail_stage"], "full_page_rejected")

            # 3) unknown / too_short / unreadable（缺失与软链）
            unk_db = os.path.join(tmp, "unknown.db")
            Path(unk_db).write_bytes(b"\x55" * 4096)
            d_unk = wecom_crypto.diagnose_db_file(unk_db, [k_ok])
            self.assertEqual(d_unk["format"], "unknown")
            self.assertEqual(d_unk["fail_stage"], "unknown_header")

            short_db = os.path.join(tmp, "short.db")
            Path(short_db).write_bytes(b"\x11" * 128)
            d_short = wecom_crypto.diagnose_db_file(short_db, [k_ok])
            self.assertEqual(d_short["format"], "too_short")
            self.assertEqual(d_short["fail_stage"], "too_short")

            d_missing = wecom_crypto.diagnose_db_file(os.path.join(tmp, "missing.db"), [k_ok])
            self.assertEqual(d_missing["format"], "unreadable")
            self.assertEqual(d_missing["error"], "missing")

            sym_db = os.path.join(tmp, "sym.db")
            os.symlink(enc_ok, sym_db)
            d_sym = wecom_crypto.diagnose_db_file(sym_db, [k_ok])
            self.assertEqual(d_sym["format"], "unreadable")
            self.assertEqual(d_sym["error"], "symlink")

            # 4) diagnose_profile_dbs 汇总并断言零密钥明文与零正文泄露
            vid = "1688850000000091"
            data_root = os.path.join(tmp, "WXWork", "Data", vid)
            profile_dir = os.path.join(tmp, "Documents", "Profiles", "E" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "VOICE_RECORDS"), exist_ok=True)
            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=data_root,
                profile_id="E" * 32,
                profile_dir=profile_dir,
            )
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(k_ok, plain_p1, 1))
            Path(acc.profile_voice_db).write_bytes(wecom_crypto.encrypt_page(k_ok, bytes(bad_root_p1), 1))

            diags = wecom_crypto.diagnose_profile_dbs(
                acc, {"db_key": k_ok.hex(), "extra_keys": [k_wrong.hex()]}, include_data=True
            )
            by_label = {d["label"]: d for d in diags}
            self.assertIn("data/message.db", by_label)
            self.assertIn("VOICE_RECORDS/voice_records.db", by_label)
            self.assertTrue(by_label["data/message.db"]["matched"])
            self.assertEqual(by_label["VOICE_RECORDS/voice_records.db"]["fail_stage"], "full_page_rejected")

            serialized = json.dumps(diags, ensure_ascii=False).lower()
            self.assertNotIn(k_ok.hex(), serialized)
            self.assertNotIn(k_wrong.hex(), serialized)
            self.assertNotIn(secret_text.lower(), serialized)

    def test_wecom_copy_media_clonefile_dedup_prof_record_orphan_and_gc(self):
        import errno

        with tempfile.TemporaryDirectory() as tmp:
            # 1) copy_media_file: clonefile 成功、EXDEV 回退、源端权限不变与硬链接断开
            src_dir = os.path.join(tmp, "src")
            m_dir = os.path.join(tmp, "m_test")
            os.makedirs(src_dir, exist_ok=True)
            os.makedirs(m_dir, mode=0o700, exist_ok=True)
            src_pdf = os.path.join(src_dir, "report.pdf")
            pdf_bytes = b"%PDF-1.7\n" + b"WECOM-CLONE-" * 64
            Path(src_pdf).write_bytes(pdf_bytes)
            os.chmod(src_pdf, 0o644)

            with mock.patch("wxarchive.wecom.media.os.read", side_effect=AssertionError("should not stream read")):
                dst_cow = wecom_media.copy_media_file(src_pdf, m_dir, "cow.pdf")
            self.assertEqual(Path(dst_cow).read_bytes(), pdf_bytes)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_cow).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(src_pdf).st_mode), 0o644)
            self.assertNotEqual(os.lstat(dst_cow).st_ino, os.lstat(src_pdf).st_ino)

            with mock.patch("wxarchive.media._darwin_clonefile", return_value=errno.EXDEV) as m_cf:
                dst_fb = wecom_media.copy_media_file(src_pdf, m_dir, "fb.pdf")
            self.assertTrue(m_cf.called)
            self.assertEqual(Path(dst_fb).read_bytes(), pdf_bytes)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_fb).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(src_pdf).st_mode), 0o644)

            dst_hl = os.path.join(m_dir, "hl.pdf")
            os.link(src_pdf, dst_hl)
            wecom_media.copy_media_file(src_pdf, m_dir, "hl.pdf")
            self.assertEqual(stat.S_IMODE(os.lstat(dst_hl).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(src_pdf).st_mode), 0o644)
            self.assertNotEqual(os.lstat(dst_hl).st_ino, os.lstat(src_pdf).st_ino)

            # 2) 企业微信跨群同内容附件去重、存量归并回收、跨账号隔离与零引用清理
            jpg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"J" * 128
            jpg_md5 = hashlib.md5(jpg_bytes).hexdigest()
            ts0 = 1767225600

            def _make_wecom_env(vid: str):
                container = os.path.join(tmp, f"c_{vid}")
                data_root = os.path.join(container, "WXWork", "Data", vid)
                profile_dir = os.path.join(container, "Documents", "Profiles", "A" * 32)
                cache_img = os.path.join(profile_dir, "Caches", "Images", jpg_md5)
                os.makedirs(cache_img, exist_ok=True)
                img_file = os.path.join(cache_img, "img.jpg")
                Path(img_file).write_bytes(jpg_bytes)
                os.chmod(img_file, 0o644)

                dec_dir = os.path.join(tmp, f"dec_{vid}")
                out_dir = os.path.join(tmp, f"out_{vid}")
                os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
                os.makedirs(out_dir, exist_ok=True)

                con = sqlite3.connect(os.path.join(dec_dir, "data", "message.db"))
                con.execute(
                    "CREATE TABLE message_table("
                    "message_id INTEGER, server_id INTEGER, conversation_id TEXT,"
                    "sender_id TEXT, send_time INTEGER, content_type INTEGER,"
                    "content BLOB, extra_content BLOB)"
                )
                def _enc_varint(v: int) -> bytes:
                    out = bytearray()
                    while True:
                        b = v & 0x7F
                        v >>= 7
                        if v:
                            out.append(b | 0x80)
                        else:
                            out.append(b)
                            break
                    return bytes(out)

                def _pb_varint(fno: int, val: int) -> bytes:
                    return _enc_varint((fno << 3) | 0) + _enc_varint(val)

                def _pb_bytes(fno: int, data: bytes) -> bytes:
                    return _enc_varint((fno << 3) | 2) + _enc_varint(len(data)) + data

                def _pb_str(fno: int, text: str) -> bytes:
                    return _pb_bytes(fno, text.encode("utf-8"))

                img_content = b"\x00\x01" + jpg_md5.encode("ascii")
                fwd_img_pb = _pb_str(10, jpg_md5) + _pb_varint(4, len(jpg_bytes))
                fwd_sub = (
                    _pb_varint(2, ts0 + 2)
                    + _pb_varint(5, 14)
                    + _pb_str(11, "U1")
                    + _pb_bytes(15, fwd_img_pb)
                )
                fwd_blob = _pb_bytes(1, fwd_sub) + _pb_str(2, "共享图转发")
                con.executemany(
                    "INSERT INTO message_table VALUES(?,?,?,?,?,?,?,?)",
                    [
                        (1, "1001", "R:10000001", "20000001", ts0, 14, img_content, ""),
                        (2, "1002", "R:10000002", "20000002", ts0 + 1, 14, img_content, ""),
                        (3, "1003", "R:10000003", "20000003", ts0 + 2, 4, fwd_blob, ""),
                    ],
                )
                con.commit()
                con.close()

                acc = WeComAccount(
                    vid=vid,
                    container=container,
                    data_root=data_root,
                    profile_id="A" * 32,
                    profile_dir=profile_dir,
                )
                return acc, dec_dir, out_dir, os.path.join(out_dir, "archive.db"), img_file

            acc1, dec1, out1, db1, src_img1 = _make_wecom_env("1688850000000101")
            acc2, dec2, out2, db2, _src_img2 = _make_wecom_env("1688850000000102")

            with wecom_builder.WeComBuilder(acc1, dec1, out1, db1) as b1:
                b1.run()
            with wecom_builder.WeComBuilder(acc2, dec2, out2, db2) as b2:
                b2.run()

            m1_files = [n for n in os.listdir(os.path.join(out1, "media")) if not n.startswith(".")]
            m2_files = [n for n in os.listdir(os.path.join(out2, "media")) if not n.startswith(".")]
            self.assertEqual(len(m1_files), 1)
            self.assertEqual(len(m2_files), 1)
            self.assertEqual(stat.S_IMODE(os.lstat(src_img1).st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(out1, "media", m1_files[0])).st_mode), 0o600)

            # SHOULD_FIX-01: 验证企微合并转发子附件入库命中单账号去重
            con1_chk = sqlite3.connect(db1)
            fwd_extra_1 = json.loads(
                con1_chk.execute(
                    "SELECT extra FROM messages WHERE uid='wecom:R:10000003:svr:1003'"
                ).fetchone()[0]
            )
            con1_chk.close()
            self.assertEqual(fwd_extra_1["items"][0]["media_path"], f"media/{m1_files[0]}")

            # 3) 存量重复附件归并（含 record.extra 子附件）+ wecom:prof:* record 升级至 svr 后旧子媒体孤儿清理 + 零引用残留清理
            media1 = os.path.join(out1, "media")
            dup_jpg = os.path.join(media1, "zzz_dup_legacy.jpg")
            dup_rec_jpg = os.path.join(media1, "zzz_dup_rec_legacy.jpg")
            Path(dup_jpg).write_bytes(jpg_bytes)
            Path(dup_rec_jpg).write_bytes(jpg_bytes)
            old_prof_sub_1 = os.path.join(media1, "old_prof_rec_sub_1.jpg")
            old_prof_sub_2 = os.path.join(media1, "old_prof_rec_sub_2.jpg")
            orphan_residual = os.path.join(media1, "stale_residual.bin")
            Path(old_prof_sub_1).write_bytes(b"\xff\xd8\xff\xe0" + b"1" * 40)
            Path(old_prof_sub_2).write_bytes(b"\xff\xd8\xff\xe0" + b"2" * 40)
            Path(orphan_residual).write_bytes(b"LEFTOVER")
            hidden_keep = os.path.join(media1, ".keep")
            Path(hidden_keep).write_bytes(b"H")

            con1 = sqlite3.connect(db1)
            con1.execute(
                "UPDATE messages SET media_path='media/zzz_dup_legacy.jpg' WHERE uid='wecom:R:10000002:svr:1002'"
            )
            con1.execute(
                "UPDATE media SET out='media/zzz_dup_legacy.jpg' WHERE uid='wecom:R:10000002:svr:1002'"
            )
            # 构造场景 A：wecom:prof:* record 已被正式 svr record 覆盖（_heal_legacy_prof_duplicates）
            # 同时将存活 svr record 的子附件指向存量重复副本，验证 _dedup_archive_db_media 归并 record.extra
            prof_rec_json = json.dumps({
                "title": "聊天记录",
                "items": [{"kind": "image", "text": "[图片]", "media_path": "media/old_prof_rec_sub_1.jpg"}],
            }, ensure_ascii=False)
            svr_rec_json = json.dumps({
                "title": "聊天记录",
                "items": [{"kind": "image", "text": "[图片]", "media_path": "media/zzz_dup_rec_legacy.jpg"}],
            }, ensure_ascii=False)
            con1.execute(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                " VALUES(?,?,?,?,?,0,?,4,'record','[聊天记录]','','','','','prof:T',?)",
                ("wecom:prof:R:10000001:1", "R:10000001", "群1", "20000001", "U1", ts0 + 50, prof_rec_json),
            )
            con1.execute(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                " VALUES(?,?,?,?,?,0,?,4,'record','[聊天记录]','','','','','data:T',?)",
                ("wecom:R:10000001:svr:1050", "R:10000001", "群1", "20000001", "U1", ts0 + 50, svr_rec_json),
            )
            con1.commit()
            con1.close()

            # 构造场景 B：_process_new_or_upgrade_row 将 wecom:prof:* record 升级为 svr（旧子媒体被弃用）
            os.makedirs(os.path.join(dec1, "profile", "Messages1"), exist_ok=True)
            pcon = sqlite3.connect(os.path.join(dec1, "profile", "Messages1", "Info.db"))
            pcon.execute(
                "CREATE TABLE MESSAGE("
                "LID INTEGER, RID INTEGER, CONV_ID TEXT, SENDER_ID TEXT,"
                "SEND_TIME INTEGER, CONTENT_TYPE INTEGER, CONTENT BLOB)"
            )
            pcon.execute(
                "INSERT INTO MESSAGE VALUES(1, 0, 'R:10000001', '20000001', ?, 4, ?)",
                (ts0 + 50, "[聊天记录]".encode("utf-8")),
            )
            pcon.commit()
            pcon.close()

            with wecom_builder.WeComBuilder(acc1, dec1, out1, db1) as b1_gc:
                # 在 run() 前预置场景 B 的直接升级单测：验证 _process_new_or_upgrade_row 收集旧 record 子媒体
                b1_gc.cur.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                    "kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES(?,?,?,?,?,0,?,4,'text','old_rec_upgrade','','','','','prof:T',?)",
                    (
                        "wecom:prof:R:10000001:9", "R:10000001", "群1", "20000001", "U1", ts0 + 60,
                        json.dumps({
                            "title": "聊天记录",
                            "items": [{"kind": "image", "media_path": "media/old_prof_rec_sub_2.jpg"}],
                        }),
                    ),
                )
                fp_b = wecom_builder._msg_fingerprint("R:10000001", "20000001", ts0 + 60, "text", "old_rec_upgrade", "", "")
                b1_gc._prof_uid_by_fp[fp_b].append("wecom:prof:R:10000001:9")
                b1_gc._process_new_or_upgrade_row(
                    "data", "message_table", "R:10000001", "群1", "20000001", ts0 + 60,
                    0, "1060", "wecom:R:10000001:svr:1060", b"old_rec_upgrade", None,
                    parsed_info={
                        "kind": "text", "text": "old_rec_upgrade", "quoted": "", "url": "",
                        "title": "", "media_items": [], "record": None,
                    },
                    parsed_fp=fp_b,
                )
                self.assertIn("media/old_prof_rec_sub_2.jpg", b1_gc._orphan_media_candidates)
                b1_gc.con.commit()
                b1_gc.run()

            self.assertFalse(os.path.exists(dup_jpg))
            self.assertFalse(os.path.exists(dup_rec_jpg))
            self.assertFalse(os.path.exists(old_prof_sub_1))
            self.assertFalse(os.path.exists(old_prof_sub_2))
            self.assertFalse(os.path.exists(orphan_residual))
            self.assertTrue(os.path.exists(hidden_keep))
            self.assertTrue(os.path.exists(os.path.join(media1, m1_files[0])))

            con1 = sqlite3.connect(db1)
            self.assertEqual(
                con1.execute(
                    "SELECT media_path FROM messages WHERE uid='wecom:R:10000002:svr:1002'"
                ).fetchone()[0],
                f"media/{m1_files[0]}",
            )
            self.assertEqual(
                con1.execute(
                    "SELECT out FROM media WHERE uid='wecom:R:10000002:svr:1002'"
                ).fetchone()[0],
                f"media/{m1_files[0]}",
            )
            rec_1050_extra = json.loads(
                con1.execute(
                    "SELECT extra FROM messages WHERE uid='wecom:R:10000001:svr:1050'"
                ).fetchone()[0]
            )
            self.assertEqual(rec_1050_extra["items"][0]["media_path"], f"media/{m1_files[0]}")
            con1.close()

            # 4) BLOCKER-02: 企微共享媒体同文件名自愈升级（_HD 原图）不原地覆写其他消息仍在引用的共享文件
            canon_rel = f"media/{m1_files[0]}"
            canon_abs = os.path.join(out1, canon_rel)
            orig_bytes = Path(canon_abs).read_bytes()
            hd_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"H" * 512
            hd_sha = hashlib.sha256(hd_bytes).hexdigest()
            hd_dir = os.path.join(acc1.profile_dir, "Caches", "Images", f"{jpg_md5}_HD")
            os.makedirs(hd_dir, exist_ok=True)
            hd_file = os.path.join(hd_dir, "img.jpg")
            Path(hd_file).write_bytes(hd_bytes)

            with wecom_builder.WeComBuilder(acc1, dec1, out1, db1) as b1_hd:
                # 仅让 M1(1001) 的 _resolve_media_source 命中 _HD 原图，模拟共享文件单条升级
                orig_resolve = b1_hd._resolve_media_source
                tag1 = wecom_builder._uid_tag("wecom:R:10000001:svr:1001")
                expected_base_name = wecom_media.normalize_target_filename(hd_file, "", tag1)
                self.assertEqual(expected_base_name, m1_files[0])
                # 直接校验 _copy_resolved_media 面对同名异内容文件自动追加短哈希后缀且不覆写原文件
                new_rel, _ = b1_hd._copy_resolved_media(tag1, hd_file, {"kind": "image"}, forced_kind="image")
                self.assertNotEqual(new_rel, canon_rel)
                self.assertIn(hd_sha[:8], os.path.basename(new_rel))
                self.assertEqual(Path(canon_abs).read_bytes(), orig_bytes)
                self.assertEqual(Path(os.path.join(out1, new_rel)).read_bytes(), hd_bytes)
                # 清理手动创建的副本再跑完整 _heal_existing_row 与 _merge_record_media_heal 自愈验证
                from wxarchive import archive as archive_mod
                os.unlink(os.path.join(out1, new_rel))
                b1_hd._media_dedup.reset_and_preload(archive_mod._collect_db_referenced_media(b1_hd.cur))

                def _selective_hd(meta, ts, extra_lookup_keys=(), forced_kind=""):
                    if f"uid:wecom:R:10000001:svr:1001" in extra_lookup_keys or any(
                        "1001" in str(k) for k in extra_lookup_keys
                    ):
                        return hd_file
                    return orig_resolve(meta, ts, extra_lookup_keys=extra_lookup_keys, forced_kind=forced_kind)

                with mock.patch.object(b1_hd, "_resolve_media_source", side_effect=_selective_hd):
                    b1_hd._heal_existing_message(
                        "wecom:R:10000001:svr:1001",
                        {"kind": "image", "text": "[图片]", "url": "", "quoted": "", "title": "",
                         "media_items": [{"kind": "image", "hashes": [jpg_md5], "size": len(jpg_bytes)}],
                         "record": None},
                        ts0,
                        svrid="1001",
                        msgid="1001",
                    )
                    # 同时验证 _merge_record_media_heal 对共享子图的 _HD 升级也不原地覆写原共享文件
                    rec_uid = "wecom:R:10000001:svr:1001"
                    rec_shared_name = f"{wecom_builder._uid_tag(rec_uid)}_r0_img.jpg"
                    rec_shared_rel = f"media/{rec_shared_name}"
                    rec_shared_abs = os.path.join(out1, rec_shared_rel)
                    Path(rec_shared_abs).write_bytes(orig_bytes)
                    hd_bytes_2 = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"R" * 560
                    hd_file_2_same_name = os.path.join(hd_dir, "rec_sub", "img.jpg")
                    os.makedirs(os.path.dirname(hd_file_2_same_name), exist_ok=True)
                    Path(hd_file_2_same_name).write_bytes(hd_bytes_2)
                    rec_meta = {"kind": "image", "hashes": [jpg_md5], "size": len(jpg_bytes), "name": ""}
                    rec_new_obj = {"title": "共享图转发", "items": [{"kind": "image", "media_meta": rec_meta}]}
                    rec_old_obj = {"title": "共享图转发", "items": [{"kind": "image", "media_path": rec_shared_rel}]}
                    with mock.patch.object(b1_hd, "_resolve_media_source", return_value=hd_file_2_same_name):
                        b1_hd._merge_record_media_heal(
                            rec_uid, ts0, rec_new_obj, rec_old_obj,
                            extra_lookup_keys=("1001",), msgid="1001",
                        )
                    rec_upgraded_rel = rec_new_obj["items"][0]["media_path"]
                    self.assertNotEqual(rec_upgraded_rel, rec_shared_rel)
                    self.assertEqual(Path(rec_shared_abs).read_bytes(), orig_bytes)
                    self.assertEqual(Path(os.path.join(out1, rec_upgraded_rel)).read_bytes(), hd_bytes_2)
                    b1_hd.con.commit()
                    b1_hd._cleanup_orphan_media()

            self.assertTrue(os.path.isfile(canon_abs))
            self.assertEqual(Path(canon_abs).read_bytes(), orig_bytes)
            con1 = sqlite3.connect(db1)
            m1_after = con1.execute(
                "SELECT media_path FROM messages WHERE uid='wecom:R:10000001:svr:1001'"
            ).fetchone()[0]
            m2_after = con1.execute(
                "SELECT media_path FROM messages WHERE uid='wecom:R:10000002:svr:1002'"
            ).fetchone()[0]
            con1.close()
            self.assertNotEqual(m1_after, canon_rel)
            self.assertEqual(m2_after, canon_rel)
            self.assertEqual(Path(os.path.join(out1, m1_after)).read_bytes(), hd_bytes)
