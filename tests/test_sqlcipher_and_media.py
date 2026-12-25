from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import io
import os
import sqlite3
import stat
import struct
import subprocess
import tempfile
import time
import unittest
import warnings
from dataclasses import dataclass
from unittest import mock

from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2

from wxarchive import media, sqlcipher
from wxarchive.paths import Account


def _encrypt_sqlcipher4_page(
    enc_key: bytes, mac_key: bytes, salt: bytes, plain: bytes, page_no: int
) -> bytes:
    assert len(plain) == sqlcipher.PAGE
    iv = hashlib.sha256(b"iv-%d" % page_no).digest()[:16]
    aes = AES.new(enc_key, AES.MODE_CBC, iv)
    if page_no == 1:
        ct = aes.encrypt(plain[16 : sqlcipher.PAGE - sqlcipher.RES])
        payload_and_iv = ct + iv
        mac = hmac.new(
            mac_key,
            payload_and_iv + struct.pack("<I", page_no),
            hashlib.sha512,
        ).digest()
        return salt + payload_and_iv + mac
    ct = aes.encrypt(plain[: sqlcipher.PAGE - sqlcipher.RES])
    payload_and_iv = ct + iv
    mac = hmac.new(
        mac_key,
        payload_and_iv + struct.pack("<I", page_no),
        hashlib.sha512,
    ).digest()
    return payload_and_iv + mac


def _wal_checksum(data: bytes, s0: int, s1: int, word_fmt: str) -> tuple[int, int]:
    for off in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(word_fmt, data, off)
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def _encrypt_sqlcipher4_wal(
    plain_wal: bytes, enc_key: bytes, mac_key: bytes, salt: bytes
) -> bytes:
    hdr = bytearray(plain_wal[:32])
    magic = int.from_bytes(hdr[:4], "big")
    word_fmt = "<II" if magic == sqlcipher.WAL_MAGIC_LE else ">II"
    s0, s1 = _wal_checksum(bytes(hdr[:24]), 0, 0, word_fmt)

    out = bytearray(hdr)
    frame_sz = 24 + sqlcipher.PAGE
    off = 32
    while off + frame_sz <= len(plain_wal):
        fhdr = bytearray(plain_wal[off : off + 24])
        pgno = int.from_bytes(fhdr[:4], "big")
        fpage_plain = plain_wal[off + 24 : off + frame_sz]
        fpage_enc = _encrypt_sqlcipher4_page(enc_key, mac_key, salt, fpage_plain, pgno)
        s0, s1 = _wal_checksum(bytes(fhdr[:8]), s0, s1, word_fmt)
        s0, s1 = _wal_checksum(fpage_enc, s0, s1, word_fmt)
        struct.pack_into(">II", fhdr, 16, s0, s1)
        out.extend(fhdr)
        out.extend(fpage_enc)
        off += frame_sz
    return bytes(out)


def _build_plain_db_and_wal(tmpdir: str) -> tuple[bytes, bytes]:
    plain_db_path = os.path.join(tmpdir, "plain.db")
    con = sqlite3.connect(plain_db_path)
    con.execute("PRAGMA page_size=4096")
    con.execute("PRAGMA user_version=1")
    con.commit()
    con.close()

    # 预留每页末尾 80 字节空间（SQLCipher 4 reserve=80）
    with open(plain_db_path, "rb") as f:
        raw = bytearray(f.read())
    raw[20] = sqlcipher.RES
    raw[105:107] = (sqlcipher.PAGE - sqlcipher.RES).to_bytes(2, "big")
    with open(plain_db_path, "wb") as f:
        f.write(raw)

    con = sqlite3.connect(plain_db_path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE msg(id INTEGER PRIMARY KEY, body TEXT)")
    for i in range(35):
        con.execute("INSERT INTO msg(body) VALUES (?)", (f"base-{i}-" + "a" * 200,))
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    with open(plain_db_path, "rb") as f:
        db_bytes = f.read()

    # 第一个 WAL 事务：已提交（在 close 触发自动 checkpoint 前读取 -wal）
    con.execute("INSERT INTO msg(body) VALUES (?)", ("wal-committed-row",))
    con.commit()

    # 第二个 WAL 事务：未提交（仅保留未提交帧测试）
    con.execute("BEGIN IMMEDIATE")
    con.execute("INSERT INTO msg(body) VALUES (?)", ("wal-uncommitted-row",))
    with open(plain_db_path + "-wal", "rb") as f:
        wal_bytes = f.read()
    con.rollback()
    con.close()
    # 若 wal_bytes 尚无未提交帧，人工构造一个 commit=0 尾帧（带合法 WAL 校验和）
    magic = int.from_bytes(wal_bytes[:4], "big")
    word_fmt = "<II" if magic == sqlcipher.WAL_MAGIC_LE else ">II"
    s0, s1 = _wal_checksum(wal_bytes[:24], 0, 0, word_fmt)
    frame_sz = 24 + sqlcipher.PAGE
    off = 32
    while off + frame_sz <= len(wal_bytes):
        s0, s1 = _wal_checksum(wal_bytes[off : off + 8], s0, s1, word_fmt)
        s0, s1 = _wal_checksum(wal_bytes[off + 24 : off + frame_sz], s0, s1, word_fmt)
        off += frame_sz
    fake_uncommitted_page = bytearray(db_bytes[sqlcipher.PAGE : 2 * sqlcipher.PAGE])
    fake_hdr = bytearray(24)
    struct.pack_into(">II", fake_hdr, 0, 2, 0)  # pgno=2, commit=0
    fake_hdr[8:16] = wal_bytes[16:24]
    s0, s1 = _wal_checksum(bytes(fake_hdr[:8]), s0, s1, word_fmt)
    s0, s1 = _wal_checksum(bytes(fake_uncommitted_page), s0, s1, word_fmt)
    struct.pack_into(">II", fake_hdr, 16, s0, s1)
    wal_bytes = wal_bytes + bytes(fake_hdr) + bytes(fake_uncommitted_page)
    return db_bytes, wal_bytes


@dataclass
class _DummyAccount:
    root: str

    def chat_attach_dir(self, talker: str) -> str:
        return os.path.join(self.root, talker)


class SqlcipherTest(unittest.TestCase):
    def setUp(self):
        self.raw_key = b"0123456789abcdef0123456789abcdef"
        self.salt = b"S0L1DC1PH3RSALT!"
        self.rounds = 4000
        self.enc_key = PBKDF2(
            self.raw_key, self.salt, 32, count=self.rounds, hmac_hash_module=SHA512
        )
        mac_salt = bytes(b ^ 0x3A for b in self.salt)
        self.mac_key = PBKDF2(
            self.enc_key, mac_salt, 32, count=2, hmac_hash_module=SHA512
        )

    def _make_encrypted_pair(self, tmpdir: str) -> tuple[str, str]:
        plain_db, plain_wal = _build_plain_db_and_wal(tmpdir)
        enc_db = bytearray()
        npages = len(plain_db) // sqlcipher.PAGE
        for idx in range(npages):
            page = plain_db[idx * sqlcipher.PAGE : (idx + 1) * sqlcipher.PAGE]
            enc_db.extend(
                _encrypt_sqlcipher4_page(
                    self.enc_key, self.mac_key, self.salt, page, idx + 1
                )
            )
        enc_wal = _encrypt_sqlcipher4_wal(plain_wal, self.enc_key, self.mac_key, self.salt)
        src_db = os.path.join(tmpdir, "enc.db")
        with open(src_db, "wb") as f:
            f.write(enc_db)
        with open(src_db + "-wal", "wb") as f:
            f.write(enc_wal)
        return src_db, os.path.join(tmpdir, "dec.db")

    def test_decrypt_with_wal_hmac_and_uncommitted_filtered(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, dst_db = self._make_encrypted_pair(d)
            self.assertTrue(sqlcipher.test_key(src_db, self.raw_key, self.rounds))
            self.assertEqual(sqlcipher.best_rounds(src_db, self.raw_key, (self.rounds,)), self.rounds)

            res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertFalse(os.path.exists(dst_db + ".tmp"))

            con = sqlite3.connect(dst_db)
            bodies = [r[0] for r in con.execute("SELECT body FROM msg").fetchall()]
            qc = con.execute("PRAGMA quick_check(1)").fetchall()
            con.close()
            self.assertEqual(qc, [("ok",)])
            self.assertIn("wal-committed-row", bodies)
            self.assertNotIn("wal-uncommitted-row", bodies)
            self.assertEqual(len(bodies), 36)

    def test_tampered_page_hmac_rejected_without_overwriting_dst(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, dst_db = self._make_encrypted_pair(d)
            with open(dst_db, "wb") as f:
                f.write(b"keep-existing-dst")

            with open(src_db, "rb") as f:
                data = bytearray(f.read())
            # 篡改第 2 页末尾 HMAC 的一个字节
            data[2 * sqlcipher.PAGE - 1] ^= 0xFF
            with open(src_db, "wb") as f:
                f.write(data)

            res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "err:hmac_page_2")
            self.assertFalse(os.path.exists(dst_db + ".tmp"))
            with open(dst_db, "rb") as f:
                self.assertEqual(f.read(), b"keep-existing-dst")

    def test_corrupted_wal_falls_back_to_clean_main_db(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, dst_db = self._make_encrypted_pair(d)
            wal_path = src_db + "-wal"
            with open(wal_path, "rb") as f:
                wal_data = bytearray(f.read())
            # 破坏 WAL 头魔数，触发异常 WAL 回退主库并告警
            wal_data[0:4] = b"BAD!"
            with open(wal_path, "wb") as f:
                f.write(wal_data)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertTrue(any("WAL" in str(w.message) for w in caught))

            con = sqlite3.connect(dst_db)
            bodies = [r[0] for r in con.execute("SELECT body FROM msg").fetchall()]
            con.close()
            self.assertEqual(len(bodies), 35)
            self.assertNotIn("wal-committed-row", bodies)

    def test_rejects_fake_page1_with_page_size_collision_only(self):
        with tempfile.TemporaryDirectory() as d:
            salt = b"S" * 16
            enc_key = sqlcipher._derive(self.raw_key, salt, self.rounds)
            mac_key = sqlcipher._derive_mac_key(enc_key, salt)
            # 构造前 2 字节恰为 \x10\x00，但负载比例常量 pt[5:8] != \x40\x20\x20 的伪首块
            fake_plain = bytearray(sqlcipher.PAGE)
            fake_plain[:16] = sqlcipher.SQLITE_HDR
            fake_plain[16:18] = b"\x10\x00"
            fake_plain[18:20] = b"\x01\x01"
            fake_plain[21:24] = b"\x00\x00\x00"
            enc_page = _encrypt_sqlcipher4_page(enc_key, mac_key, salt, bytes(fake_plain), 1)
            src_db = os.path.join(d, "fake.db")
            dst_db = os.path.join(d, "out.db")
            with open(src_db, "wb") as f:
                f.write(enc_page)

            self.assertFalse(sqlcipher.test_key(src_db, self.raw_key, rounds=self.rounds))
            self.assertEqual(
                sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds),
                "badkey",
            )
            self.assertFalse(os.path.exists(dst_db))

    def test_wal_frame_hmac_mismatch_rolls_back_to_clean_main_db(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, dst_db = self._make_encrypted_pair(d)
            wal_path = src_db + "-wal"
            with open(wal_path, "rb") as f:
                wal_data = bytearray(f.read())
            # 篡改第一帧页尾 HMAC 并重算该帧 WAL 校验和，确保能进入帧级 HMAC 校验并回滚
            wal_data[32 + 24 + sqlcipher.PAGE - 1] ^= 0x55
            magic = int.from_bytes(wal_data[:4], "big")
            word_fmt = "<II" if magic == sqlcipher.WAL_MAGIC_LE else ">II"
            s0, s1 = _wal_checksum(bytes(wal_data[:24]), 0, 0, word_fmt)
            s0, s1 = _wal_checksum(bytes(wal_data[32 : 32 + 8]), s0, s1, word_fmt)
            s0, s1 = _wal_checksum(bytes(wal_data[32 + 24 : 32 + 24 + sqlcipher.PAGE]), s0, s1, word_fmt)
            struct.pack_into(">II", wal_data, 32 + 16, s0, s1)
            with open(wal_path, "wb") as f:
                f.write(wal_data)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertTrue(any("WAL" in str(w.message) for w in caught))

            con = sqlite3.connect(dst_db)
            bodies = [r[0] for r in con.execute("SELECT body FROM msg").fetchall()]
            con.close()
            self.assertEqual(len(bodies), 35)
            self.assertNotIn("wal-committed-row", bodies)

    def _encrypt_plain_db_and_wal(
        self, tmpdir: str, plain_db: bytes, plain_wal: bytes | None, name: str = "case"
    ) -> tuple[str, str]:
        enc_db = bytearray()
        npages = len(plain_db) // sqlcipher.PAGE
        for idx in range(npages):
            page = plain_db[idx * sqlcipher.PAGE : (idx + 1) * sqlcipher.PAGE]
            enc_db.extend(
                _encrypt_sqlcipher4_page(
                    self.enc_key, self.mac_key, self.salt, page, idx + 1
                )
            )
        src_db = os.path.join(tmpdir, f"{name}.db")
        with open(src_db, "wb") as f:
            f.write(enc_db)
        if plain_wal is not None:
            enc_wal = _encrypt_sqlcipher4_wal(plain_wal, self.enc_key, self.mac_key, self.salt)
            with open(src_db + "-wal", "wb") as f:
                f.write(enc_wal)
        return src_db, os.path.join(tmpdir, f"{name}_dec.db")

    def _init_reserved_wal_db(
        self, db_path: str, auto_vacuum: str | None = None
    ) -> sqlite3.Connection:
        con = sqlite3.connect(db_path)
        con.execute("PRAGMA page_size=4096")
        if auto_vacuum is not None:
            con.execute(f"PRAGMA auto_vacuum={auto_vacuum}")
        con.execute("PRAGMA user_version=1")
        con.commit()
        con.close()

        with open(db_path, "rb") as f:
            raw = bytearray(f.read())
        raw[20] = sqlcipher.RES
        raw[105:107] = (sqlcipher.PAGE - sqlcipher.RES).to_bytes(2, "big")
        with open(db_path, "wb") as f:
            f.write(raw)

        con = sqlite3.connect(db_path)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        return con

    def _build_single_frame_enc_wal(
        self, pgno: int, commit: int, page_plain: bytes
    ) -> bytes:
        hdr = bytearray(32)
        struct.pack_into(">IIII", hdr, 0, sqlcipher.WAL_MAGIC_LE, sqlcipher.WAL_VERSION, sqlcipher.PAGE, 1)
        hdr[16:24] = b"\x11\x22\x33\x44\x55\x66\x77\x88"
        s0, s1 = _wal_checksum(bytes(hdr[:24]), 0, 0, "<II")
        struct.pack_into(">II", hdr, 24, s0, s1)

        enc_page = _encrypt_sqlcipher4_page(
            self.enc_key, self.mac_key, self.salt, page_plain, pgno
        )
        fhdr = bytearray(24)
        struct.pack_into(">II", fhdr, 0, pgno, commit)
        fhdr[8:16] = hdr[16:24]
        s0, s1 = _wal_checksum(bytes(fhdr[:8]), s0, s1, "<II")
        s0, s1 = _wal_checksum(enc_page, s0, s1, "<II")
        struct.pack_into(">II", fhdr, 16, s0, s1)
        return bytes(hdr) + bytes(fhdr) + enc_page

    def test_malicious_single_frame_wal_rejected_and_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            plain_db, _ = _build_plain_db_and_wal(d)
            orig_pages = len(plain_db) // sqlcipher.PAGE
            page2 = plain_db[sqlcipher.PAGE : 2 * sqlcipher.PAGE]

            cases = [
                ("pgno_max_s32", 0x7FFFFFFE, orig_pages),
                ("commit_max_s32", 2, 0x7FFFFFFE),
                ("pgno_max_u32", 0xFFFFFFFF, orig_pages),
                ("commit_max_u32", 2, 0xFFFFFFFF),
                # 第一层上界放行（orig_pages + 1 <= max_allowed），但与 Page 1 in_header_db_size 失配
                ("db_size_mismatch", 2, orig_pages + 1),
            ]
            for label, pgno, commit in cases:
                with self.subTest(label=label):
                    src_db, dst_db = self._encrypt_plain_db_and_wal(d, plain_db, None, name=label)
                    mal_wal = self._build_single_frame_enc_wal(pgno, commit, page2)
                    with open(src_db + "-wal", "wb") as f:
                        f.write(mal_wal)

                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter("always")
                        res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
                    self.assertEqual(res, "ok")
                    self.assertTrue(any("WAL" in str(w.message) for w in caught))
                    self.assertEqual(os.path.getsize(dst_db), len(plain_db))
                    con = sqlite3.connect(dst_db)
                    self.assertEqual(con.execute("PRAGMA quick_check(1)").fetchall(), [("ok",)])
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM msg").fetchone()[0], 35)
                    con.close()

    def test_real_sqlite_wal_scenarios_zero_false_positives(self):
        with tempfile.TemporaryDirectory() as d:
            # 1) 正常增长
            p1 = os.path.join(d, "grow.db")
            con = self._init_reserved_wal_db(p1)
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            for i in range(10):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"init-{i}-" + "x" * 150,))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with open(p1, "rb") as f:
                db1 = f.read()
            for i in range(60):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"grow-{i}-" + "y" * 200,))
            con.commit()
            with open(p1 + "-wal", "rb") as f:
                wal1 = f.read()
            con.close()

            src1, dst1 = self._encrypt_plain_db_and_wal(d, db1, wal1, name="sc_grow")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.assertEqual(sqlcipher.decrypt_file(src1, dst1, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(caught, [])
            self.assertGreater(os.path.getsize(dst1), len(db1))
            con = sqlite3.connect(dst1)
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(con.execute("SELECT COUNT(*) FROM t").fetchone()[0], 70)
            con.close()

            # 2) 仅更新（WAL 无 Page 1 帧）
            p2 = os.path.join(d, "update_only.db")
            con = self._init_reserved_wal_db(p2)
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            for i in range(40):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"orig-{i:02d}-" + "a" * 120,))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with open(p2, "rb") as f:
                db2 = f.read()
            con.execute("UPDATE t SET v = ? WHERE id = 20", ("updated-20-" + "b" * 117,))
            con.commit()
            with open(p2 + "-wal", "rb") as f:
                wal2 = f.read()
            con.close()

            frame_sz = 24 + sqlcipher.PAGE
            non_p1_frames = []
            for off in range(32, len(wal2), frame_sz):
                if off + frame_sz <= len(wal2):
                    pg = int.from_bytes(wal2[off : off + 4], "big")
                    if pg != 1:
                        non_p1_frames.append((pg, wal2[off + 24 : off + frame_sz]))
            self.assertTrue(len(non_p1_frames) >= 1)
            orig_pages2 = len(db2) // sqlcipher.PAGE
            hdr2 = bytearray(wal2[:32])
            word_fmt2 = "<II" if int.from_bytes(hdr2[:4], "big") == sqlcipher.WAL_MAGIC_LE else ">II"
            s0, s1 = _wal_checksum(bytes(hdr2[:24]), 0, 0, word_fmt2)
            wal2_no_p1 = bytearray(hdr2)
            for idx_f, (pg, fdata) in enumerate(non_p1_frames):
                cm = orig_pages2 if idx_f == len(non_p1_frames) - 1 else 0
                fh = bytearray(24)
                struct.pack_into(">II", fh, 0, pg, cm)
                fh[8:16] = hdr2[16:24]
                s0, s1 = _wal_checksum(bytes(fh[:8]), s0, s1, word_fmt2)
                s0, s1 = _wal_checksum(fdata, s0, s1, word_fmt2)
                struct.pack_into(">II", fh, 16, s0, s1)
                wal2_no_p1.extend(fh)
                wal2_no_p1.extend(fdata)

            src2, dst2 = self._encrypt_plain_db_and_wal(d, db2, bytes(wal2_no_p1), name="sc_update_nop1")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.assertEqual(sqlcipher.decrypt_file(src2, dst2, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(caught, [])
            con = sqlite3.connect(dst2)
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertTrue(con.execute("SELECT v FROM t WHERE id = 20").fetchone()[0].startswith("updated-20-"))
            con.close()

            # 3) VACUUM 缩容
            p3 = os.path.join(d, "vacuum_shrink.db")
            con = self._init_reserved_wal_db(p3)
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            for i in range(120):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"row-{i}-" + "z" * 300,))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with open(p3, "rb") as f:
                db3 = f.read()
            con.execute("DELETE FROM t WHERE id > 5")
            con.commit()
            con.execute("VACUUM")
            with open(p3 + "-wal", "rb") as f:
                wal3 = f.read()
            con.close()

            src3, dst3 = self._encrypt_plain_db_and_wal(d, db3, wal3, name="sc_vacuum")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.assertEqual(sqlcipher.decrypt_file(src3, dst3, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(caught, [])
            self.assertLess(os.path.getsize(dst3), len(db3))
            con = sqlite3.connect(dst3)
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(con.execute("SELECT COUNT(*) FROM t").fetchone()[0], 5)
            con.close()

            # 4) 先增后缩（同一 WAL 内先大增提交再删除并 VACUUM 缩容）
            p4 = os.path.join(d, "grow_then_shrink.db")
            con = self._init_reserved_wal_db(p4)
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            for i in range(20):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"base-{i}-" + "m" * 200,))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with open(p4, "rb") as f:
                db4 = f.read()
            for i in range(150):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"spike-{i}-" + "n" * 300,))
            con.commit()
            con.execute("DELETE FROM t WHERE id > 3")
            con.commit()
            con.execute("VACUUM")
            with open(p4 + "-wal", "rb") as f:
                wal4 = f.read()
            con.close()

            src4, dst4 = self._encrypt_plain_db_and_wal(d, db4, wal4, name="sc_grow_shrink")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.assertEqual(sqlcipher.decrypt_file(src4, dst4, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(caught, [])
            con = sqlite3.connect(dst4)
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(con.execute("SELECT COUNT(*) FROM t").fetchone()[0], 3)
            con.close()

            # 5) auto_vacuum=FULL 同事务先增后删（含合法 pgno > tx_commit 帧）
            p5 = os.path.join(d, "autovacuum_full.db")
            con = self._init_reserved_wal_db(p5, auto_vacuum="FULL")
            con.execute("PRAGMA cache_size=2")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
            for i in range(30):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"av-{i}-" + "k" * 200,))
            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with open(p5, "rb") as f:
                db5 = f.read()
            con.execute("BEGIN")
            for i in range(200):
                con.execute("INSERT INTO t(v) VALUES (?)", (f"tmp-{i}-" + "q" * 500,))
            con.execute("DELETE FROM t WHERE id > 2")
            con.commit()
            with open(p5 + "-wal", "rb") as f:
                wal5 = f.read()
            con.close()

            tx_max_pgno = 0
            tx_commit = 0
            for off in range(32, len(wal5), frame_sz):
                if off + frame_sz <= len(wal5):
                    pg, cm = struct.unpack_from(">II", wal5, off)
                    if pg > tx_max_pgno:
                        tx_max_pgno = pg
                    if cm > 0:
                        tx_commit = cm
            self.assertGreater(tx_commit, 0)
            self.assertGreater(tx_max_pgno, tx_commit)

            src5, dst5 = self._encrypt_plain_db_and_wal(d, db5, wal5, name="sc_autovac")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.assertEqual(sqlcipher.decrypt_file(src5, dst5, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(caught, [])
            con = sqlite3.connect(dst5)
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(con.execute("SELECT COUNT(*) FROM t").fetchone()[0], 2)
            con.close()

    def test_page1_hmac_flip_reserve_check_and_corrupt_main_db(self):
        with tempfile.TemporaryDirectory() as d:
            # 1) Page 1 HMAC 翻转 1 bit（无 WAL 与带 WAL）
            for with_wal in (False, True):
                with self.subTest(with_wal=with_wal):
                    sub = os.path.join(d, f"hmac_flip_{int(with_wal)}")
                    os.makedirs(sub, exist_ok=True)
                    src_db, dst_db = self._make_encrypted_pair(sub)
                    if not with_wal:
                        os.remove(src_db + "-wal")
                    with open(dst_db, "wb") as f:
                        f.write(b"old-dst-keep")

                    with open(src_db, "rb") as f:
                        data = bytearray(f.read())
                    data[sqlcipher.PAGE - 1] ^= 0x01
                    with open(src_db, "wb") as f:
                        f.write(data)

                    self.assertFalse(sqlcipher.test_key(src_db, self.raw_key, rounds=self.rounds))
                    self.assertIsNone(sqlcipher.best_rounds(src_db, self.raw_key, (self.rounds,)))
                    res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
                    self.assertEqual(res, "err:hmac_page_1")
                    with open(dst_db, "rb") as f:
                        self.assertEqual(f.read(), b"old-dst-keep")

            # 2) plain1[20] != 80 (reserve != RES) 被 test_key 与 decrypt_file 拒绝
            sub_plain = os.path.join(d, "plain_src")
            os.makedirs(sub_plain, exist_ok=True)
            plain_db, _ = _build_plain_db_and_wal(sub_plain)
            bad_res_plain = bytearray(plain_db)
            bad_res_plain[20] = 0
            src_bad_res, dst_bad_res = self._encrypt_plain_db_and_wal(
                d, bytes(bad_res_plain), None, name="bad_res"
            )
            with open(dst_bad_res, "wb") as f:
                f.write(b"old-dst-res")
            self.assertFalse(sqlcipher.test_key(src_bad_res, self.raw_key, rounds=self.rounds))
            self.assertEqual(
                sqlcipher.decrypt_file(src_bad_res, dst_bad_res, self.raw_key, rounds=self.rounds),
                "badkey",
            )
            with open(dst_bad_res, "rb") as f:
                self.assertEqual(f.read(), b"old-dst-res")

            # 3) 无 WAL 损坏主库（合法 HMAC 但 SQLite B-tree 损坏）返回 err:corrupt:* 不覆盖旧 dst
            corrupt_plain = bytearray(plain_db)
            corrupt_plain[sqlcipher.PAGE : sqlcipher.PAGE + 256] = b"\xFF" * 256
            src_corrupt, dst_corrupt = self._encrypt_plain_db_and_wal(
                d, bytes(corrupt_plain), None, name="corrupt_main"
            )
            with open(dst_corrupt, "wb") as f:
                f.write(b"old-dst-corrupt")
            res = sqlcipher.decrypt_file(
                src_corrupt, dst_corrupt, self.raw_key, rounds=self.rounds, apply_wal=False
            )
            self.assertTrue(res.startswith("err:corrupt:"), f"unexpected result: {res!r}")
            with open(dst_corrupt, "rb") as f:
                self.assertEqual(f.read(), b"old-dst-corrupt")
            self.assertEqual([n for n in os.listdir(d) if n.endswith(".tmp")], [])

    def test_truncation_plaintext_and_empty_file_boundaries(self):
        with tempfile.TemporaryDirectory() as d:
            # 1) <4096B 非明文截断主库 -> err:truncated_page_1
            short_enc = os.path.join(d, "short_enc.db")
            with open(short_enc, "wb") as f:
                f.write(b"\x99" * 1234)
            self.assertEqual(
                sqlcipher.decrypt_file(short_enc, os.path.join(d, "out1.db"), self.raw_key, rounds=self.rounds),
                "err:truncated_page_1",
            )

            # 2) 非 4096 对齐尾部残页 -> err:truncated_page_<N>
            src_db, dst_db = self._make_encrypted_pair(d)
            os.remove(src_db + "-wal")
            with open(src_db, "rb") as f:
                raw = f.read()
            npages = len(raw) // sqlcipher.PAGE
            tail_db = os.path.join(d, "tail.db")
            with open(tail_db, "wb") as f:
                f.write(raw + b"\xAB" * 100)
            self.assertEqual(
                sqlcipher.decrypt_file(tail_db, dst_db, self.raw_key, rounds=self.rounds),
                f"err:truncated_page_{npages + 1}",
            )
            self.assertFalse(os.path.exists(dst_db))
            self.assertEqual([n for n in os.listdir(d) if n.endswith(".tmp")], [])

            # 3) 明文库（含完整明文库与 <4096B 明文头）与 0 B 空文件 -> skip
            plain_full = os.path.join(d, "plain_full.db")
            con = sqlite3.connect(plain_full)
            con.execute("CREATE TABLE x(a INT)")
            con.commit()
            con.close()
            self.assertEqual(
                sqlcipher.decrypt_file(plain_full, os.path.join(d, "out_pf.db"), self.raw_key, rounds=self.rounds),
                "skip",
            )

            plain_short = os.path.join(d, "plain_short.db")
            with open(plain_short, "wb") as f:
                f.write(sqlcipher.SQLITE_HDR + b"\x00" * 100)
            self.assertEqual(
                sqlcipher.decrypt_file(plain_short, os.path.join(d, "out_ps.db"), self.raw_key, rounds=self.rounds),
                "skip",
            )

            empty_file = os.path.join(d, "empty.db")
            with open(empty_file, "wb") as f:
                pass
            self.assertEqual(
                sqlcipher.decrypt_file(empty_file, os.path.join(d, "out_e.db"), self.raw_key, rounds=self.rounds),
                "skip",
            )

    def test_permissions_tmp_symlink_protection_and_oserror_contract(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, dst_db = self._make_encrypted_pair(d)
            victim = os.path.join(d, "victim.txt")
            with open(victim, "wb") as f:
                f.write(b"do-not-overwrite")
            # 预置 dst + ".tmp" 软链指向外部文件
            os.symlink(victim, dst_db + ".tmp")

            res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertEqual(stat.S_IMODE(os.stat(dst_db).st_mode), 0o600)
            with open(victim, "rb") as f:
                self.assertEqual(f.read(), b"do-not-overwrite")
            self.assertTrue(os.path.islink(dst_db + ".tmp"))

            # OSError 返回 err:* 且无自身临时文件残留
            out_dir = os.path.join(d, "err_out")
            dst_err = os.path.join(out_dir, "err.db")
            with mock.patch("wxarchive.sqlcipher.os.replace", side_effect=OSError(errno.EACCES, "denied")):
                res_err = sqlcipher.decrypt_file(src_db, dst_err, self.raw_key, rounds=self.rounds)
            self.assertTrue(res_err.startswith("err:"), f"unexpected: {res_err!r}")
            self.assertFalse(os.path.exists(dst_err))
            self.assertEqual([n for n in os.listdir(out_dir) if n.endswith(".tmp")], [])

    def test_wal_vanish_no_crash_and_live_db_stat_retry_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            # 1) WAL 轮转消失不崩溃且无告警
            src_db, dst_db = self._make_encrypted_pair(d)
            real_open = os.open

            def vanish_wal_open(path, flags, *args, **kwargs):
                if str(path).endswith("-wal"):
                    raise FileNotFoundError(errno.ENOENT, "vanished", path)
                return real_open(path, flags, *args, **kwargs)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with mock.patch("wxarchive.sqlcipher.os.open", side_effect=vanish_wal_open):
                    res = sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertEqual(caught, [])

            # 2) 活库主库 stat 第 1 次变动后重试成功合并 WAL
            dst_retry_ok = os.path.join(d, "retry_ok.db")
            real_stat = os.stat
            calls = {"n": 0}

            def flaky_stat(path, *args, **kwargs):
                st = real_stat(path, *args, **kwargs)
                if os.path.abspath(str(path)) == os.path.abspath(src_db):
                    calls["n"] += 1
                    if calls["n"] == 1:
                        return mock.Mock(
                            st_ino=st.st_ino,
                            st_size=st.st_size,
                            st_mtime_ns=st.st_mtime_ns + 1000,
                        )
                return st

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with mock.patch("wxarchive.sqlcipher.os.stat", side_effect=flaky_stat):
                    res = sqlcipher.decrypt_file(src_db, dst_retry_ok, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertEqual(caught, [])
            con = sqlite3.connect(dst_retry_ok)
            bodies = [r[0] for r in con.execute("SELECT body FROM msg").fetchall()]
            con.close()
            self.assertIn("wal-committed-row", bodies)

            # 3) 活库主库 stat 持续变动超次后放弃 WAL 合并、发告警并安全回退主库
            dst_retry_fb = os.path.join(d, "retry_fb.db")
            bump = {"n": 0}

            def always_changing_stat(path, *args, **kwargs):
                st = real_stat(path, *args, **kwargs)
                if os.path.abspath(str(path)) == os.path.abspath(src_db):
                    bump["n"] += 1
                    return mock.Mock(
                        st_ino=st.st_ino,
                        st_size=st.st_size,
                        st_mtime_ns=st.st_mtime_ns + bump["n"] * 1000,
                    )
                return st

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with mock.patch("wxarchive.sqlcipher.os.stat", side_effect=always_changing_stat):
                    res = sqlcipher.decrypt_file(src_db, dst_retry_fb, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertEqual(bump["n"], 3)  # 初始 1 次 + 重试 2 次
            self.assertTrue(any("WAL" in str(w.message) for w in caught))
            con = sqlite3.connect(dst_retry_fb)
            bodies = [r[0] for r in con.execute("SELECT body FROM msg").fetchall()]
            con.close()
            self.assertEqual(len(bodies), 35)
            self.assertNotIn("wal-committed-row", bodies)

    def test_symlink_rejection_and_checksum_hmac_input_guards(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, _ = self._make_encrypted_pair(d)
            real_wal = src_db + "-wal"

            # 1) decrypt_file 与 test_key 拦截 .db 软链
            db_link = os.path.join(d, "link.db")
            os.symlink(src_db, db_link)
            self.assertFalse(sqlcipher.test_key(db_link, self.raw_key, rounds=self.rounds))
            res_link = sqlcipher.decrypt_file(
                db_link, os.path.join(d, "out_link.db"), self.raw_key, rounds=self.rounds
            )
            self.assertTrue(res_link.startswith("err:"), f"unexpected: {res_link!r}")

            # 2) decrypt_storage 跳过 .db 软链
            stor_in = os.path.join(d, "stor_in")
            stor_out = os.path.join(d, "stor_out")
            os.makedirs(stor_in, exist_ok=True)
            os.symlink(src_db, os.path.join(stor_in, "linked.db"))
            ok_cnt, failed = sqlcipher.decrypt_storage(
                stor_in, stor_out, self.raw_key, rounds=self.rounds, verbose=False
            )
            self.assertEqual(ok_cnt, 0)
            self.assertEqual(failed, [])
            self.assertFalse(os.path.exists(os.path.join(stor_out, "linked.db")))

            # 3) -wal 软链拒绝合并并发告警回退主库
            wal_sym_dir = os.path.join(d, "wal_sym")
            os.makedirs(wal_sym_dir, exist_ok=True)
            src_copy = os.path.join(wal_sym_dir, "main.db")
            with open(src_db, "rb") as sf, open(src_copy, "wb") as df:
                df.write(sf.read())
            os.symlink(real_wal, src_copy + "-wal")
            dst_wal_sym = os.path.join(wal_sym_dir, "out.db")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                res = sqlcipher.decrypt_file(src_copy, dst_wal_sym, self.raw_key, rounds=self.rounds)
            self.assertEqual(res, "ok")
            self.assertTrue(any("WAL" in str(w.message) for w in caught))
            con = sqlite3.connect(dst_wal_sym)
            bodies = [r[0] for r in con.execute("SELECT body FROM msg").fetchall()]
            con.close()
            self.assertEqual(len(bodies), 35)
            self.assertNotIn("wal-committed-row", bodies)

            # 4) _wal_checksum 非 8 B 对齐抛出 ValueError
            for bad_len in (1, 7, 9, 15):
                with self.assertRaises(ValueError):
                    sqlcipher._wal_checksum(b"\x00" * bad_len, 0, 0, "<II")

            # 5) _verify_page_hmac 长度与 page_no 边界校验
            self.assertFalse(sqlcipher._verify_page_hmac(self.mac_key, b"\x00" * 100, 1))
            self.assertFalse(sqlcipher._verify_page_hmac(self.mac_key, b"\x00" * sqlcipher.PAGE, 0))
            self.assertFalse(
                sqlcipher._verify_page_hmac(self.mac_key, b"\x00" * sqlcipher.PAGE, 0x100000000)
            )

    def test_decrypt_storage_skips_fts_dbs_and_symlink_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            plain_src_dir = os.path.join(d, "plain_src")
            os.makedirs(plain_src_dir, exist_ok=True)
            plain_db, _ = _build_plain_db_and_wal(plain_src_dir)
            valid_src, _ = self._encrypt_plain_db_and_wal(d, plain_db, None, name="valid_tpl")
            with open(valid_src, "rb") as f:
                valid_enc_bytes = f.read()

            # 构造合法 HMAC 但 B-tree 损坏的密文，若未被跳过必触发 err:corrupt:*
            corrupt_plain = bytearray(plain_db)
            corrupt_plain[sqlcipher.PAGE : sqlcipher.PAGE + 256] = b"\xFF" * 256
            corrupt_src, _ = self._encrypt_plain_db_and_wal(
                d, bytes(corrupt_plain), None, name="corrupt_tpl"
            )
            with open(corrupt_src, "rb") as f:
                corrupt_enc_bytes = f.read()

            stor_in = os.path.join(d, "db_storage")
            stor_out = os.path.join(d, "decrypted")
            valid_rels = [
                os.path.join("message", "message_0.db"),
                os.path.join("contact", "contact.db"),
                os.path.join("misc", "drafts.db"),
                os.path.join("misc", "EXTRA.DB"),
            ]
            for rel in valid_rels:
                dst_p = os.path.join(stor_in, rel)
                os.makedirs(os.path.dirname(dst_p), exist_ok=True)
                with open(dst_p, "wb") as f:
                    f.write(valid_enc_bytes)

            fts_payloads = {
                os.path.join("contact", "contact_fts.db"): corrupt_enc_bytes,
                os.path.join("message", "message_fts.db"): b"\x99" * 1024,
                os.path.join("favorite", "favorite_fts.db"): b"\xAA" * sqlcipher.PAGE,
                os.path.join("message", "message_fts_0.db"): corrupt_enc_bytes,
                "fts.db": b"\xBB" * 512,
                os.path.join("contact", "CONTACT_FTS.DB"): b"\xCC" * 512,
            }
            for rel, payload in fts_payloads.items():
                dst_p = os.path.join(stor_in, rel)
                os.makedirs(os.path.dirname(dst_p), exist_ok=True)
                with open(dst_p, "wb") as f:
                    f.write(payload)

            # 内部软链接子目录指向外部合法库，必须忽略不跟随
            outside_dir = os.path.join(d, "outside_dir")
            os.makedirs(outside_dir, exist_ok=True)
            with open(os.path.join(outside_dir, "secret.db"), "wb") as f:
                f.write(valid_enc_bytes)
            os.symlink(outside_dir, os.path.join(stor_in, "linked_subdir"))

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok_cnt, failed = sqlcipher.decrypt_storage(
                    stor_in, stor_out, self.raw_key, rounds=self.rounds, verbose=True
                )
            output_text = buf.getvalue()

            self.assertEqual(ok_cnt, len(valid_rels))
            self.assertEqual(failed, [])
            self.assertNotIn("FAIL", output_text)

            actual_rels = set()
            for base, _, files in os.walk(stor_out):
                for name in files:
                    actual_rels.add(os.path.relpath(os.path.join(base, name), stor_out))
            self.assertEqual(actual_rels, set(valid_rels))

            for rel in valid_rels:
                out_p = os.path.join(stor_out, rel)
                self.assertEqual(stat.S_IMODE(os.stat(out_p).st_mode), 0o600)
                con = sqlite3.connect(out_p)
                try:
                    self.assertEqual(con.execute("PRAGMA quick_check(1)").fetchall(), [("ok",)])
                finally:
                    con.close()

            # db_storage 自身为软链接时直接返回 (0, []) 且不生成产物
            stor_link = os.path.join(d, "db_storage_link")
            stor_link_out = os.path.join(d, "decrypted_from_link")
            os.symlink(stor_in, stor_link)
            ok_link, failed_link = sqlcipher.decrypt_storage(
                stor_link, stor_link_out, self.raw_key, rounds=self.rounds, verbose=False
            )
            self.assertEqual((ok_link, failed_link), (0, []))
            self.assertFalse(os.path.exists(stor_link_out))

    def test_diagnose_db_file_and_key_variants_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, _ = self._make_encrypted_pair(d)
            with open(src_db + "-shm", "wb") as f:
                f.write(b"\x00" * 64)

            # 1) 正常密文库 + 正确密钥 + WAL/SHM 检测
            d_nokey = sqlcipher.diagnose_db_file(src_db)
            self.assertEqual(d_nokey["format"], "sqlcipher")
            self.assertEqual(d_nokey["reason"], "no_key")
            self.assertFalse(d_nokey["key_checked"])
            self.assertFalse(d_nokey["key_ok"])
            self.assertTrue(d_nokey["has_wal"])
            self.assertGreater(d_nokey["wal_size"], 0)
            self.assertTrue(d_nokey["has_shm"])
            self.assertGreater(d_nokey["size"], 0)

            d_ok = sqlcipher.diagnose_key(src_db, self.raw_key, rounds=self.rounds)
            self.assertTrue(d_ok["ok"])
            self.assertTrue(d_ok["key_ok"])
            self.assertEqual(d_ok["format"], "sqlcipher")
            self.assertEqual(d_ok["reason"], "ok")
            self.assertEqual(d_ok["rounds"], self.rounds)
            self.assertNotIn(self.raw_key.hex(), repr(d_ok).lower())
            self.assertNotIn("base-0-", repr(d_ok))

            # 2) 错误密钥 -> badkey
            wrong_key = bytes.fromhex("ff" * 32)
            d_bad = sqlcipher.diagnose_key(src_db, wrong_key, rounds=self.rounds)
            self.assertFalse(d_bad["ok"])
            self.assertEqual(d_bad["format"], "sqlcipher")
            self.assertEqual(d_bad["reason"], "badkey")
            self.assertNotIn(wrong_key.hex(), repr(d_bad).lower())

            # 3) Page 1 HMAC 篡改 -> hmac_fail（页头结构仍合法但 HMAC 失败）
            hmac_bad_db = os.path.join(d, "hmac_bad.db")
            with open(src_db, "rb") as f:
                tampered = bytearray(f.read())
            tampered[sqlcipher.PAGE - 1] ^= 0x80
            with open(hmac_bad_db, "wb") as f:
                f.write(tampered)
            d_hmac = sqlcipher.diagnose_key(hmac_bad_db, self.raw_key, rounds=self.rounds)
            self.assertFalse(d_hmac["ok"])
            self.assertEqual(d_hmac["format"], "sqlcipher")
            self.assertEqual(d_hmac["reason"], "hmac_fail")
            self.assertNotIn(self.raw_key.hex(), repr(d_hmac).lower())

            # 4) 明文 SQLite -> format=sqlite, reason=plaintext
            plain_db = os.path.join(d, "plain.db")
            con = sqlite3.connect(plain_db)
            con.execute("CREATE TABLE t(a TEXT)")
            con.execute("INSERT INTO t(a) VALUES ('SECRET_CHAT_TEXT_XYZ')")
            con.commit()
            con.close()
            d_plain = sqlcipher.diagnose_key(plain_db, self.raw_key, rounds=self.rounds)
            self.assertFalse(d_plain["ok"])
            self.assertEqual(d_plain["format"], "sqlite")
            self.assertEqual(d_plain["reason"], "plaintext")
            self.assertNotIn("SECRET_CHAT_TEXT_XYZ", repr(d_plain))

            # 5) 空文件 -> format=empty, reason=empty
            empty_db = os.path.join(d, "empty.db")
            with open(empty_db, "wb"):
                pass
            d_empty = sqlcipher.diagnose_db_file(empty_db, raw_key=self.raw_key, rounds=self.rounds)
            self.assertEqual(d_empty["format"], "empty")
            self.assertEqual(d_empty["reason"], "empty")
            self.assertEqual(d_empty["size"], 0)

            # 6) 截断文件 -> format=truncated, reason=truncated
            trunc_db = os.path.join(d, "trunc.db")
            with open(trunc_db, "wb") as f:
                f.write(b"\x55" * 1024)
            d_trunc = sqlcipher.diagnose_db_file(trunc_db, raw_key=self.raw_key, rounds=self.rounds)
            self.assertEqual(d_trunc["format"], "truncated")
            self.assertEqual(d_trunc["reason"], "truncated")
            self.assertEqual(d_trunc["size"], 1024)

            # 7) 不可读（不存在与软链接）-> format=unreadable, reason=unreadable
            d_miss = sqlcipher.diagnose_db_file(os.path.join(d, "no_such.db"), raw_key=self.raw_key)
            self.assertEqual(d_miss["format"], "unreadable")
            self.assertEqual(d_miss["reason"], "unreadable")
            self.assertTrue(d_miss["error"])

            link_db = os.path.join(d, "sym.db")
            os.symlink(src_db, link_db)
            d_link = sqlcipher.diagnose_db_file(link_db, raw_key=self.raw_key)
            self.assertEqual(d_link["format"], "unreadable")
            self.assertEqual(d_link["reason"], "unreadable")
            self.assertTrue(d_link["error"])

    def test_is_archive_core_db_and_decrypt_storage_only_core_prune_stale(self):
        from wxarchive import paths as wx_paths

        for rel in (
            "message/message_0.db",
            "message/message_12.db",
            "message\\message_3.db",
            "contact/contact.db",
            "session/session.db",
            "hardlink/hardlink.db",
        ):
            self.assertTrue(wx_paths.is_archive_core_db(rel), msg=rel)

        for rel in (
            "",
            "sns/sns.db",
            "favorite/favorite.db",
            "head_image/head_image.db",
            "message/message_fts.db",
            "message/message_fts_0.db",
            "message/message_.db",
            "message/message_abc.db",
            "message/sub/message_0.db",
            "extra/contact/contact.db",
            "../contact/contact.db",
            "contact/contact.db.bak",
            "misc/other.db",
        ):
            self.assertFalse(wx_paths.is_archive_core_db(rel), msg=rel)

        with tempfile.TemporaryDirectory() as d:
            plain_src_dir = os.path.join(d, "plain_src")
            os.makedirs(plain_src_dir, exist_ok=True)
            plain_db, _ = _build_plain_db_and_wal(plain_src_dir)
            valid_src, _ = self._encrypt_plain_db_and_wal(d, plain_db, None, name="core_tpl")
            with open(valid_src, "rb") as f:
                valid_enc = f.read()

            stor_in = os.path.join(d, "db_storage")
            stor_out = os.path.join(d, "decrypted")
            old_ns = (int(time.time()) - 10) * 1_000_000_000

            core_rels = [
                os.path.join("message", "message_0.db"),
                os.path.join("message", "message_12.db"),
                os.path.join("contact", "contact.db"),
                os.path.join("session", "session.db"),
                os.path.join("hardlink", "hardlink.db"),
            ]
            extra_rels = [
                os.path.join("sns", "sns.db"),
                os.path.join("favorite", "favorite.db"),
                os.path.join("misc", "other.db"),
            ]
            for rel in core_rels + extra_rels:
                p = os.path.join(stor_in, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(valid_enc)
                os.utime(p, ns=(old_ns, old_ns))

            # 预置待清理的历史无关/已删库、保留的非 .db 文件与外部软链（绝不跟随或删除软链）
            outside_target = os.path.join(d, "outside.db")
            with open(outside_target, "wb") as f:
                f.write(b"outside-sentinel")
            for stale_rel in (
                os.path.join("sns", "sns.db"),
                os.path.join("favorite", "favorite.db"),
                os.path.join("message", "message_99.db"),
                os.path.join("deep", "nested", "old.db"),
            ):
                sp = os.path.join(stor_out, stale_rel)
                os.makedirs(os.path.dirname(sp), exist_ok=True)
                with open(sp, "wb") as f:
                    f.write(b"stale")
            keep_txt = os.path.join(stor_out, "keep_dir", "note.txt")
            os.makedirs(os.path.dirname(keep_txt), exist_ok=True)
            with open(keep_txt, "wb") as f:
                f.write(b"keep")
            sym_db = os.path.join(stor_out, "sym_dir", "linked.db")
            os.makedirs(os.path.dirname(sym_db), exist_ok=True)
            os.symlink(outside_target, sym_db)

            ok1, failed1 = sqlcipher.decrypt_storage(
                stor_in, stor_out, self.raw_key, rounds=self.rounds,
                verbose=False, only_core=True, prune_stale=True,
            )
            self.assertEqual(ok1, len(core_rels))
            self.assertEqual(failed1, [])

            # 仅存在 4 类核心库 + 预置的非 .db 与软链（无隐藏清单文件）
            actual_files = set()
            for base, _, files in os.walk(stor_out, followlinks=False):
                for name in files:
                    self.assertFalse(name.startswith("."), msg=f"unexpected hidden file: {name}")
                    actual_files.add(os.path.relpath(os.path.join(base, name), stor_out))
            self.assertEqual(
                actual_files,
                set(core_rels) | {os.path.join("keep_dir", "note.txt"), os.path.join("sym_dir", "linked.db")},
            )
            self.assertFalse(os.path.exists(os.path.join(stor_out, "sns")))
            self.assertFalse(os.path.exists(os.path.join(stor_out, "favorite")))
            self.assertFalse(os.path.exists(os.path.join(stor_out, "deep")))
            with open(outside_target, "rb") as f:
                self.assertEqual(f.read(), b"outside-sentinel")

            # 二次运行：全部未变动核心库跳过写盘，st_ino 不变且仍计入 ok
            inodes_before = {rel: os.stat(os.path.join(stor_out, rel)).st_ino for rel in core_rels}
            with mock.patch("wxarchive.sqlcipher.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not write tmp")):
                ok2, failed2 = sqlcipher.decrypt_storage(
                    stor_in, stor_out, self.raw_key, rounds=self.rounds,
                    verbose=False, only_core=True, prune_stale=True,
                )
            self.assertEqual(ok2, len(core_rels))
            self.assertEqual(failed2, [])
            inodes_after = {rel: os.stat(os.path.join(stor_out, rel)).st_ino for rel in core_rels}
            self.assertEqual(inodes_after, inodes_before)

    def test_decrypt_file_incremental_skip_and_invalidation(self):
        with tempfile.TemporaryDirectory() as d:
            src_db, dst_db = self._make_encrypted_pair(d)
            wal_path = src_db + "-wal"
            with open(wal_path, "rb") as f:
                orig_wal = f.read()
            os.remove(wal_path)

            t_base = (int(time.time()) - 20) * 1_000_000_000
            t_wal_1 = t_base + 5_000_000_000
            t_wal_2 = t_base + 8_000_000_000
            t_main_2 = t_base + 12_000_000_000
            os.utime(src_db, ns=(t_base, t_base))

            # 1) 首次解密对齐 mtime_ns
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st1 = os.stat(dst_db)
            self.assertEqual(st1.st_mtime_ns, t_base)

            # 2) 静置满 2 秒且未变动：跳过重解与临时文件写入，st_ino 不变
            with mock.patch("wxarchive.sqlcipher.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not write tmp")):
                self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(os.stat(dst_db).st_ino, st1.st_ino)

            # 3) 2 秒静置窗口内新建/修改：绝不跳过
            now_ns = time.time_ns()
            os.utime(src_db, ns=(now_ns, now_ns))
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_fresh = os.stat(dst_db)
            self.assertNotEqual(st_fresh.st_ino, st1.st_ino)
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_fresh2 = os.stat(dst_db)
            self.assertNotEqual(st_fresh2.st_ino, st_fresh.st_ino)

            # 复原为静置时间并重新基线化
            os.utime(src_db, ns=(t_base, t_base))
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_base = os.stat(dst_db)
            self.assertEqual(st_base.st_mtime_ns, t_base)

            # 4) 新增 -wal：立即重解合并 WAL 并对齐为 wal mtime_ns
            with open(wal_path, "wb") as f:
                f.write(orig_wal)
            os.utime(wal_path, ns=(t_wal_1, t_wal_1))
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_wal1 = os.stat(dst_db)
            self.assertNotEqual(st_wal1.st_ino, st_base.st_ino)
            self.assertEqual(st_wal1.st_mtime_ns, t_wal_1)
            con = sqlite3.connect(dst_db)
            self.assertIn("wal-committed-row", [r[0] for r in con.execute("SELECT body FROM msg").fetchall()])
            con.close()

            # 5) -wal 未变动且静置满 2 秒：跳过重解，st_ino 不变
            with mock.patch("wxarchive.sqlcipher.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not write tmp")):
                self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            self.assertEqual(os.stat(dst_db).st_ino, st_wal1.st_ino)

            # 6) -wal 追加/修改（mtime 变化）：立即重解
            os.utime(wal_path, ns=(t_wal_2, t_wal_2))
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_wal2 = os.stat(dst_db)
            self.assertNotEqual(st_wal2.st_ino, st_wal1.st_ino)
            self.assertEqual(st_wal2.st_mtime_ns, t_wal_2)

            # 7) 删除 -wal：立即重解并回退为仅含主库内容
            os.remove(wal_path)
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_nowal = os.stat(dst_db)
            self.assertNotEqual(st_nowal.st_ino, st_wal2.st_ino)
            self.assertEqual(st_nowal.st_mtime_ns, t_base)
            con = sqlite3.connect(dst_db)
            self.assertNotIn("wal-committed-row", [r[0] for r in con.execute("SELECT body FROM msg").fetchall()])
            con.close()

            # 8) 主库修改（mtime 变化）：立即重解
            os.utime(src_db, ns=(t_main_2, t_main_2))
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            st_main2 = os.stat(dst_db)
            self.assertNotEqual(st_main2.st_ino, st_nowal.st_ino)
            self.assertEqual(st_main2.st_mtime_ns, t_main_2)

            # 9) dst 被篡改为非 SQLite 文件但时间戳与大小匹配：不得跳过，必须重解修复
            with open(dst_db, "wb") as f:
                f.write(b"\x00" * os.path.getsize(src_db))
            os.utime(dst_db, ns=(t_main_2, t_main_2))
            self.assertEqual(sqlcipher.decrypt_file(src_db, dst_db, self.raw_key, rounds=self.rounds), "ok")
            self.assertTrue(sqlcipher.looks_like_sqlite(dst_db))


class MediaTest(unittest.TestCase):
    def test_v0_xor_png_jpg_gif_with_and_without_key(self):
        samples = [
            ("png", b"\x89PNG\r\n\x1a\n" + b"\x00\x01\x02\x03" * 8, 0x37),
            ("jpg", b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF\x00\x01" + b"\xab" * 10, 0x5A),
            ("gif", b"GIF89a" + b"\x01\x00\x01\x00\x80\x00\x00" + b"\x00" * 8, 0xC3),
        ]
        mkey = media.MediaKey(aes=b"0123456789abcdef", xor=0x11, code=17, wxid="wxid_test")
        with tempfile.TemporaryDirectory() as d:
            for expected_ext, plain, xor_k in samples:
                src = os.path.join(d, f"sample_{expected_ext}.dat")
                with open(src, "wb") as f:
                    f.write(bytes(b ^ xor_k for b in plain))

                for label, k in (("nokey", None), ("withkey", mkey)):
                    out_dir = os.path.join(d, f"out_{label}")
                    saved = media.save_image(src, out_dir, k, name=f"img_{expected_ext}")
                    self.assertIsNotNone(saved)
                    self.assertTrue(saved.endswith("." + expected_ext))
                    with open(saved, "rb") as f:
                        self.assertEqual(f.read(), plain)

    def test_v0_rejects_random_binary_and_invalid_jpeg_marker(self):
        with tempfile.TemporaryDirectory() as d:
            # 仅前 3 字节异或后像 JPEG，但第 4 字节异或后不是 0xC0..0xFE
            bad_jpg = bytes(b ^ 0x22 for b in (b"\xff\xd8\xff\x01" + b"not-a-jpeg-body"))
            p1 = os.path.join(d, "bad_jpg.dat")
            with open(p1, "wb") as f:
                f.write(bad_jpg)
            _, ext1 = media.decrypt_dat(p1, None)
            self.assertEqual(ext1, "bin")

            # GIF8xx（非 GIF87a/GIF89a）不应被误判为 gif
            bad_gif = bytes(b ^ 0x44 for b in b"GIF81zabcdefgh")
            p2 = os.path.join(d, "bad_gif.dat")
            with open(p2, "wb") as f:
                f.write(bad_gif)
            _, ext2 = media.decrypt_dat(p2, None)
            self.assertEqual(ext2, "bin")

    def test_v2_truncated_or_missing_key_returns_none_safely(self):
        mkey = media.MediaKey(aes=b"0123456789abcdef", xor=0x11, code=17, wxid="wxid_test")
        with tempfile.TemporaryDirectory() as d:
            # 截断的 V2 .dat（声称 aes_size=1024，但总长只有 40 字节）
            trunc = os.path.join(d, "trunc.dat")
            with open(trunc, "wb") as f:
                f.write(media.V2_SIG + struct.pack("<II", 1024, 100) + b"\x01" + b"\x00" * 25)
            with self.assertRaises(ValueError):
                media.decrypt_dat(trunc, mkey)
            self.assertIsNone(media.save_image(trunc, os.path.join(d, "out"), mkey))

            # 非 16 对齐 aes_size
            misaligned = os.path.join(d, "mis.dat")
            with open(misaligned, "wb") as f:
                f.write(media.V2_SIG + struct.pack("<II", 15, 0) + b"\x01" + b"\x00" * 40)
            with self.assertRaises(ValueError):
                media.decrypt_dat(misaligned, mkey)
            self.assertIsNone(media.save_image(misaligned, os.path.join(d, "out"), mkey))

            # 合法结构 V2 .dat 但 key=None 时安全返回 None
            valid_v2 = os.path.join(d, "valid_v2.dat")
            with open(valid_v2, "wb") as f:
                f.write(media.V2_SIG + struct.pack("<II", 16, 4) + b"\x01" + b"\x00" * 36)
            with self.assertRaises(ValueError):
                media.decrypt_dat(valid_v2, None)
            self.assertIsNone(media.save_image(valid_v2, os.path.join(d, "out"), None))

    def test_find_image_variants_no_mtime_guess_and_skips_rec(self):
        ts = 1700000000
        month = media._month_dir(ts)
        with tempfile.TemporaryDirectory() as d:
            acc = _DummyAccount(d)
            img_dir = os.path.join(d, "talker1", month, "Img")
            os.makedirs(img_dir, exist_ok=True)
            other = os.path.join(img_dir, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.dat")
            with open(other, "wb") as f:
                f.write(b"other-img")
            os.utime(other, (ts + 1, ts + 1))

            # 目标 Hash 不存在，同目录 mtime 相差 1 秒的其他 .dat 不得被命中
            self.assertEqual(
                media.find_image_variants(acc, "talker1", ts, ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]),
                [],
            )
            self.assertEqual(media.find_image_variants(acc, "talker1", ts, []), [])

            # 当月 Img 不存在退回会话目录时，跳过 Rec 子目录，仅命中非 Rec 中的明确 Hash
            rec_dir = os.path.join(d, "talker2", "Rec", "abcd1234abcd1234", "Img")
            os.makedirs(rec_dir, exist_ok=True)
            rec_file = os.path.join(rec_dir, "cccccccccccccccccccccccccccccccc.dat")
            with open(rec_file, "wb") as f:
                f.write(b"from-rec")
            self.assertEqual(
                media.find_image_variants(acc, "talker2", ts, ["cccccccccccccccccccccccccccccccc"]),
                [],
            )

            other_month_dir = os.path.join(d, "talker2", "2020-01", "Img")
            os.makedirs(other_month_dir, exist_ok=True)
            hit_file = os.path.join(other_month_dir, "cccccccccccccccccccccccccccccccc_h.dat")
            with open(hit_file, "wb") as f:
                f.write(b"from-img")
            self.assertEqual(
                media.find_image_variants(acc, "talker2", ts, ["cccccccccccccccccccccccccccccccc"]),
                [hit_file],
            )

    def test_find_file_rejects_traversal_symlinks_and_dirs(self):
        ts = 1700000000
        month = media._month_dir(ts)
        with tempfile.TemporaryDirectory() as d:
            outside_dir = os.path.join(d, "outside_dir")
            os.makedirs(outside_dir, exist_ok=True)
            outside = os.path.join(d, "outside.txt")
            with open(outside, "wb") as f:
                f.write(b"secret")
            outside_in_dir = os.path.join(outside_dir, "inside_dir_link.txt")
            with open(outside_in_dir, "wb") as f:
                f.write(b"secret2")

            acc_root = os.path.join(d, "xwechat_files", "wxid_test")
            acc = Account(root=acc_root, container=d, wxid="wxid_test")
            m_dir = os.path.join(acc.file_dir, month)
            os.makedirs(m_dir, exist_ok=True)

            good = os.path.join(m_dir, "report.pdf")
            with open(good, "wb") as f:
                f.write(b"pdf")
            os.makedirs(os.path.join(m_dir, "subdir"), exist_ok=True)
            os.symlink(outside, os.path.join(m_dir, "link_out.txt"))
            os.symlink(good, os.path.join(m_dir, "link_in.pdf"))
            os.symlink(outside_dir, os.path.join(acc.file_dir, "dir_link"))

            self.assertEqual(media.find_file(acc, "report.pdf", ts), good)
            for bad in (
                "",
                ".",
                "..",
                "/etc/passwd",
                outside,
                "../outside.txt",
                "../../report.pdf",
                f"{month}/report.pdf",
                "a\\b.txt",
                "bad\x00name",
                "subdir",
                "link_out.txt",
                "link_in.pdf",
                "inside_dir_link.txt",
            ):
                self.assertIsNone(media.find_file(acc, bad, ts), f"should reject {bad!r}")

    def test_rec_index_load_hardlink_blocks_out_of_bounds_and_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            outside = os.path.join(d, "secret.dat")
            with open(outside, "wb") as f:
                f.write(b"outside")
            acc_root = os.path.join(d, "xwechat_files", "wxid_test")
            acc = Account(root=acc_root, container=d, wxid="wxid_test")
            valid_dir = os.path.join(acc.attach_dir, "u1", "u2", "Img")
            os.makedirs(valid_dir, exist_ok=True)
            valid_file = os.path.join(valid_dir, "good.dat")
            with open(valid_file, "wb") as f:
                f.write(b"good")
            sym_file = os.path.join(valid_dir, "sym.dat")
            os.symlink(outside, sym_file)

            dec_dir = os.path.join(d, "dec")
            os.makedirs(os.path.join(dec_dir, "hardlink"), exist_ok=True)
            hl_db = os.path.join(dec_dir, "hardlink", "hardlink.db")
            con = sqlite3.connect(hl_db)
            con.execute("CREATE TABLE dir2id(rowid INTEGER PRIMARY KEY, username TEXT)")
            con.execute(
                "CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, dir1 INTEGER, dir2 INTEGER)"
            )
            con.execute("INSERT INTO dir2id VALUES(1, 'u1'), (2, 'u2'), (3, '..'), (4, '.')")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_good', 'good.dat', 1, 2)")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_sym', 'sym.dat', 1, 2)")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_trav', '../../../secret.dat', 1, 2)")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_dir', '../outside', 3, 4)")
            con.commit()
            con.close()

            idx = media.RecIndex(acc, dec_dir)
            self.assertEqual(idx.hardlink_img.get("m_good"), [valid_file])
            self.assertNotIn("m_sym", idx.hardlink_img)
            self.assertNotIn("m_trav", idx.hardlink_img)
            self.assertNotIn("m_dir", idx.hardlink_img)

    def test_wxgf_to_image_timeout_and_failure_cleanup_with_save_image_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            out_noext = os.path.join(d, "sample")
            wxgf_payload = b"wxgf\x00\x00\x00\x01\x40\x01\x02\x03"

            def fake_timeout(*args, **kwargs):
                with open(out_noext + ".png", "wb") as f:
                    f.write(b"")
                raise subprocess.TimeoutExpired(cmd="ffmpeg", timeout=kwargs.get("timeout", 15))

            with mock.patch("wxarchive.media.shutil.which", return_value="/usr/bin/ffmpeg"):
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_timeout) as m_run:
                    self.assertIsNone(media.wxgf_to_image(wxgf_payload, out_noext, timeout=5))
                    self.assertEqual(m_run.call_args.kwargs["stdin"], subprocess.DEVNULL)
                    self.assertEqual(m_run.call_args.kwargs["timeout"], 5)
                self.assertFalse(os.path.exists(out_noext + ".hevc"))
                self.assertFalse(os.path.exists(out_noext + ".png"))

                def fake_fail(*args, **kwargs):
                    with open(out_noext + ".png", "wb") as f:
                        f.write(b"partial")
                    return subprocess.CompletedProcess(args[0], 1)

                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_fail):
                    self.assertIsNone(media.wxgf_to_image(wxgf_payload, out_noext))
                self.assertFalse(os.path.exists(out_noext + ".hevc"))
                self.assertFalse(os.path.exists(out_noext + ".png"))

                # save_image 退化保存 .wxgf
                mkey = media.MediaKey(aes=b"0123456789abcdef", xor=0x11, code=17, wxid="wxid_test")
                aes_pt = wxgf_payload.ljust(16, b"\x00")
                ct = AES.new(mkey.aes, AES.MODE_ECB).encrypt(aes_pt + b"\x10" * 16)
                v2_src = os.path.join(d, "src.dat")
                with open(v2_src, "wb") as f:
                    f.write(media.V2_SIG + struct.pack("<II", 16, 0) + b"\x01" + ct)
                out_dir = os.path.join(d, "out")
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_timeout):
                    saved = media.save_image(v2_src, out_dir, mkey, name="fallback")
                self.assertEqual(saved, os.path.join(out_dir, "fallback.wxgf"))
                self.assertTrue(os.path.isfile(saved))
                self.assertFalse(os.path.exists(os.path.join(out_dir, "fallback.hevc")))
                self.assertFalse(os.path.exists(os.path.join(out_dir, "fallback.png")))

    def test_webp_v2_v0_derive_key_and_non_webp_riff_rejection(self):
        webp_plain = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x11\x22\x33\x44" * 4
        wav_plain = b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x11\x22\x33\x44" * 4
        self.assertEqual(media.detect_ext(webp_plain), "webp")
        self.assertEqual(media.detect_ext(wav_plain), "bin")
        self.assertEqual(media.detect_ext(b"GIF87a123456"), "gif")
        self.assertEqual(media.detect_ext(b"GIF89a123456"), "gif")
        self.assertEqual(media.detect_ext(b"GIF81z123456"), "bin")

        with tempfile.TemporaryDirectory() as d:
            # 1) V0 单字节 XOR WebP 与 RIFF....WAVE 防误判
            v0_webp = os.path.join(d, "v0_webp.dat")
            with open(v0_webp, "wb") as f:
                f.write(bytes(b ^ 0x5A for b in webp_plain))
            pt, ext = media.decrypt_dat(v0_webp, None)
            self.assertEqual(ext, "webp")
            self.assertEqual(pt, webp_plain)

            v0_wav = os.path.join(d, "v0_wav.dat")
            with open(v0_wav, "wb") as f:
                f.write(bytes(b ^ 0x5A for b in wav_plain))
            _, ext_wav = media.decrypt_dat(v0_wav, None)
            self.assertEqual(ext_wav, "bin")

            # 2) 纯 WebP 样本下的 V2 解密与 derive_media_key
            acc_root = os.path.join(d, "xwechat_files", "wxid_webp_9999")
            code = 1234567
            kv_file = os.path.join(acc_root, f"key_{code}_1234567890.data")
            os.makedirs(acc_root, exist_ok=True)
            with open(kv_file, "wb") as f:
                f.write(b"x")
            acc = Account(root=acc_root, container=d, wxid="wxid_webp_9999", kvcomm_files=[kv_file])
            expected_key = media._derive(code, media.clean_wxid(acc.wxid))
            aes_part = AES.new(expected_key.aes, AES.MODE_ECB).encrypt(webp_plain[:16] + b"\x10" * 16)
            xor_part = bytes(b ^ expected_key.xor for b in webp_plain[16:])
            v2_bytes = (
                media.V2_SIG
                + struct.pack("<II", 16, len(xor_part))
                + b"\x01"
                + aes_part
                + xor_part
            )
            img_dir = os.path.join(acc.attach_dir, "t1", "2026-01", "Img")
            os.makedirs(img_dir, exist_ok=True)
            v2_webp = os.path.join(img_dir, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.dat")
            with open(v2_webp, "wb") as f:
                f.write(v2_bytes)

            self.assertTrue(media._test_key(v2_webp, expected_key))
            derived = media.derive_media_key(acc)
            self.assertIsNotNone(derived)
            self.assertEqual(derived.aes, expected_key.aes)
            pt2, ext2 = media.decrypt_dat(v2_webp, derived)
            self.assertEqual(ext2, "webp")
            self.assertEqual(pt2, webp_plain)

    def test_wxgf_to_image_skips_fake_header_supports_3byte_and_preserves_existing_png(self):
        with tempfile.TemporaryDirectory() as d:
            # 1) 容器头含伪 \x00\x00\x00\x01\xff，后接 3 字节起始码 \x00\x00\x01\x40 (VPS NAL=32)
            payload_3byte = b"wxgf\x00\x00\x00\x01\xff\xee\xdd\x00\x00\x01\x40\x01\x02\x03"
            out_noext = os.path.join(d, "hevc3")
            seen_hevc = []

            def fake_ok(cmd, **kwargs):
                hevc_path = cmd[cmd.index("-i") + 1]
                out_png = cmd[-1]
                with open(hevc_path, "rb") as fh:
                    seen_hevc.append(fh.read())
                with open(out_png, "wb") as fh:
                    fh.write(b"\x89PNG\r\n\x1a\nOK")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("wxarchive.media.shutil.which", return_value="/usr/bin/ffmpeg"):
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_ok):
                    res = media.wxgf_to_image(payload_3byte, out_noext)
            self.assertEqual(res, out_noext + ".png")
            self.assertEqual(len(seen_hevc), 1)
            # 3 字节起始码应补齐为 4 字节 \x00\x00\x00\x01 且精准越过伪头
            self.assertEqual(seen_hevc[0], b"\x00\x00\x00\x01\x40\x01\x02\x03")
            self.assertFalse(os.path.exists(out_noext + ".hevc"))
            self.assertFalse(os.path.exists(out_noext + ".wxgf_tmp.png"))

            # 2) 目标 .png 已存在时，ffmpeg 失败或超时绝不误删旧好图
            with open(out_noext + ".png", "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\nKEEP_GOOD")

            def fake_fail(cmd, **kwargs):
                return subprocess.CompletedProcess(cmd, 1)

            with mock.patch("wxarchive.media.shutil.which", return_value="/usr/bin/ffmpeg"):
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_fail):
                    self.assertIsNone(media.wxgf_to_image(payload_3byte, out_noext))
            self.assertTrue(os.path.isfile(out_noext + ".png"))
            with open(out_noext + ".png", "rb") as fh:
                self.assertEqual(fh.read(), b"\x89PNG\r\n\x1a\nKEEP_GOOD")
            self.assertFalse(os.path.exists(out_noext + ".hevc"))
            self.assertFalse(os.path.exists(out_noext + ".wxgf_tmp.png"))

    def test_find_image_variants_tier_order_cross_month_fallback_and_orphan_hex_talker(self):
        ts = 1700000000
        month = media._month_dir(ts)
        with tempfile.TemporaryDirectory() as d:
            acc_root = os.path.join(d, "xwechat_files", "wxid_test")
            acc = Account(root=acc_root, container=d, wxid="wxid_test")
            talker = "wxid_peer_sort"
            chat_root = acc.chat_attach_dir(talker)
            cur_img = os.path.join(chat_root, month, "Img")
            old_img = os.path.join(chat_root, "2020-01", "Img")
            rec_img = os.path.join(chat_root, "Rec", "abcd1234abcd1234", "Img")
            os.makedirs(cur_img, exist_ok=True)
            os.makedirs(old_img, exist_ok=True)
            os.makedirs(rec_img, exist_ok=True)

            h = "11111111111111111111111111111111"
            p_t = os.path.join(cur_img, h + "_t.dat")
            p_orig = os.path.join(old_img, h + ".dat")
            p_hd = os.path.join(old_img, h + "_h.dat")
            p_rec_hd = os.path.join(rec_img, h + "_h.dat")
            for p in (p_t, p_orig, p_hd, p_rec_hd):
                with open(p, "wb") as f:
                    f.write(b"x")

            # 当月仅命中 _t.dat 时，回退跨月合并并严格按 _h > .dat > _t 排序，同时跳过 Rec
            idx = media.ChatImageIndex()
            got = media.find_image_variants(acc, talker, ts, [h], index=idx)
            self.assertEqual(got, [p_hd, p_orig, p_t])
            self.assertNotIn(p_rec_hd, got)

            # 当月目录非空但未命中目标 Hash 时，同样回退跨月目录
            h2 = "22222222222222222222222222222222"
            p2 = os.path.join(old_img, h2 + ".dat")
            with open(p2, "wb") as f:
                f.write(b"x")
            self.assertEqual(media.find_image_variants(acc, talker, ts, [h2], index=media.ChatImageIndex()), [p2])

            # 32 位小写 hex 孤立 talker 目录回退（不二次 md5）
            orphan_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            orphan_dir = os.path.join(acc.attach_dir, orphan_hex, month, "Img")
            os.makedirs(orphan_dir, exist_ok=True)
            orphan_img = os.path.join(orphan_dir, h + ".dat")
            with open(orphan_img, "wb") as f:
                f.write(b"x")
            self.assertEqual(media.find_image_variants(acc, orphan_hex, ts, [h]), [orphan_img])

    def test_is_safe_regular_file_hardening(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "root")
            sub = os.path.join(root, "sub")
            outside_dir = os.path.join(d, "outside_dir")
            os.makedirs(sub, exist_ok=True)
            os.makedirs(outside_dir, exist_ok=True)

            inside_ok = os.path.join(root, "inside.txt")
            with open(inside_ok, "wb") as f:
                f.write(b"ok")
            # 同名诱饵 escape.txt（用于复现 abspath 词法折叠 sym/../escape.txt 绕过）
            decoy_inside = os.path.join(root, "escape.txt")
            with open(decoy_inside, "wb") as f:
                f.write(b"decoy")
            outside_escape = os.path.join(d, "escape.txt")
            with open(outside_escape, "wb") as f:
                f.write(b"secret")

            os.symlink(outside_dir, os.path.join(root, "sym"))
            rec_dir = os.path.join(root, "Rec")
            os.makedirs(rec_dir, exist_ok=True)
            rec_dat = os.path.join(rec_dir, "rec.dat")
            with open(rec_dat, "wb") as f:
                f.write(b"rec")
            os.symlink(rec_dir, os.path.join(root, "link2rec"))

            # FIFO 管道
            fifo_p = os.path.join(root, "pipe.fifo")
            os.mkfifo(fifo_p)

            # POSIX 硬链接（st_nlink > 1）必须放行
            hardlink_p = os.path.join(sub, "hardlink.txt")
            os.link(inside_ok, hardlink_p)
            self.assertGreater(os.stat(hardlink_p).st_nlink, 1)

            # 1) 拦截 sym/../escape.txt、link2rec/../rec.dat、尾部斜杠、FIFO、中间软链
            self.assertFalse(media._is_safe_regular_file(os.path.join(root, "sym", "..", "escape.txt"), root))
            self.assertFalse(media._is_safe_regular_file(os.path.join(root, "link2rec", "..", "rec.dat"), root))
            self.assertFalse(media._is_safe_regular_file(inside_ok + os.sep, root))
            self.assertFalse(media._is_safe_regular_file(fifo_p, root))
            self.assertFalse(media._is_safe_regular_file(os.path.join(root, "link2rec", "rec.dat"), root))

            # 2) 放行合法常规文件与 POSIX 硬链接
            self.assertTrue(media._is_safe_regular_file(inside_ok, root))
            self.assertTrue(media._is_safe_regular_file(hardlink_p, root))

            # 3) 双向兼容 /var <-> /private/var（或父级软链）
            real_root = os.path.realpath(root)
            real_inside = os.path.realpath(inside_ok)
            self.assertTrue(media._is_safe_regular_file(real_inside, root))
            self.assertTrue(media._is_safe_regular_file(inside_ok, real_root))
            alias_parent = os.path.join(d, "alias_parent")
            os.symlink(real_root, alias_parent)
            self.assertTrue(media._is_safe_regular_file(os.path.join(alias_parent, "inside.txt"), real_root))
            self.assertTrue(media._is_safe_regular_file(real_inside, alias_parent))

            # 4) 相对路径兼容
            orig_cwd = os.getcwd()
            try:
                os.chdir(d)
                self.assertTrue(media._is_safe_regular_file(os.path.join("root", "inside.txt"), "root"))
                self.assertTrue(media._is_safe_regular_file(os.path.join("root", ".", "sub", "hardlink.txt"), "root"))
                self.assertFalse(media._is_safe_regular_file(os.path.join("root", "sym", "..", "escape.txt"), "root"))
            finally:
                os.chdir(orig_cwd)

    def test_save_image_copy_media_and_v2_files_security(self):
        with tempfile.TemporaryDirectory() as d:
            png_a = b"\x89PNG\r\n\x1a\n" + b"AAAA" * 4
            png_b = b"\x89PNG\r\n\x1a\n" + b"BBBB" * 4  # 与 png_a 等长不同内容
            src_a = os.path.join(d, "a.b.dat")
            src_dot = os.path.join(d, ".dat")
            src_b = os.path.join(d, "b.dat")
            with open(src_a, "wb") as f:
                f.write(png_a)
            with open(src_dot, "wb") as f:
                f.write(png_a)
            with open(src_b, "wb") as f:
                f.write(png_b)

            out_dir = os.path.join(d, "out")
            os.makedirs(out_dir, exist_ok=True)

            # 1) 非法 name 抛 ValueError
            for bad_name in ("", ".", "..", "../escape", "/abs/path", "a/b", "a\\b", "bad\x00name", "bad\nname"):
                with self.assertRaises(ValueError, msg=f"save_image should reject {bad_name!r}"):
                    media.save_image(src_a, out_dir, None, name=bad_name)
                with self.assertRaises(ValueError, msg=f"copy_media should reject {bad_name!r}"):
                    media.copy_media(src_a, out_dir, bad_name)

            # 2) 预置目标软链与悬空目标软链均不覆写/不创建外部文件，权限 0o600
            victim = os.path.join(d, "victim.txt")
            with open(victim, "wb") as f:
                f.write(b"KEEP_VICTIM")
            dangling_target = os.path.join(d, "should_not_exist.txt")

            os.symlink(victim, os.path.join(out_dir, "sym_img.png"))
            os.symlink(dangling_target, os.path.join(out_dir, "dang_img.png"))
            p_sym = media.save_image(src_a, out_dir, None, name="sym_img")
            p_dang = media.save_image(src_a, out_dir, None, name="dang_img")
            self.assertEqual(stat.S_IMODE(os.stat(p_sym).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(p_dang).st_mode), 0o600)
            self.assertFalse(os.path.islink(p_sym))
            self.assertFalse(os.path.islink(p_dang))
            with open(victim, "rb") as f:
                self.assertEqual(f.read(), b"KEEP_VICTIM")
            self.assertFalse(os.path.exists(dangling_target))

            os.symlink(victim, os.path.join(out_dir, "sym_copy.bin"))
            os.symlink(dangling_target, os.path.join(out_dir, "dang_copy.bin"))
            c_sym = media.copy_media(src_a, out_dir, "sym_copy.bin")
            c_dang = media.copy_media(src_a, out_dir, "dang_copy.bin")
            self.assertEqual(stat.S_IMODE(os.stat(c_sym).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(c_dang).st_mode), 0o600)
            with open(victim, "rb") as f:
                self.assertEqual(f.read(), b"KEEP_VICTIM")
            self.assertFalse(os.path.exists(dangling_target))

            # 3) copy_media 同名等长不同内容正确覆写；samefile 无损返回且权限 0o600
            c1 = media.copy_media(src_a, out_dir, "same_len.bin")
            c2 = media.copy_media(src_b, out_dir, "same_len.bin")
            self.assertEqual(c1, c2)
            with open(c2, "rb") as f:
                self.assertEqual(f.read(), png_b)
            self.assertEqual(stat.S_IMODE(os.stat(c2).st_mode), 0o600)
            os.chmod(c2, 0o644)
            c_same = media.copy_media(c2, out_dir, "same_len.bin")
            self.assertEqual(c_same, c2)
            with open(c_same, "rb") as f:
                self.assertEqual(f.read(), png_b)
            self.assertEqual(stat.S_IMODE(os.stat(c_same).st_mode), 0o600)

            # 4) save_image 处理 a.b.dat 与 .dat 不截断、不产隐藏 .png
            p_ab = media.save_image(src_a, out_dir, None)
            self.assertEqual(os.path.basename(p_ab), "a.b.png")
            p_dot = media.save_image(src_dot, out_dir, None)
            self.assertFalse(os.path.basename(p_dot).startswith("."))
            self.assertEqual(
                os.path.basename(p_dot),
                hashlib.md5(png_a).hexdigest()[:16] + ".png",
            )

            # 5) _v2_files 跳过软链且遇 FIFO 不挂死
            acc = Account(root=os.path.join(d, "xwechat_files", "wxid_v2"), container=d, wxid="wxid_v2")
            img_dir = os.path.join(acc.attach_dir, "t1", "2026-01", "Img")
            os.makedirs(img_dir, exist_ok=True)
            real_v2 = os.path.join(img_dir, "real.dat")
            with open(real_v2, "wb") as f:
                f.write(media.V2_SIG + b"\x00" * 30)
            outside_v2 = os.path.join(d, "out_v2.dat")
            with open(outside_v2, "wb") as f:
                f.write(media.V2_SIG + b"\x00" * 30)
            os.symlink(outside_v2, os.path.join(img_dir, "sym.dat"))
            fifo_dat = os.path.join(img_dir, "pipe.dat")
            os.mkfifo(fifo_dat)

            found_v2 = media._v2_files(acc)
            self.assertEqual(found_v2, [real_v2])
            self.assertIsNone(media.save_image(fifo_dat, out_dir, None))
            self.assertIsNone(media.save_image(os.path.join(img_dir, "sym.dat"), out_dir, None))

    def test_rec_index_cross_session_isolation_key_norm_and_hardlink_hardening(self):
        with tempfile.TemporaryDirectory() as d:
            acc = Account(root=os.path.join(d, "xwechat_files", "wxid_rec"), container=d, wxid="wxid_rec")
            t1_md5 = acc.md5("wxid_t1")
            t2_md5 = acc.md5("wxid_t2")
            h16 = "1234567890abcdef"

            # Rec/Img, Rec/V, Rec/F
            rec_img = os.path.join(acc.attach_dir, t1_md5, "2026-01", "Rec", h16, "Img")
            rec_v = os.path.join(acc.attach_dir, t1_md5, "2026-01", "Rec", h16, "V")
            rec_f = os.path.join(acc.attach_dir, t1_md5, "2026-01", "Rec", h16, "F")
            bubble_dir = os.path.join(acc.cache_dir, "2026-01", "Message", t1_md5, "RecTmp", "10_0", "Bubble")
            for p in (rec_img, rec_v, rec_f, bubble_dir):
                os.makedirs(p, exist_ok=True)

            for fn in ("0_h", "0_h.dat", "0_t.dat", "1_H.DAT"):
                with open(os.path.join(rec_img, fn), "wb") as f:
                    f.write(b"img")
            for fn in ("0_t.jpg", "0_thumb.jpg", "0.mp4"):
                with open(os.path.join(rec_v, fn), "wb") as f:
                    f.write(b"vid")
            doc_p = os.path.join(rec_f, "doc.v1.pdf")
            with open(doc_p, "wb") as f:
                f.write(b"pdf")
            bub_p = os.path.join(bubble_dir, "0_b.jpg")
            with open(bub_p, "wb") as f:
                f.write(b"bub")

            # hardlink.db 测试：WAL 只读目录 + 坏行不中断后续合法行 + 画质排序
            hl_u_dir = os.path.join(acc.attach_dir, "u1", "u2", "Img")
            os.makedirs(hl_u_dir, exist_ok=True)
            hl_t = os.path.join(hl_u_dir, "good_t.dat")
            hl_h = os.path.join(hl_u_dir, "good_h.dat")
            for p in (hl_t, hl_h):
                with open(p, "wb") as f:
                    f.write(b"hl")

            dec_dir = os.path.join(d, "dec")
            hl_dir = os.path.join(dec_dir, "hardlink")
            os.makedirs(hl_dir, exist_ok=True)
            hl_db = os.path.join(hl_dir, "hardlink.db")
            con = sqlite3.connect(hl_db)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("CREATE TABLE dir2id(rowid INTEGER PRIMARY KEY, username TEXT)")
            con.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, dir1 INTEGER, dir2 INTEGER)")
            con.execute("INSERT INTO dir2id VALUES(1, 'u1'), (2, 'u2'), (3, '../bad'), (4, 'a/b')")
            # 先插坏行，再插合法行
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_bad1', 'good_t.dat', 3, 2)")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_bad2', '../good_t.dat', 1, 2)")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_bad3', 'good_t.dat', 1, 4)")
            con.execute("INSERT INTO image_hardlink_info_v4 VALUES('m_ok', 'good_t.dat', 1, 2)")
            con.commit()
            con.close()

            # 设为只读目录与只读文件，验证只读 WAL 库可正常加载
            os.chmod(hl_db, 0o400)
            os.chmod(hl_dir, 0o500)
            try:
                idx = media.RecIndex(acc, dec_dir)
            finally:
                os.chmod(hl_dir, 0o700)
                os.chmod(hl_db, 0o600)

            # 跨会话隔离：t2 不能拿到 t1 的 doc.v1.pdf；t1 正常召回
            self.assertIsNone(idx.find_file(None, t2_md5, "", title="doc.v1.pdf"))
            self.assertEqual(idx.find_file(None, t1_md5, "", title="doc.v1.pdf"), doc_p)
            self.assertIsNone(idx.find_file(None, t1_md5, "", title="../doc.v1.pdf"))

            # 键名归一化验证
            slot = idx.by_slot[(t1_md5, h16)]
            self.assertEqual(len(slot["img"]["0"]), 3)
            self.assertEqual(len(slot["img"]["1"]), 1)
            self.assertEqual([os.path.basename(p) for p in slot["vid"]["0"]], ["0.mp4"])
            self.assertEqual(slot["file"]["doc.v1"], [doc_p])
            self.assertEqual(idx.by_bubble[(t1_md5, "10")]["0"], bub_p)

            # hardlink 坏行不中断合法行且保留 _h > _t 排序
            self.assertNotIn("m_bad1", idx.hardlink_img)
            self.assertNotIn("m_bad2", idx.hardlink_img)
            self.assertNotIn("m_bad3", idx.hardlink_img)
            self.assertEqual(idx.hardlink_img["m_ok"], [hl_h, hl_t])

            # hardlink/ 父目录软链拦截
            dec_sym = os.path.join(d, "dec_sym")
            os.makedirs(dec_sym, exist_ok=True)
            os.symlink(hl_dir, os.path.join(dec_sym, "hardlink"))
            idx_sym = media.RecIndex(acc, dec_sym)
            self.assertEqual(idx_sym.hardlink_img, {})

    def test_find_image_variants_traversal_and_std_to_hd_cross_month_fallback(self):
        ts = 1700000000
        month = media._month_dir(ts)
        with tempfile.TemporaryDirectory() as d:
            acc = Account(root=os.path.join(d, "xwechat_files", "wxid_img"), container=d, wxid="wxid_img")
            talker = "wxid_peer"
            chat_root = acc.chat_attach_dir(talker)
            cur_img = os.path.join(chat_root, month, "Img")
            old_img = os.path.join(chat_root, "2020-01", "Img")
            rec_img = os.path.join(chat_root, "Rec", "abcd1234abcd1234", "Img")
            for p in (cur_img, old_img, rec_img):
                os.makedirs(p, exist_ok=True)

            # 1) packed_hex 含路径穿越尝试穿透到 Rec/ 必须被拦截
            rec_target = os.path.join(rec_img, "secret.dat")
            with open(rec_target, "wb") as f:
                f.write(b"rec-secret")
            self.assertEqual(
                media.find_image_variants(acc, talker, ts, ["../../Rec/abcd1234abcd1234/Img/secret"]),
                [],
            )

            # 2) 当月仅有标准图 .dat (tier=1) 时回查跨月找到 _h.dat (tier=0)
            h = "33333333333333333333333333333333"
            p_std = os.path.join(cur_img, h + ".dat")
            p_hd = os.path.join(old_img, h + "_h.dat")
            for p in (p_std, p_hd):
                with open(p, "wb") as f:
                    f.write(b"x")
            got = media.find_image_variants(acc, talker, ts, [h])
            self.assertEqual(got, [p_hd, p_std])

    def test_huge_digits_no_crash_in_media_codes_and_derive_media_key(self):
        with tempfile.TemporaryDirectory() as d:
            huge = "9" * 5000
            kv_huge = os.path.join(d, f"key_{huge}_1.statistic")
            kv_ok = os.path.join(d, "key_1234567_2.statistic")
            acc = Account(
                root=os.path.join(d, "xwechat_files", f"wxid_{huge}"),
                container=d,
                wxid=f"wxid_{huge}",
                kvcomm_files=[kv_huge, kv_ok],
            )
            self.assertEqual(acc.media_codes(), [1234567])
            k = media.derive_media_key(acc)
            self.assertIsNotNone(k)
            self.assertEqual(k.code, 1234567)

    def test_wxgf_to_image_ffmpeg_flags_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as d:
            out_noext = os.path.join(d, "sample")
            wxgf_payload = b"wxgf\x00\x00\x00\x01\x40\x01\x02\x03"

            victim_hevc = os.path.join(d, "victim_hevc.bin")
            with open(victim_hevc, "wb") as f:
                f.write(b"KEEP_HEVC")
            dangling_png = os.path.join(d, "dangling_out.png")
            os.symlink(victim_hevc, out_noext + ".hevc")
            os.symlink(dangling_png, out_noext + ".wxgf_tmp.png")

            seen_cmd = []

            def fake_ok(cmd, **kwargs):
                seen_cmd.append(list(cmd))
                with open(cmd[-1], "wb") as fh:
                    fh.write(b"\x89PNG\r\n\x1a\nOK")
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("wxarchive.media.shutil.which", return_value="/usr/bin/ffmpeg"):
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_ok):
                    res = media.wxgf_to_image(wxgf_payload, out_noext)

            self.assertEqual(res, out_noext + ".png")
            self.assertEqual(stat.S_IMODE(os.stat(res).st_mode), 0o600)
            self.assertEqual(len(seen_cmd), 1)
            cmd = seen_cmd[0]
            self.assertIn("-nostdin", cmd)
            self.assertEqual(cmd[cmd.index("-threads") + 1], "1")
            self.assertEqual(cmd[cmd.index("-protocol_whitelist") + 1], "file")
            with open(victim_hevc, "rb") as f:
                self.assertEqual(f.read(), b"KEEP_HEVC")
            self.assertFalse(os.path.exists(dangling_png))

    def test_decrypt_dat_v2_exact_len_v0_jpeg_markers_and_find_video(self):
        mkey = media.MediaKey(aes=b"0123456789abcdef", xor=0x11, code=17, wxid="wxid_test")
        with tempfile.TemporaryDirectory() as d:
            # 1) V2 xor 截断与尾部脏数据均抛 ValueError
            v2_short_xor = os.path.join(d, "v2_short_xor.dat")
            with open(v2_short_xor, "wb") as f:
                f.write(media.V2_SIG + struct.pack("<II", 16, 10) + b"\x01" + b"\x00" * (16 + 16 + 4))
            with self.assertRaises(ValueError):
                media.decrypt_dat(v2_short_xor, mkey)

            v2_trailing = os.path.join(d, "v2_trailing.dat")
            with open(v2_trailing, "wb") as f:
                f.write(media.V2_SIG + struct.pack("<II", 16, 4) + b"\x01" + b"\x00" * (16 + 16 + 8))
            with self.assertRaises(ValueError):
                media.decrypt_dat(v2_trailing, mkey)

            # 2) V0 JPEG 拒绝 0xFD 等非法首段及非法段长，兼容既有 22B 合成样本
            bad_fd = bytes(b ^ 0x33 for b in (b"\xff\xd8\xff\xfd\x00\x04" + b"\x00" * 10))
            p_fd = os.path.join(d, "bad_fd.dat")
            with open(p_fd, "wb") as f:
                f.write(bad_fd)
            self.assertEqual(media.decrypt_dat(p_fd, None)[1], "bin")

            bad_len = bytes(b ^ 0x33 for b in (b"\xff\xd8\xff\xe0\x00\xff" + b"\x00" * 10))
            p_blen = os.path.join(d, "bad_len.dat")
            with open(p_blen, "wb") as f:
                f.write(bad_len)
            self.assertEqual(media.decrypt_dat(p_blen, None)[1], "bin")

            # 3) find_video 兼容带 .mp4 后缀并优先命中当月目录
            ts = 1700000000
            month = media._month_dir(ts)
            acc = Account(root=os.path.join(d, "xwechat_files", "wxid_vid"), container=d, wxid="wxid_vid")
            old_vdir = os.path.join(acc.video_dir, "2020-01")
            cur_vdir = os.path.join(acc.video_dir, month)
            os.makedirs(old_vdir, exist_ok=True)
            os.makedirs(cur_vdir, exist_ok=True)

            old_mp4 = os.path.join(old_vdir, "clip.mp4")
            cur_mp4 = os.path.join(cur_vdir, "clip.mp4")
            cur_thumb = os.path.join(cur_vdir, "clip_thumb.jpg")
            for p in (old_mp4, cur_mp4, cur_thumb):
                with open(p, "wb") as f:
                    f.write(b"v")

            got_src, got_thumb = media.find_video(acc, ["clip.mp4"], ts)
            self.assertEqual(got_src, cur_mp4)
            self.assertEqual(got_thumb, cur_thumb)
            idx = media.MediaDirIndex(acc.video_dir)
            got_src2, got_thumb2 = media.find_video(acc, ["clip.mp4"], ts, index=idx)
            self.assertEqual(got_src2, cur_mp4)
            self.assertEqual(got_thumb2, cur_thumb)

    @staticmethod
    def _encode_v2_dat(plain: bytes, key: media.MediaKey) -> bytes:
        """按个人微信 4.x 真实 V2 三段式（AES-128-ECB + PKCS#7 + raw_mid + XOR）编码 .dat。"""
        if len(plain) <= 1024:
            aes_size = len(plain)
            raw_mid = b""
            xor_plain = b""
        else:
            aes_size = 1024
            rest = plain[1024:]
            max_xor = 1024 * 1024
            if len(rest) <= max_xor:
                raw_mid = b""
                xor_plain = rest
            else:
                raw_mid = rest[:-max_xor]
                xor_plain = rest[-max_xor:]
        pad_len = 16 - (aes_size % 16)
        aes_ct = AES.new(key.aes, AES.MODE_ECB).encrypt(plain[:aes_size] + bytes([pad_len]) * pad_len)
        xor_table = bytes(i ^ (key.xor & 0xFF) for i in range(256))
        xor_ct = xor_plain.translate(xor_table)
        return (
            media.V2_SIG
            + struct.pack("<II", aes_size, len(xor_ct))
            + b"\x01"
            + aes_ct
            + raw_mid
            + xor_ct
        )

    def test_v2_three_segment_roundtrip_all_sizes_and_pkcs7_validation(self):
        mkey = media._derive(1234567890, "wxid_v2_roundtrip")
        wrong_key = media._derive(1234567890, "wxid_wrong_account")

        # 构造覆盖 <1KB(非16倍数)、1KB~1MB(无中间明文段)、>1MB(含非空中间明文段) 的 PNG/JPEG/WebP 样本
        def _make_png(body_len: int) -> bytes:
            return b"\x89PNG\r\n\x1a\n" + (b"PNGDATA!" * ((body_len // 8) + 1))[:body_len] + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"

        def _make_jpg(body_len: int) -> bytes:
            return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + (b"JPGDATA!" * ((body_len // 8) + 1))[:body_len] + b"\xff\xd9"

        def _make_webp(body_len: int) -> bytes:
            payload = (b"WEBPDATA" * ((body_len // 8) + 1))[:body_len]
            riff_len = 4 + len(payload)
            return b"RIFF" + struct.pack("<I", riff_len) + b"WEBP" + payload

        cases = [
            ("tiny_png_15b", "png", b"\x89PNG\r\n\x1a\n1234567"),  # < 16B，非 16 倍数，验证 _test_key 兼容
            ("small_png", "png", _make_png(301)),                 # < 1KB，非 16 倍数，xor_size = 0
            ("small_jpg", "jpg", _make_jpg(517)),                 # < 1KB，非 16 倍数，xor_size = 0
            ("small_webp", "webp", _make_webp(251)),              # < 1KB，非 16 倍数，xor_size = 0
            ("mid_png", "png", _make_png(4096)),                  # 1KB ~ 1MB，aes_size=1024，raw_mid=0
            ("mid_jpg", "jpg", _make_jpg(8192)),                  # 1KB ~ 1MB，aes_size=1024，raw_mid=0
            ("mid_webp", "webp", _make_webp(2048)),               # 1KB ~ 1MB，aes_size=1024，raw_mid=0
            ("hd_png", "png", _make_png(1024 * 1024 + 65536)),    # > 1MB + 1KB，含非空 raw_mid
            ("hd_jpg", "jpg", _make_jpg(1024 * 1024 + 131072)),   # > 1MB + 1KB，含非空 raw_mid
            ("hd_webp", "webp", _make_webp(1024 * 1024 + 32768)), # > 1MB + 1KB，含非空 raw_mid
        ]

        with tempfile.TemporaryDirectory() as d:
            out_dir = os.path.join(d, "out")
            for label, exp_ext, plain in cases:
                with self.subTest(case=label):
                    dat_bytes = self._encode_v2_dat(plain, mkey)
                    src = os.path.join(d, f"{label}.dat")
                    with open(src, "wb") as f:
                        f.write(dat_bytes)

                    self.assertTrue(media._test_key(src, mkey))
                    self.assertEqual(
                        media.inspect_v2_expected_image(src, mkey),
                        (exp_ext, len(plain)),
                    )
                    pt, ext = media.decrypt_dat(src, mkey)
                    self.assertEqual(ext, exp_ext)
                    self.assertEqual(pt, plain)

                    saved = media.save_image(src, out_dir, mkey, name=label)
                    self.assertIsNotNone(saved)
                    self.assertTrue(saved.endswith("." + exp_ext))
                    with open(saved, "rb") as f:
                        self.assertEqual(f.read(), plain)
                    if label != "tiny_png_15b":
                        self.assertTrue(media.has_valid_image_structure(saved))

            # 负向校验：PKCS#7 填充损坏、错 key、aes_size == 0、xor_size == 0 带未声明尾字节、长度越界
            good_small = self._encode_v2_dat(_make_png(100), mkey)
            # 1) 篡改最后一个 AES 密文块导致 PKCS#7 校验失败
            bad_pad = bytearray(good_small)
            bad_pad[-1] ^= 0x01
            p_bad_pad = os.path.join(d, "bad_pad.dat")
            with open(p_bad_pad, "wb") as f:
                f.write(bad_pad)
            with self.assertRaises(ValueError):
                media.decrypt_dat(p_bad_pad, mkey)
            self.assertIsNone(media.save_image(p_bad_pad, out_dir, mkey))

            # 2) 错误 AES 密钥
            p_good_small = os.path.join(d, "good_small.dat")
            with open(p_good_small, "wb") as f:
                f.write(good_small)
            with self.assertRaises(ValueError):
                media.decrypt_dat(p_good_small, wrong_key)
            self.assertIsNone(media.inspect_v2_expected_image(p_good_small, wrong_key))

            # 3) aes_size == 0
            p_zero_aes = os.path.join(d, "zero_aes.dat")
            with open(p_zero_aes, "wb") as f:
                f.write(media.V2_SIG + struct.pack("<II", 0, 0) + b"\x01" + b"\x00" * 16)
            with self.assertRaises(ValueError):
                media.decrypt_dat(p_zero_aes, mkey)
            self.assertIsNone(media.inspect_v2_expected_image(p_zero_aes, mkey))

            # 4) xor_size == 0 但带未声明尾字节
            p_extra_tail = os.path.join(d, "extra_tail.dat")
            with open(p_extra_tail, "wb") as f:
                f.write(good_small + b"\xde\xad")
            with self.assertRaises(ValueError):
                media.decrypt_dat(p_extra_tail, mkey)
            self.assertIsNone(media.inspect_v2_expected_image(p_extra_tail, mkey))

            # 5) has_valid_image_structure 边界验证（含 JPEG 末尾 \x00 填充、GIF 及截断坏图）
            jpg_pad0 = os.path.join(d, "pad0.jpg")
            with open(jpg_pad0, "wb") as f:
                f.write(_make_jpg(64) + b"\x00\x00\x00")
            self.assertTrue(media.has_valid_image_structure(jpg_pad0))

            jpg_trunc = os.path.join(d, "trunc.jpg")
            with open(jpg_trunc, "wb") as f:
                f.write(_make_jpg(64)[:-2])
            self.assertFalse(media.has_valid_image_structure(jpg_trunc))

            png_trunc = os.path.join(d, "trunc.png")
            with open(png_trunc, "wb") as f:
                f.write(_make_png(64)[:-4])
            self.assertFalse(media.has_valid_image_structure(png_trunc))

            gif_ok = os.path.join(d, "ok.gif")
            with open(gif_ok, "wb") as f:
                f.write(b"GIF89a\x01\x00\x01\x00\x3b")
            self.assertTrue(media.has_valid_image_structure(gif_ok))

            gif_bad = os.path.join(d, "bad.gif")
            with open(gif_bad, "wb") as f:
                f.write(b"GIF89a\x01\x00\x01\x00\x00")
            self.assertFalse(media.has_valid_image_structure(gif_bad))

            webp_trunc = os.path.join(d, "trunc.webp")
            with open(webp_trunc, "wb") as f:
                f.write(_make_webp(64)[:-1])
            self.assertFalse(media.has_valid_image_structure(webp_trunc))

    def test_derive_xor_handles_zero_low_byte_uin(self):
        # 常规非零低字节保持 100% 一致
        k_normal = media._derive(1234567890, "wxid_demo")
        self.assertEqual(k_normal.xor, 0xD2)
        # 末字节为 0x00：0x12345600 右移 shift=2 命中 0x80
        k_zero_low = media._derive(0x12345600, "wxid_demo")
        self.assertEqual(k_zero_low.xor, 0x80)
        # shift=1 命中非零：0x12345500 -> (>> 1) & 0xFF == 0x80
        k_shift1 = media._derive(0x12345500, "wxid_demo")
        self.assertEqual(k_shift1.xor, 0x80)
        # 全零时为 0
        k_zero = media._derive(0, "wxid_demo")
        self.assertEqual(k_zero.xor, 0)

    def test_copy_media_clonefile_fallback_and_source_mode_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "src_video.mp4")
            payload = b"APFS-CLONEFILE-TEST-PAYLOAD-" * 64
            with open(src, "wb") as f:
                f.write(payload)
            os.chmod(src, 0o644)
            src_st_before = os.stat(src)
            out_dir = os.path.join(d, "media")
            os.makedirs(out_dir, mode=0o700, exist_ok=True)

            # 1) clonefile 成功路径（macOS 上走真实 clonefile，不进入 shutil.copyfileobj）
            with mock.patch("wxarchive.media.shutil.copyfileobj", side_effect=AssertionError("should not stream copy")):
                dst_cow = media.copy_media(src, out_dir, "cow.mp4")
            self.assertTrue(os.path.isfile(dst_cow))
            with open(dst_cow, "rb") as f:
                self.assertEqual(f.read(), payload)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_cow).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(src).st_mode), 0o644)
            self.assertNotEqual(os.lstat(dst_cow).st_ino, src_st_before.st_ino)
            self.assertEqual([n for n in os.listdir(out_dir) if n.startswith(".tmp_")], [])

            # 2) clonefile 失败（EXDEV）自动无缝回退流式复制
            with mock.patch("wxarchive.media._darwin_clonefile", return_value=errno.EXDEV) as m_cf:
                dst_fb = media.copy_media(src, out_dir, "fb.mp4")
            self.assertTrue(m_cf.called)
            with open(dst_fb, "rb") as f:
                self.assertEqual(f.read(), payload)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_fb).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(src).st_mode), 0o644)

            # 3) 目标是源文件的硬链接（st_nlink > 1）时断开硬链接新建独立 0o600 副本，绝不修改源权限
            dst_hl = os.path.join(out_dir, "hl.mp4")
            os.link(src, dst_hl)
            self.assertEqual(os.lstat(dst_hl).st_ino, os.lstat(src).st_ino)
            dst_hl_out = media.copy_media(src, out_dir, "hl.mp4")
            self.assertEqual(dst_hl_out, dst_hl)
            self.assertEqual(stat.S_IMODE(os.lstat(dst_hl_out).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(src).st_mode), 0o644)
            self.assertNotEqual(os.lstat(dst_hl_out).st_ino, os.lstat(src).st_ino)


if __name__ == "__main__":
    unittest.main()
