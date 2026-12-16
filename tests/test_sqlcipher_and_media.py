import hashlib
import hmac
import os
import sqlite3
import struct
import tempfile
import unittest
import warnings
from dataclasses import dataclass

from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2

from wxarchive import media, sqlcipher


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


if __name__ == "__main__":
    unittest.main()
