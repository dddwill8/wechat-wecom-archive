import hashlib
import hmac
import os
import sqlite3
import struct
import subprocess
import tempfile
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
                ct = AES.new(mkey.aes, AES.MODE_ECB).encrypt(aes_pt)
                v2_src = os.path.join(d, "src.dat")
                with open(v2_src, "wb") as f:
                    f.write(media.V2_SIG + struct.pack("<II", 16, 0) + b"\x01" + ct + b"\x00" * 16)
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
            aes_part = AES.new(expected_key.aes, AES.MODE_ECB).encrypt(webp_plain[:16])
            xor_part = bytes(b ^ expected_key.xor for b in webp_plain[16:])
            v2_bytes = (
                media.V2_SIG
                + struct.pack("<II", 16, len(xor_part))
                + b"\x01"
                + aes_part
                + b"\x00" * 16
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


if __name__ == "__main__":
    unittest.main()
