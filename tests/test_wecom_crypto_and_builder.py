import hashlib
import os
import sqlite3
import struct
import tempfile
import unittest
import warnings
from pathlib import Path

from wxarchive.wecom import builder as wecom_builder
from wxarchive.wecom import crypto as wecom_crypto
from wxarchive.wecom import media as wecom_media
from wxarchive.wecom.paths import WeComAccount


def _make_wal_header(magic: int, salt: bytes, page_size: int = 4096) -> bytes:
    big_endian = magic == 0x377F0683
    hdr24 = struct.pack(">IIII", magic, 3007000, page_size, 1) + salt[:8]
    s1, s2 = wecom_crypto._wal_checksum(hdr24, big_endian)
    return hdr24 + struct.pack(">II", s1, s2)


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
            committed = wecom_crypto._wal_committed_frames(raw_wal)
            self.assertGreater(len(committed), 0)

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
            self.assertEqual(wal_n, len(committed))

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
        salt = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        hdr = _make_wal_header(0x377F0682, salt)
        s1, s2 = struct.unpack(">II", hdr[24:32])
        f1, _, _ = _make_wal_frame(0x377F0682, 1, 1, salt, b"\x00" * 4096, s1, s2)
        bad_hdr = hdr[:24] + b"\xff\xff\xff\xff\xff\xff\xff\xff"
        self.assertEqual(wecom_crypto._wal_committed_frames(bad_hdr + f1), [])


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
            data_msg, _, _ = self._init_dec_dirs(dec_dir)
            dcon = self._create_msg_table(data_msg)
            dcon.commit()
            dcon.close()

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
            b1.run()
            b1.close()

            acon = sqlite3.connect(archive_db)
            uids = [r[0] for r in acon.execute("SELECT uid FROM messages ORDER BY uid").fetchall()]
            fts_uids = [r[0] for r in acon.execute("SELECT uid FROM msg_fts ORDER BY uid").fetchall()]
            self.assertEqual(len(uids), 7)
            self.assertNotIn("wecom:R:1:svr:-1", uids)
            self.assertIn("wecom:data:R:1:10", uids)
            self.assertIn("wecom:data:R:2:11", uids)
            self.assertIn("wecom:data:R:3:12", uids)
            self.assertIn("wecom:data:R:2:13", uids)
            self.assertIn("wecom:data:R:3:14", uids)
            self.assertIn("wecom:data:R:3:15", uids)
            self.assertIn("wecom:R:1:svr:8888", uids)
            self.assertEqual(uids, fts_uids)
            # 原地升级保留既有本地 media_path 与 media 表记录
            upgraded_mp = acon.execute(
                "SELECT media_path FROM messages WHERE uid='wecom:data:R:1:10'"
            ).fetchone()[0]
            self.assertEqual(upgraded_mp, local_img)
            m_row = acon.execute(
                "SELECT status, out FROM media WHERE uid='wecom:data:R:1:10'"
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
            data_msg, _, _ = self._init_dec_dirs(dec_dir)
            dcon = self._create_msg_table(data_msg)
            dcon.commit()
            dcon.close()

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
