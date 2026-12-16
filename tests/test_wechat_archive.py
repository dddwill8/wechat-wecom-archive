"""个人微信归档构建与导出回归测试（全合成数据 + tempfile）。"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wxarchive import media as media_mod
from wxarchive import paths as wx_paths
from wxarchive.archive import Builder, SCHEMA, export_segment_markdown, normalize_ts, unzstd
from wxarchive.paths import Account


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _encode_len_field(field_num: int, payload: bytes) -> bytes:
    tag = (field_num << 3) | 2
    return _encode_varint(tag) + _encode_varint(len(payload)) + payload


def _voice_packed(transcript: str) -> bytes:
    """构造微信语音 packed_info_data（Protobuf 字段 5.2）。"""
    inner = _encode_len_field(2, transcript.encode("utf-8"))
    return _encode_len_field(5, inner)


def _init_msg_db(path: Path, name2id_rows: list[tuple[int, str]],
                 table_name: str, msg_rows: list[tuple]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    con = sqlite3.connect(str(path))
    con.execute("CREATE TABLE Name2Id(user_name TEXT)")
    for rid, uname in name2id_rows:
        con.execute("INSERT INTO Name2Id(rowid, user_name) VALUES(?, ?)", (rid, uname))
    con.execute(
        f"CREATE TABLE [{table_name}]("
        "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
        "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
        "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
    )
    for r in msg_rows:
        con.execute(
            f"INSERT INTO [{table_name}] VALUES(?,?,?,?,?,?,?,?)",
            r,
        )
    con.commit()
    con.close()


def _init_contact_db(path: Path, contacts: list[tuple[str, str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    con = sqlite3.connect(str(path))
    con.execute("CREATE TABLE contact(username TEXT, remark TEXT, nick_name TEXT)")
    for row in contacts:
        con.execute("INSERT INTO contact VALUES(?,?,?)", row)
    con.commit()
    con.close()


def _init_session_db(path: Path, usernames: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    con.execute("CREATE TABLE SessionTable(username TEXT)")
    for u in usernames:
        con.execute("INSERT INTO SessionTable VALUES(?)", (u,))
    con.commit()
    con.close()


class WechatArchiveTest(unittest.TestCase):
    def test_account_message_dbs_sorting_and_compat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "xwechat_files" / "wxid_me_1234"
            msg_dir = root / "db_storage" / "message"
            msg_dir.mkdir(parents=True)
            for fname in (
                "message_10.db",
                "message_0.db",
                "message_2.db",
                "message_0.db-wal",
                "fts_message.db",
                "resource.db",
            ):
                (msg_dir / fname).write_bytes(b"x")

            acc = Account(root=str(root), container=tmp, wxid="wxid_me_1234")
            dbs = acc.message_dbs()
            self.assertEqual(
                [os.path.basename(p) for p in dbs],
                ["message_0.db", "message_2.db", "message_10.db"],
            )
            self.assertEqual(os.path.basename(acc.message_db), "message_0.db")

            # 删除 message_0.db 时回退到首个分片
            (msg_dir / "message_0.db").unlink()
            self.assertEqual(os.path.basename(acc.message_db), "message_2.db")

            # 无任何分片时返回默认 message_0.db 路径
            (msg_dir / "message_2.db").unlink()
            (msg_dir / "message_10.db").unlink()
            self.assertEqual(acc.message_dbs(), [])
            self.assertEqual(os.path.basename(acc.message_db), "message_0.db")

    def test_pick_account_compares_total_multishard_storage_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 账号 A 有较大的 message_0.db（100 字节），单分片总计 100 字节
            a_msg = base / "xwechat_files" / "wxid_single" / "db_storage" / "message"
            a_msg.mkdir(parents=True)
            (a_msg / "message_0.db").write_bytes(b"A" * 100)

            # 账号 B 无 message_0.db，但有 message_1.db（80 字节）+ message_2.db（90 字节）= 170 字节 > 100 字节
            b_msg = base / "xwechat_files" / "wxid_multi" / "db_storage" / "message"
            b_msg.mkdir(parents=True)
            (b_msg / "message_1.db").write_bytes(b"B" * 80)
            (b_msg / "message_2.db").write_bytes(b"B" * 90)
            (b_msg / "message_2.db-wal").write_bytes(b"W" * 500)  # 非分片文件不计入

            shards_b = wx_paths.find_message_shards(str(b_msg))
            self.assertEqual([idx for idx, _ in shards_b], [1, 2])

            picked = wx_paths.pick_account(container=str(base))
            self.assertEqual(picked.wxid, "wxid_multi")
            self.assertEqual(picked.msg_storage_size(), 170)

    def test_multishard_idempotent_voice_fts_and_media_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_friend_a"
            tbl = "Msg_" + acc.md5(talker)

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "FriendA", "FA"), ("wxid_other", "Other", "O")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            # 准备文件媒体：一个正常小文件，一个超限大文件
            f_dir = Path(acc.file_dir) / "2026-01"
            f_dir.mkdir(parents=True)
            (f_dir / "small.txt").write_bytes(b"hello")
            (f_dir / "big.bin").write_bytes(b"x" * (2 * 1024 * 1024))  # 2 MB > 1 MB

            ts0 = 1767225600  # 2026-01-01
            file_xml_ok = "<msg><appmsg><type>6</type><title>small.txt</title></appmsg></msg>"
            file_xml_skip = "<msg><appmsg><type>6</type><title>big.bin</title></appmsg></msg>"
            img_xml_miss = '<msg><img md5="deadbeefdeadbeefdeadbeefdeadbeef" /></msg>'
            voice_xml = '<msg><voicemsg voicelength="3000" /></msg>'

            # shard 0: rowid 1=wxid_me, 2=wxid_friend_a
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [
                    (10, 100, 1, ts0, "hello shard0", b"", 0, 2),
                    (11, 101, 34, ts0 + 1, voice_xml, b"", 0, 2),
                    (12, 102, 49, ts0 + 2, file_xml_ok, b"", 0, 1),
                    (13, 103, 49, ts0 + 3, file_xml_skip, b"", 0, 1),
                    (14, 104, 3, ts0 + 4, img_xml_miss, b"", 0, 2),
                ],
            )
            # shard 1: rowid 顺序刻意反转！1=wxid_other, 2=wxid_me
            _init_msg_db(
                dec_dir / "message" / "message_1.db",
                [(1, "wxid_other"), (2, "wxid_me")],
                tbl,
                [
                    (10, 200, 1, ts0 + 10, "hello shard1", b"", 0, 1),
                    (11, 201, 1, ts0 + 11, "from me shard1", b"", 0, 2),
                ],
            )

            builder = Builder(acc, str(dec_dir), str(out_dir), str(archive_db), max_media_mb=1)
            stats = builder.run(verbose=False)
            builder.close()

            self.assertEqual(stats["new"], 7)
            self.assertEqual(stats["dup"], 0)
            self.assertEqual(stats["media_ok"], 1)
            self.assertEqual(stats["media_skipped"], 1)
            self.assertEqual(stats["media_miss"], 1)

            con = sqlite3.connect(str(archive_db))
            rows = {
                r[0]: r[1:]
                for r in con.execute(
                    "SELECT uid, sender, sender_name, src_table, media_kind, media_path FROM messages"
                )
            }
            # 分片 0 保持原 uid 与 src_table
            self.assertEqual(rows[f"{tbl}:10"][0], talker)
            self.assertEqual(rows[f"{tbl}:10"][2], tbl)
            # 分片 1 使用 m1: 前缀且 sender 不串
            self.assertEqual(rows[f"m1:{tbl}:10"][0], "wxid_other")
            self.assertEqual(rows[f"m1:{tbl}:10"][1], "Other")
            self.assertEqual(rows[f"m1:{tbl}:10"][2], f"m1:{tbl}")
            self.assertEqual(rows[f"m1:{tbl}:11"][0], "wxid_me")
            self.assertEqual(rows[f"m1:{tbl}:11"][1], "我")

            # M-02: media_kind 始终写入，media 表三态完整
            self.assertEqual(rows[f"{tbl}:12"][3], "file")
            self.assertEqual(rows[f"{tbl}:13"][3], "file")
            self.assertEqual(rows[f"{tbl}:14"][3], "image")
            media_rows = {
                r[0]: (r[1], r[2], r[3])
                for r in con.execute("SELECT uid, status, src, out FROM media")
            }
            self.assertEqual(media_rows[f"{tbl}:12"][0], "ok")
            self.assertTrue(media_rows[f"{tbl}:12"][2])
            self.assertEqual(media_rows[f"{tbl}:13"][0], "skipped")
            self.assertTrue(media_rows[f"{tbl}:13"][1])
            self.assertEqual(media_rows[f"{tbl}:13"][2], "")
            self.assertEqual(media_rows[f"{tbl}:14"][0], "missing")

            # L-01c: FTS rowid 与 messages.rowid 对齐
            misaligned = con.execute(
                "SELECT COUNT(*) FROM messages m JOIN msg_fts f ON m.uid = f.uid WHERE m.rowid != f.rowid"
            ).fetchone()[0]
            self.assertEqual(misaligned, 0)
            con.close()

            # 增量重跑：幂等 new == 0
            b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db), max_media_mb=1)
            s2 = b2.run(verbose=False)
            b2.close()
            self.assertEqual(s2["new"], 0)
            self.assertEqual(s2["dup"], 7)

            # 语音补齐转文字后重跑：更新 messages.text 与 msg_fts
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [
                    (10, 100, 1, ts0, "hello shard0", b"", 0, 2),
                    (11, 101, 34, ts0 + 1, voice_xml, _voice_packed("这是语音转写内容"), 0, 2),
                    (12, 102, 49, ts0 + 2, file_xml_ok, b"", 0, 1),
                    (13, 103, 49, ts0 + 3, file_xml_skip, b"", 0, 1),
                    (14, 104, 3, ts0 + 4, img_xml_miss, b"", 0, 2),
                ],
            )
            b3 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db), max_media_mb=1)
            s3 = b3.run(verbose=False)
            b3.close()
            self.assertEqual(s3["new"], 0)

            con = sqlite3.connect(str(archive_db))
            hit = con.execute(
                "SELECT uid FROM msg_fts WHERE msg_fts MATCH '语音转写'"
            ).fetchall()
            self.assertEqual([r[0] for r in hit], [f"{tbl}:11"])
            con.close()

    def test_session_name_update_and_markdown_quoted_null_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_zzz"
            tbl = "Msg_" + acc.md5(talker)

            # 第一轮：通讯录暂无 wxid_zzz，talker_name 与 sessions.name 均兜底为 wxid_zzz
            _init_contact_db(dec_dir / "contact" / "contact.db", [("wxid_me", "", "Me")])
            _init_session_db(dec_dir / "session" / "session.db", [talker])
            quote_xml = (
                "<msg><appmsg><type>57</type><title>回复你</title>"
                "<refermsg><displayname>Alice</displayname><content>唯一引用暗号XYZ</content></refermsg>"
                "</appmsg></msg>"
            )
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [(1, 10, 49, 1767225600, quote_xml, b"", 0, 1)],
            )

            b1 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            b1.run(verbose=False)
            b1.close()

            con = sqlite3.connect(str(archive_db))
            self.assertEqual(
                con.execute("SELECT name FROM sessions WHERE talker=?", (talker,)).fetchone()[0],
                "wxid_zzz",
            )
            con.close()

            # 第二轮：通讯录改备注为 Alice（字典序 'Alice' < 'wxid_zzz'）
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "Alice", "old_nick")],
            )
            b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            b2.run(verbose=False)

            con = sqlite3.connect(str(archive_db))
            self.assertEqual(
                con.execute("SELECT name FROM sessions WHERE talker=?", (talker,)).fetchone()[0],
                "Alice",
            )
            self.assertEqual(
                con.execute("SELECT talker_name FROM messages WHERE talker=?", (talker,)).fetchone()[0],
                "Alice",
            )
            fts_hits = con.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH 'Alice'").fetchall()
            self.assertEqual(len(fts_hits), 1)

            # 插入一条 text=NULL 的边界消息，验证 export_markdown 空值保护与 quoted 输出
            con.execute(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("null_row", talker, "Alice", talker, "Alice", 0, 1767225700, 1,
                 "text", None, "", "", "", "", tbl, ""),
            )
            con.commit()
            con.close()

            md_all = out_dir / "chats.md"
            b2.export_markdown(str(md_all))
            b2.close()
            md_text = md_all.read_text(encoding="utf-8")
            self.assertIn("唯一引用暗号XYZ", md_text)

            seg_dir = out_dir / "seg"
            res = export_segment_markdown(
                str(archive_db), str(out_dir), str(seg_dir), keyword="唯一引用暗号XYZ"
            )
            self.assertEqual(res["messages"], 1)
            seg_text = Path(res["md"]).read_text(encoding="utf-8")
            self.assertIn("唯一引用暗号XYZ", seg_text)

    def test_builder_blocks_malicious_file_card_and_merged_forward_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_secret = base / "outside_secret.txt"
            outside_secret.write_text("TOP_SECRET", encoding="utf-8")

            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            ts = 1767225600
            import datetime
            month = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m")
            (Path(acc.file_dir) / month / "subdir").mkdir(parents=True, exist_ok=True)

            talker = "wxid_peer"
            tbl = "Msg_" + acc.md5(talker)
            _init_contact_db(dec_dir / "contact" / "contact.db", [("wxid_me", "", "Me"), (talker, "", "Peer")])
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            file_trav_xml = "<msg><appmsg><type>6</type><title>../../outside_secret.txt</title></appmsg></msg>"
            file_dir_xml = "<msg><appmsg><type>6</type><title>subdir</title></appmsg></msg>"
            fwd_trav_xml = (
                "<msg><appmsg><type>19</type><title>聊天记录</title>"
                "<recorditem><![CDATA[<recordinfo><datalist>"
                "<dataitem datatype=\"8\"><datatitle>../outside_secret.txt</datatitle>"
                "<datadesc>../outside_secret.txt</datadesc></dataitem>"
                "</datalist></recordinfo>]]></recorditem>"
                "</appmsg></msg>"
            )
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [
                    (1, 10, 49, ts, file_trav_xml, b"", 0, 1),
                    (2, 11, 49, ts + 1, file_dir_xml, b"", 0, 2),
                    (3, 12, 49, ts + 2, fwd_trav_xml, b"", 0, 3),
                ],
            )

            b = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            b.run(verbose=False)
            b.close()

            media_dir = out_dir / "media"
            if media_dir.exists():
                self.assertEqual(list(media_dir.iterdir()), [])
            con = sqlite3.connect(str(archive_db))
            mpaths = [r[0] for r in con.execute("SELECT media_path FROM messages").fetchall()]
            con.close()
            self.assertEqual(mpaths, ["", "", ""])

    def test_export_segment_markdown_rejects_traversal_and_symlink_media_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_secret = base / "outside_secret.txt"
            outside_secret.write_text("SECRET", encoding="utf-8")

            out_dir = base / "out"
            media_dir = out_dir / "media"
            media_dir.mkdir(parents=True)
            (media_dir / "subdir").mkdir()
            os.symlink(str(outside_secret), str(media_dir / "sym_out.txt"))

            archive_db = out_dir / "archive.db"
            b = Builder(Account(root=str(base / "xwechat_files" / "wxid_me"), container=tmp, wxid="wxid_me"),
                        str(base / "dec"), str(out_dir), str(archive_db))
            b.close()

            con = sqlite3.connect(str(archive_db))
            con.execute("INSERT INTO sessions(talker,name,msg_count,last_ts) VALUES('t1','Peer',4,1767225604)")
            rows = [
                ("u1", "t1", "Peer", "t1", "Peer", 0, 1767225600, 3, "image", "", "", "", "../outside_secret.txt", "image", "m", ""),
                ("u2", "t1", "Peer", "t1", "Peer", 0, 1767225601, 3, "image", "", "", "", "/etc/passwd", "image", "m", ""),
                ("u3", "t1", "Peer", "t1", "Peer", 0, 1767225602, 3, "image", "", "", "", "media/sym_out.txt", "image", "m", ""),
                ("u4", "t1", "Peer", "t1", "Peer", 0, 1767225603, 3, "image", "", "", "", "media/subdir", "image", "m", ""),
            ]
            con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            con.commit()
            con.close()

            seg_copy = out_dir / "seg_copy"
            res_copy = export_segment_markdown(str(archive_db), str(out_dir), str(seg_copy), copy_media=True)
            self.assertEqual(res_copy["media"], 0)
            self.assertFalse((seg_copy / "media" / "outside_secret.txt").exists())
            self.assertFalse((seg_copy / "media" / "sym_out.txt").exists())

            seg_nocopy = out_dir / "seg_nocopy"
            res_nocopy = export_segment_markdown(str(archive_db), str(out_dir), str(seg_nocopy), copy_media=False)
            md_nocopy = Path(res_nocopy["md"]).read_text(encoding="utf-8")
            self.assertNotIn("outside_secret.txt", md_nocopy)
            self.assertNotIn("/etc/passwd", md_nocopy)
            self.assertNotIn("sym_out.txt", md_nocopy)

    def test_abnormal_timestamps_normalize_and_export_without_loss(self) -> None:
        self.assertEqual(normalize_ts(None), 0)
        self.assertEqual(normalize_ts(True), 0)
        self.assertEqual(normalize_ts(0), 0)
        self.assertEqual(normalize_ts(-42), 0)
        self.assertEqual(normalize_ts("not-a-ts"), 0)
        self.assertEqual(normalize_ts(1767225600000), 1767225600)
        self.assertEqual(normalize_ts(1767225600000000), 1767225600)
        self.assertEqual(normalize_ts(9999999999999999999), 0)
        self.assertEqual(media_mod._month_dir(None), "0000-00")
        self.assertEqual(media_mod._month_dir(0), "0000-00")
        self.assertEqual(media_mod._month_dir(-10), "0000-00")
        self.assertEqual(media_mod._month_dir(9999999999999999999), "0000-00")
        self.assertRegex(media_mod._month_dir(1767225600000), r"^2026-0[12]$|^\d{4}-\d{2}$")
        self.assertNotEqual(media_mod._month_dir(1767225600000), "0000-00")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            out_dir.mkdir(parents=True)
            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "我"), ("wxid_peer", "好友", "好友")],
            )
            _init_session_db(dec_dir / "session" / "session.db", ["wxid_peer"])
            import hashlib
            t_md5 = hashlib.md5(b"wxid_peer").hexdigest()
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_peer"), (2, "wxid_me")],
                f"Msg_{t_md5}",
                [
                    (1, 101, 1, None, b"m_null", b"", 0, 1),
                    (2, 102, 1, 0, b"m_zero", b"", 0, 1),
                    (3, 103, 1, -5, b"m_neg", b"", 0, 1),
                    (4, 104, 1, 1767225600000, b"m_ms", b"", 0, 1),
                    (5, 105, 1, 1767225605000000, b"m_us", b"", 0, 1),
                    (6, 106, 1, 99999999999999999, b"m_huge", b"", 0, 1),
                    (7, 107, 1, 1767225610, b"m_sec", b"", 0, 2),
                ],
            )

            archive_db = out_dir / "archive.db"
            b = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            stats = b.run(verbose=False)
            self.assertEqual(stats["new"], 7)

            # sessions.first_ts 不被异常 0 拉回 1970-01-01
            row = b.con.execute(
                "SELECT msg_count, first_ts, last_ts FROM sessions WHERE talker='wxid_peer'"
            ).fetchone()
            self.assertEqual(row, (7, 1767225600, 1767225610))

            jsonl_path = out_dir / "messages.jsonl"
            md_path = out_dir / "messages.md"
            self.assertEqual(b.export_jsonl(str(jsonl_path)), 7)
            self.assertEqual(b.export_markdown(str(md_path)), 1)
            b.close()

            seg_dir = out_dir / "seg_ts"
            res = export_segment_markdown(str(archive_db), str(out_dir), str(seg_dir), talker="wxid_peer")
            self.assertEqual(res["messages"], 7)

            # 存量库含原始 None / 负数 / 超大整数 ts 时导出同样不崩溃
            con = sqlite3.connect(str(archive_db))
            con.execute(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) "
                "VALUES('legacy_null','wxid_peer','好友','wxid_peer','好友',0,NULL,1,'text','legacy','','','','','m',''),"
                "('legacy_huge','wxid_peer','好友','wxid_peer','好友',0,99999999999999999,1,'text','huge','','','','','m','')"
            )
            con.commit()
            con.close()
            b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            self.assertEqual(b2.export_jsonl(str(out_dir / "legacy.jsonl")), 9)
            self.assertEqual(b2.export_markdown(str(out_dir / "legacy.md")), 1)
            b2.close()
            res2 = export_segment_markdown(str(archive_db), str(out_dir), str(out_dir / "seg_legacy"), talker="wxid_peer")
            self.assertEqual(res2["messages"], 9)

    def test_unzstd_multiframe_and_max_bytes_truncation(self) -> None:
        import zstandard

        comp = zstandard.ZstdCompressor()
        single = comp.compress("你好，微信归档".encode("utf-8"))
        self.assertEqual(unzstd(single), "你好，微信归档")

        multi = comp.compress(b"hello ") + comp.compress(b"world!")
        self.assertEqual(unzstd(multi), "hello world!")

        big_plain = b"A" * 150000
        big_zstd = comp.compress(big_plain)
        out = unzstd(big_zstd, max_bytes=1024)
        self.assertEqual(len(out), 1024)
        self.assertEqual(out, "A" * 1024)

    def test_export_segment_markdown_talker_short_circuit_and_like_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            out_dir = base / "out"
            out_dir.mkdir(parents=True)
            archive_db = out_dir / "archive.db"
            b = Builder(
                Account(root=str(base / "xwechat_files" / "wxid_me"), container=tmp, wxid="wxid_me"),
                str(base / "dec"),
                str(out_dir),
                str(archive_db),
            )
            b.close()

            con = sqlite3.connect(str(archive_db))
            sessions = [
                ("wxid_zs", "张三", 1, 1767225600, 1767225600),
                ("111@chatroom", "张三项目评审群", 1, 1767225601, 1767225601),
                ("222@chatroom", "重名群", 1, 1767225602, 1767225602),
                ("333@chatroom", "重名群", 1, 1767225603, 1767225603),
                ("444@chatroom", "进度_50%汇报", 2, 1767225604, 1767225605),
                ("555@chatroom", "进度A50B汇报", 1, 1767225606, 1767225606),
            ]
            con.executemany(
                "INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES(?,?,?,?,?)",
                sessions,
            )
            msgs = [
                ("u1", "wxid_zs", "张三", "wxid_zs", "张三", 0, 1767225600, 1, "text", "私聊秘密", "", "", "", "", "m", ""),
                ("u2", "111@chatroom", "张三项目评审群", "wxid_a", "A", 0, 1767225601, 1, "text", "群聊内容", "", "", "", "", "m", ""),
                ("u3", "222@chatroom", "重名群", "wxid_b", "B", 0, 1767225602, 1, "text", "群222消息", "", "", "", "", "m", ""),
                ("u4", "333@chatroom", "重名群", "wxid_c", "C", 0, 1767225603, 1, "text", "群333消息", "", "", "", "", "m", ""),
                ("u5", "444@chatroom", "进度_50%汇报", "wxid_d", "D", 0, 1767225604, 1, "text", "完成100%_done", "", "", "", "", "m", ""),
                ("u6", "444@chatroom", "进度_50%汇报", "wxid_d", "D", 0, 1767225605, 1, "text", "完成100Xdone", "", "", "", "", "m", ""),
                ("u7", "555@chatroom", "进度A50B汇报", "wxid_e", "E", 0, 1767225606, 1, "text", "干扰群", "", "", "", "", "m", ""),
            ]
            con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                msgs,
            )
            con.commit()
            con.close()

            # 1) 精确命中 "张三"，不混入 "张三项目评审群"
            res_zs = export_segment_markdown(str(archive_db), str(out_dir), str(out_dir / "seg_zs"), talker="张三")
            self.assertEqual(res_zs["messages"], 1)
            md_zs = Path(res_zs["md"]).read_text(encoding="utf-8")
            self.assertIn("私聊秘密", md_zs)
            self.assertNotIn("群聊内容", md_zs)

            # 2) 会话名与关键词含 % / _ 按字面匹配不误伤
            res_pct = export_segment_markdown(
                str(archive_db), str(out_dir), str(out_dir / "seg_pct"),
                talker="_50%", keyword="100%_done",
            )
            self.assertEqual(res_pct["messages"], 1)
            md_pct = Path(res_pct["md"]).read_text(encoding="utf-8")
            self.assertIn("完成100%_done", md_pct)
            self.assertNotIn("完成100Xdone", md_pct)
            self.assertNotIn("干扰群", md_pct)

            # 3) 重名群精确 name 命中 >1 报错并列出候选 talker ID
            with self.assertRaises(SystemExit) as cm_dup:
                export_segment_markdown(str(archive_db), str(out_dir), str(out_dir / "seg_dup"), talker="重名群")
            self.assertIn("222@chatroom", str(cm_dup.exception))
            self.assertIn("333@chatroom", str(cm_dup.exception))

            # 4) 模糊词命中多个会话同样报错并列出候选 talker ID
            with self.assertRaises(SystemExit) as cm_fuzzy:
                export_segment_markdown(str(archive_db), str(out_dir), str(out_dir / "seg_fuzzy"), talker="汇报")
            self.assertIn("444@chatroom", str(cm_fuzzy.exception))
            self.assertIn("555@chatroom", str(cm_fuzzy.exception))

            # 5) 改传精确 talker ID 可正常导出
            res_exact = export_segment_markdown(
                str(archive_db), str(out_dir), str(out_dir / "seg_222"), talker="222@chatroom"
            )
            self.assertEqual(res_exact["messages"], 1)
            self.assertIn("群222消息", Path(res_exact["md"]).read_text(encoding="utf-8"))

            # 6) 不传 talker 时仍支持跨会话合并导出
            res_all = export_segment_markdown(str(archive_db), str(out_dir), str(out_dir / "seg_all"), talker=None)
            self.assertEqual(res_all["messages"], 7)

    def test_legacy_misaligned_msg_fts_self_heals_on_incremental_run(self) -> None:
        """存量旧库 msg_fts.rowid 漂移或存在冗余行时，增量同步应自动对齐重建且不报 IntegrityError。"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_legacy"
            tbl = "Msg_" + acc.md5(talker)
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "旧友", "Old")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            # 模拟旧版 archive.db：messages 只有 rowid=1，但 msg_fts 已占用 rowid=2（且存在错位）
            con = sqlite3.connect(str(archive_db))
            con.executescript(SCHEMA)
            con.execute(
                "INSERT INTO messages(rowid,uid,talker,talker_name,sender,sender_name,is_self,ts,"
                "local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                " VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"{tbl}:1", talker, "旧友", talker, "旧友", 0, 1767225600,
                 1, "text", "历史消息一号", "", "引用旧文", "", "", tbl, ""),
            )
            # 故意在 msg_fts 插入偏移的 rowid=2 与冗余 rowid=3，模拟旧库无对齐写入
            con.execute(
                "INSERT INTO msg_fts(rowid,text,talker_name,uid) VALUES(2,'历史消息一号','旧友',?)",
                (f"{tbl}:1",),
            )
            con.execute(
                "INSERT INTO msg_fts(rowid,text,talker_name,uid) VALUES(3,'孤儿残留','旧友','ghost:99')",
            )
            con.commit()
            con.close()

            # 增量新增一条消息（将分配 messages.rowid=2，修复前会与 msg_fts.rowid=2 冲突炸库）
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [
                    (1, 10, 1, 1767225600, "历史消息一号", b"", 0, 2),
                    (2, 11, 1, 1767225660, "增量新消息二号", b"", 0, 2),
                ],
            )

            b = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            stats = b.run(verbose=False)
            self.assertEqual(stats["new"], 1)
            self.assertEqual(stats["dup"], 1)

            # 验证 _update_fts_row 在目标 rowid 被其他 uid 占用时也不会抛 IntegrityError
            b.cur.execute("DELETE FROM msg_fts WHERE rowid=2")
            b.cur.execute(
                "INSERT INTO msg_fts(rowid,text,talker_name,uid) VALUES(2,'占位冲突','旧友','other:uid')"
            )
            b._update_fts_row(2, f"{tbl}:2", "更新后的二号消息", "旧友")
            b.con.commit()
            b.close()

            con = sqlite3.connect(str(archive_db))
            self.assertEqual(con.execute("SELECT COUNT(*) FROM msg_fts").fetchone()[0], 2)
            misaligned = con.execute(
                "SELECT COUNT(*) FROM messages m LEFT JOIN msg_fts f ON m.rowid = f.rowid"
                " WHERE f.rowid IS NULL OR f.uid != m.uid"
            ).fetchone()[0]
            self.assertEqual(misaligned, 0)
            hit_old = con.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '引用旧文'").fetchall()
            hit_new = con.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '更新后的二号'").fetchall()
            self.assertEqual([r[0] for r in hit_old], [f"{tbl}:1"])
            self.assertEqual([r[0] for r in hit_new], [f"{tbl}:2"])
            con.close()

    def test_ghost_empty_session_cleaned_on_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_alive"
            tbl = "Msg_" + acc.md5(talker)
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "活跃好友", "Alive")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [(1, 10, 1, 1767225600, "hello", b"", 0, 1)],
            )

            b1 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            b1.run(verbose=False)
            # 预置无消息对应的残留 sessions 幽灵行
            b1.cur.execute(
                "INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts)"
                " VALUES('wxid_ghost', '幽灵会话', 5, 1767225000, 1767225100)"
            )
            b1.close()

            b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            b2.run(verbose=False)
            b2.close()

            con = sqlite3.connect(str(archive_db))
            sessions = con.execute("SELECT talker, msg_count FROM sessions ORDER BY talker").fetchall()
            con.close()
            self.assertEqual(sessions, [(talker, 1)])

    def test_incremental_media_backfill_missing_and_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_media_peer"
            tbl = "Msg_" + acc.md5(talker)
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "媒体好友", "MP")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            img_md5 = "1234567890abcdef1234567890abcdef"
            vid_md5 = "abcdef1234567890abcdef1234567890"
            img_xml = f'<msg><img md5="{img_md5}" /></msg>'
            vid_xml = f'<msg><videomsg md5="{vid_md5}" /></msg>'
            file_skip_xml = "<msg><appmsg><type>6</type><title>large.bin</title></appmsg></msg>"
            file_later_xml = "<msg><appmsg><type>6</type><title>later_big.bin</title></appmsg></msg>"

            # 首轮：仅 large.bin 存在且超过 1MB（skipped）；图片、视频与 later_big.bin 均为 missing
            f_dir = Path(acc.file_dir) / month
            f_dir.mkdir(parents=True, exist_ok=True)
            (f_dir / "large.bin").write_bytes(b"L" * (2 * 1024 * 1024))

            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [
                    (1, 101, 3, ts0, img_xml, b"", 0, 2),
                    (2, 102, 43, ts0 + 1, vid_xml, b"", 0, 2),
                    (3, 103, 49, ts0 + 2, file_skip_xml, b"", 0, 1),
                    (4, 104, 49, ts0 + 3, file_later_xml, b"", 0, 1),
                ],
            )

            b1 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db), max_media_mb=1)
            s1 = b1.run(verbose=False)
            b1.close()
            self.assertEqual(s1["new"], 4)
            self.assertEqual(s1["media_ok"], 0)
            self.assertEqual(s1["media_skipped"], 1)
            self.assertEqual(s1["media_miss"], 3)

            # 第二轮：later_big.bin 落盘但仍超 1MB -> 状态由 missing 刷新为 skipped
            (f_dir / "later_big.bin").write_bytes(b"M" * (2 * 1024 * 1024))
            b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db), max_media_mb=1)
            s2 = b2.run(verbose=False)
            b2.close()
            self.assertEqual(s2["new"], 0)
            con = sqlite3.connect(str(archive_db))
            st2_map = dict(con.execute("SELECT uid, status FROM media").fetchall())
            con.close()
            self.assertEqual(st2_map[f"{tbl}:4"], "skipped")

            # 第三轮：补齐图片与视频缓存并放宽 max_media_mb=5 -> 全部自动补齐且 new == 0
            img_dir = Path(acc.chat_attach_dir(talker)) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)
            # 明文 PNG 写入 .dat（decrypt_dat 无 key 时直接识别 PNG 头）
            (img_dir / f"{img_md5}.dat").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
            v_dir = Path(acc.video_dir) / month
            v_dir.mkdir(parents=True, exist_ok=True)
            (v_dir / f"{vid_md5}.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 64)

            b3 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db), max_media_mb=5)
            s3 = b3.run(verbose=False)
            b3.close()
            self.assertEqual(s3["new"], 0)
            self.assertEqual(s3["dup"], 4)
            self.assertEqual(s3["media_ok"], 4)

            con = sqlite3.connect(str(archive_db))
            mpaths = dict(con.execute("SELECT uid, media_path FROM messages").fetchall())
            mstatus = dict(con.execute("SELECT uid, status FROM media").fetchall())
            con.close()
            for lid in (1, 2, 3, 4):
                uid = f"{tbl}:{lid}"
                self.assertTrue(mpaths[uid])
                self.assertTrue((out_dir / mpaths[uid]).is_file())
                self.assertEqual(mstatus[uid], "ok")

    def test_image_packed_unrelated_hex_merges_xml_hdmd5_md5_and_hardlink_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_img_peer"
            tbl = "Msg_" + acc.md5(talker)
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "图片好友", "IP")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            noise_hex = b"00000000000000000000000000000000"
            hd_md5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            xml_md5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            hl_md5 = "cccccccccccccccccccccccccccccccc"

            # 消息1：packed 含无关 32 位 hex，但真实图片在 hdmd5 对应的 _h.dat
            img_dir = Path(acc.chat_attach_dir(talker)) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)
            hd_png = b"\x89PNG\r\n\x1a\n" + b"HD_CONTENT" * 8
            (img_dir / f"{hd_md5}_h.dat").write_bytes(hd_png)

            # 消息2：会话目录无文件，通过 hardlink.db（含大写 MD5 + 同目录兄弟 _h.dat）兜底命中
            hl_dir = Path(acc.attach_dir) / "u1" / "u2" / "Img"
            hl_dir.mkdir(parents=True, exist_ok=True)
            hl_thumb_jpg = b"\xff\xd8\xff\xe0" + b"THUMB" * 4
            hl_hd_webp = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"HLHD" * 8
            (hl_dir / f"{hl_md5}_t.dat").write_bytes(hl_thumb_jpg)
            (hl_dir / f"{hl_md5}_h.dat").write_bytes(hl_hd_webp)

            hl_db_path = dec_dir / "hardlink" / "hardlink.db"
            hl_db_path.parent.mkdir(parents=True, exist_ok=True)
            con = sqlite3.connect(str(hl_db_path))
            con.execute("CREATE TABLE dir2id(rowid INTEGER PRIMARY KEY, username TEXT)")
            con.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, dir1 INTEGER, dir2 INTEGER)")
            con.execute("INSERT INTO dir2id VALUES(1, 'u1'), (2, 'u2')")
            con.execute(
                "INSERT INTO image_hardlink_info_v4 VALUES(?, ?, 1, 2)",
                (hl_md5.upper(), f"{hl_md5}_t.dat"),
            )
            con.commit()
            con.close()

            xml1 = f'<msg><img md5="{xml_md5}" hdmd5="{hd_md5.upper()}" /></msg>'
            xml2 = f'<msg><img md5="{hl_md5.upper()}" /></msg>'
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [
                    (1, 101, 3, ts0, xml1, noise_hex, 0, 2),
                    (2, 102, 3, ts0 + 1, xml2, noise_hex, 0, 2),
                ],
            )

            b = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            stats = b.run(verbose=False)
            b.close()
            self.assertEqual(stats["new"], 2)
            self.assertEqual(stats["media_ok"], 2)

            con = sqlite3.connect(str(archive_db))
            mpaths = dict(con.execute("SELECT uid, media_path FROM messages").fetchall())
            msrcs = dict(con.execute("SELECT uid, src FROM media").fetchall())
            con.close()

            p1 = out_dir / mpaths[f"{tbl}:1"]
            p2 = out_dir / mpaths[f"{tbl}:2"]
            self.assertTrue(p1.name.endswith(".png"))
            self.assertEqual(p1.read_bytes(), hd_png)
            self.assertEqual(msrcs[f"{tbl}:1"], f"{hd_md5}_h.dat")

            self.assertTrue(p2.name.endswith(".webp"))
            self.assertEqual(p2.read_bytes(), hl_hd_webp)
            self.assertEqual(msrcs[f"{tbl}:2"], f"{hl_md5}_h.dat")

    def test_image_direct_display_first_without_ffmpeg_and_incremental_upgrade_with_ffmpeg(self) -> None:
        import subprocess
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_wxgf_peer"
            tbl = "Msg_" + acc.md5(talker)
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "WXGF好友", "WP")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            h = "dddddddddddddddddddddddddddddddd"
            img_dir = Path(acc.chat_attach_dir(talker)) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)
            wxgf_hd = b"wxgf\x00\x00\x00\x01\x40\x01\x02\x03"
            thumb_jpg = b"\xff\xd8\xff\xe0" + b"THUMB_JPG" * 4
            (img_dir / f"{h}_h.dat").write_bytes(wxgf_hd)
            (img_dir / f"{h}_t.dat").write_bytes(thumb_jpg)

            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [(1, 101, 3, ts0, f'<msg><img md5="{h}" /></msg>', b"", 0, 2)],
            )

            # 第一轮：无 ffmpeg -> 跳过无法直显的高清 wxgf，优先落盘可直显缩略图 .jpg，不残留 .wxgf
            with mock.patch("wxarchive.media.shutil.which", return_value=None):
                b1 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
                s1 = b1.run(verbose=False)
                b1.close()
            self.assertEqual(s1["new"], 1)
            con = sqlite3.connect(str(archive_db))
            mp1 = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:1",)).fetchone()[0]
            src1 = con.execute("SELECT src FROM media WHERE uid=?", (f"{tbl}:1",)).fetchone()[0]
            con.close()
            self.assertTrue(mp1.endswith(".jpg"))
            self.assertEqual(src1, f"{h}_t.dat")
            self.assertEqual(list((out_dir / "media").glob("*.wxgf")), [])

            # 第二轮：具备 ffmpeg -> 重跑增量自动将 _t.dat 升级为高清 .png 并清理孤儿 .jpg
            hd_png_bytes = b"\x89PNG\r\n\x1a\n" + b"HD_PNG_FROM_WXGF" * 8

            def fake_ffmpeg(cmd, **kwargs):
                Path(cmd[-1]).write_bytes(hd_png_bytes)
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("wxarchive.media.shutil.which", return_value="/usr/bin/ffmpeg"):
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_ffmpeg):
                    b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
                    s2 = b2.run(verbose=False)
                    b2.close()
            self.assertEqual(s2["new"], 0)
            self.assertEqual(s2["dup"], 1)
            con = sqlite3.connect(str(archive_db))
            mp2 = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:1",)).fetchone()[0]
            src2, size2, st2 = con.execute("SELECT src, size, status FROM media WHERE uid=?", (f"{tbl}:1",)).fetchone()
            con.close()
            self.assertTrue(mp2.endswith(".png"))
            self.assertEqual(src2, f"{h}_h.dat")
            self.assertEqual(size2, len(hd_png_bytes))
            self.assertEqual(st2, "ok")
            self.assertEqual((out_dir / mp2).read_bytes(), hd_png_bytes)
            self.assertFalse((out_dir / mp1).exists())

    def test_incremental_self_heal_and_upgrade_top_level_and_nested_record_with_orphan_cleanup(self) -> None:
        import json
        import subprocess
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            media_dir = out_dir / "media"
            media_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_heal_peer"
            tmd5 = acc.md5(talker)
            tbl = "Msg_" + tmd5
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "自愈好友", "HP")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            img_dir = Path(acc.chat_attach_dir(talker)) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)

            h_webp = "11111111111111111111111111111111"
            h_wxgf = "22222222222222222222222222222222"
            h_miss = "33333333333333333333333333333333"
            h_upg = "44444444444444444444444444444444"
            h_corrupt = "55555555555555555555555555555555"
            h_unsafe = "66666666666666666666666666666666"
            h_rec_hl = "77777777777777777777777777777777"

            webp_bytes = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"WEBP" * 8
            wxgf_bytes = b"wxgf\x00\x00\x00\x01\x40\x01\x02\x03"
            png_from_wxgf = b"\x89PNG\r\n\x1a\n" + b"WXGF2PNG" * 8
            miss_jpg = b"\xff\xd8\xff\xe0" + b"RESTORED" * 8
            upg_hd_png = b"\x89PNG\r\n\x1a\n" + b"UPGRADED_HD" * 10
            good_keep_jpg = b"\xff\xd8\xff\xe0" + b"KEEP_GOOD_THUMB" * 4
            unsafe_new_png = b"\x89PNG\r\n\x1a\n" + b"NEW_SAFE" * 8

            (img_dir / f"{h_webp}.dat").write_bytes(webp_bytes)
            (img_dir / f"{h_wxgf}.dat").write_bytes(wxgf_bytes)
            (img_dir / f"{h_miss}.dat").write_bytes(miss_jpg)
            (img_dir / f"{h_upg}_h.dat").write_bytes(upg_hd_png)
            # 损坏的 V2 _h.dat（截断），用于验证不反向降级已有好图
            (img_dir / f"{h_corrupt}_h.dat").write_bytes(media_mod.V2_SIG + b"\x00" * 5)
            (img_dir / f"{h_unsafe}.dat").write_bytes(unsafe_new_png)

            # 嵌套合并转发媒体：slot 内层 0_0 原本只有 0_0_t，现 hardlink.db 有高清 WebP
            rec_hex16 = "abcdef0123456789"
            rec_img_dir = Path(acc.chat_attach_dir(talker)) / "2026-01" / "Rec" / rec_hex16 / "Img"
            rec_img_dir.mkdir(parents=True, exist_ok=True)
            (rec_img_dir / "0_0_t").write_bytes(b"\xff\xd8\xff\xe0" + b"REC_THUMB" * 2)

            hl_dir = Path(acc.attach_dir) / "u1" / "u2" / "Img"
            hl_dir.mkdir(parents=True, exist_ok=True)
            rec_hd_webp = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"REC_HD_WEBP" * 8
            (hl_dir / f"{h_rec_hl}_h.dat").write_bytes(rec_hd_webp)
            hl_db = dec_dir / "hardlink" / "hardlink.db"
            hl_db.parent.mkdir(parents=True, exist_ok=True)
            con_hl = sqlite3.connect(str(hl_db))
            con_hl.execute("CREATE TABLE dir2id(rowid INTEGER PRIMARY KEY, username TEXT)")
            con_hl.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, dir1 INTEGER, dir2 INTEGER)")
            con_hl.execute("INSERT INTO dir2id VALUES(1, 'u1'), (2, 'u2')")
            con_hl.execute("INSERT INTO image_hardlink_info_v4 VALUES(?, ?, 1, 2)", (h_rec_hl, f"{h_rec_hl}_h.dat"))
            con_hl.commit()
            con_hl.close()

            nested_rec_xml = (
                "<msg><appmsg><type>19</type><title>外层转发</title>"
                "<recorditem><![CDATA[<recordinfo><title>外层转发</title><datalist>"
                "<dataitem datatype=\"17\"><datatitle>内层转发</datatitle><recordxml><recordinfo>"
                "<title>内层转发</title><datalist>"
                f"<dataitem datatype=\"2\"><fullmd5>{h_rec_hl}</fullmd5></dataitem>"
                "</datalist></recordinfo></recordxml></dataitem>"
                "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
            )

            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, talker)],
                tbl,
                [
                    (1, 101, 3, ts0, f'<msg><img md5="{h_webp}" /></msg>', b"", 0, 2),
                    (2, 102, 3, ts0 + 1, f'<msg><img md5="{h_wxgf}" /></msg>', b"", 0, 2),
                    (3, 103, 3, ts0 + 2, f'<msg><img md5="{h_miss}" /></msg>', b"", 0, 2),
                    (4, 104, 3, ts0 + 3, f'<msg><img md5="{h_upg}" /></msg>', b"", 0, 2),
                    (5, 105, 3, ts0 + 4, f'<msg><img md5="{h_corrupt}" /></msg>', b"", 0, 2),
                    (6, 106, 3, ts0 + 5, f'<msg><img md5="{h_unsafe}" /></msg>', b"", 0, 2),
                    (7, 107, 49, ts0 + 6, nested_rec_xml, rec_hex16.encode("ascii"), 0, 2),
                ],
            )

            # 预置旧版存量 archive.db 与旧导出文件（含 .bin / .wxgf / 缺失 / _t.dat / 越界&软链接）
            b_init = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            b_init.close()

            old_bin = media_dir / "old_webp.bin"
            old_bin.write_bytes(webp_bytes)
            old_wxgf = media_dir / "old_img.wxgf"
            old_wxgf.write_bytes(wxgf_bytes)
            old_thumb = media_dir / "old_upg_t.jpg"
            old_thumb.write_bytes(b"\xff\xd8\xff\xe0" + b"OLD_T" * 2)
            old_good = media_dir / "old_corrupt_t.jpg"
            old_good.write_bytes(good_keep_jpg)
            outside_file = base / "outside_keep.jpg"
            outside_file.write_bytes(b"\xff\xd8\xff\xe0OUTSIDE")
            sym_old = media_dir / "old_sym.jpg"
            os.symlink(str(outside_file), str(sym_old))
            old_rec_thumb = media_dir / "old_rec_0_0_t.jpg"
            old_rec_thumb.write_bytes(b"\xff\xd8\xff\xe0" + b"OLD_REC_T" * 2)

            old_rec_extra = json.dumps({
                "title": "外层转发",
                "items": [{
                    "sender": "", "time": "", "kind": "record", "title": "内层转发",
                    "text": "[聊天记录] 内层转发（1 条）", "url": "",
                    "record": {
                        "title": "内层转发",
                        "items": [{
                            "sender": "", "time": "", "kind": "image", "title": "",
                            "text": "[图片]", "url": "",
                            "media_path": "media/old_rec_0_0_t.jpg",
                        }],
                    },
                }],
            }, ensure_ascii=False)

            con = sqlite3.connect(str(archive_db))
            seed_msgs = [
                (f"{tbl}:1", talker, "自愈好友", talker, "自愈好友", 0, ts0, 3, "image", "[图片]", "", "", "media/old_webp.bin", "image", tbl, ""),
                (f"{tbl}:2", talker, "自愈好友", talker, "自愈好友", 0, ts0 + 1, 3, "image", "[图片]", "", "", "media/old_img.wxgf", "image", tbl, ""),
                (f"{tbl}:3", talker, "自愈好友", talker, "自愈好友", 0, ts0 + 2, 3, "image", "[图片]", "", "", "media/gone.jpg", "image", tbl, ""),
                (f"{tbl}:4", talker, "自愈好友", talker, "自愈好友", 0, ts0 + 3, 3, "image", "[图片]", "", "", "media/old_upg_t.jpg", "image", tbl, ""),
                (f"{tbl}:5", talker, "自愈好友", talker, "自愈好友", 0, ts0 + 4, 3, "image", "[图片]", "", "", "media/old_corrupt_t.jpg", "image", tbl, ""),
                (f"{tbl}:6", talker, "自愈好友", talker, "自愈好友", 0, ts0 + 5, 3, "image", "[图片]", "", "", "media/old_sym.jpg", "image", tbl, ""),
                (f"{tbl}:7", talker, "自愈好友", talker, "自愈好友", 0, ts0 + 6, 49, "record", "[聊天记录] 外层转发", "", "", "", "", tbl, old_rec_extra),
            ]
            con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                seed_msgs,
            )
            seed_media = [
                (f"{tbl}:1", f"{tbl}:1", "image", "old_webp.bin", f"{h_webp}.dat", "media/old_webp.bin", len(webp_bytes), "ok"),
                (f"{tbl}:2", f"{tbl}:2", "image", "old_img.wxgf", f"{h_wxgf}.dat", "media/old_img.wxgf", len(wxgf_bytes), "ok"),
                (f"{tbl}:3", f"{tbl}:3", "image", "gone.jpg", f"{h_miss}.dat", "media/gone.jpg", 10, "ok"),
                (f"{tbl}:4", f"{tbl}:4", "image", "old_upg_t.jpg", f"{h_upg}_t.dat", "media/old_upg_t.jpg", 14, "ok"),
                (f"{tbl}:5", f"{tbl}:5", "image", "old_corrupt_t.jpg", f"{h_corrupt}_t.dat", "media/old_corrupt_t.jpg", len(good_keep_jpg), "ok"),
                (f"{tbl}:6", f"{tbl}:6", "image", "old_sym.jpg", f"{h_unsafe}_t.dat", "media/old_sym.jpg", 10, "ok"),
            ]
            con.executemany(
                "INSERT INTO media(id,uid,kind,name,src,out,size,status) VALUES(?,?,?,?,?,?,?,?)",
                seed_media,
            )
            con.commit()
            con.close()

            def fake_ffmpeg(cmd, **kwargs):
                Path(cmd[-1]).write_bytes(png_from_wxgf)
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch("wxarchive.media.shutil.which", return_value="/usr/bin/ffmpeg"):
                with mock.patch("wxarchive.media.subprocess.run", side_effect=fake_ffmpeg):
                    b_heal = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
                    stats = b_heal.run(verbose=False)
                    b_heal.close()

            self.assertEqual(stats["new"], 0)
            self.assertEqual(stats["dup"], 7)

            con = sqlite3.connect(str(archive_db))
            msg_map = {
                r[0]: (r[1], r[2])
                for r in con.execute("SELECT uid, media_path, extra FROM messages").fetchall()
            }
            med_map = {
                r[0]: (r[1], r[2], r[3])
                for r in con.execute("SELECT uid, src, out, status FROM media").fetchall()
            }
            con.close()

            # 1) .bin WebP -> .webp，旧 .bin 清理
            self.assertTrue(msg_map[f"{tbl}:1"][0].endswith(".webp"))
            self.assertEqual((out_dir / msg_map[f"{tbl}:1"][0]).read_bytes(), webp_bytes)
            self.assertFalse(old_bin.exists())

            # 2) .wxgf -> .png，旧 .wxgf 清理
            self.assertTrue(msg_map[f"{tbl}:2"][0].endswith(".png"))
            self.assertEqual((out_dir / msg_map[f"{tbl}:2"][0]).read_bytes(), png_from_wxgf)
            self.assertFalse(old_wxgf.exists())

            # 3) 丢失的导出文件恢复
            self.assertTrue(msg_map[f"{tbl}:3"][0].endswith(".jpg"))
            self.assertEqual((out_dir / msg_map[f"{tbl}:3"][0]).read_bytes(), miss_jpg)

            # 4) _t.dat -> _h.dat，media 表同步更新，孤儿旧缩略图清理
            self.assertTrue(msg_map[f"{tbl}:4"][0].endswith(".png"))
            self.assertEqual((out_dir / msg_map[f"{tbl}:4"][0]).read_bytes(), upg_hd_png)
            self.assertEqual(med_map[f"{tbl}:4"][0], f"{h_upg}_h.dat")
            self.assertEqual(med_map[f"{tbl}:4"][1], msg_map[f"{tbl}:4"][0])
            self.assertEqual(med_map[f"{tbl}:4"][2], "ok")
            self.assertFalse(old_thumb.exists())

            # 5) 损坏的 _h.dat 绝不反向降级已有好图
            self.assertEqual(msg_map[f"{tbl}:5"][0], "media/old_corrupt_t.jpg")
            self.assertEqual(old_good.read_bytes(), good_keep_jpg)

            # 6) 软链接旧路径自愈为安全常规文件，且绝不误删软链接及其指向的外部文件
            self.assertTrue(msg_map[f"{tbl}:6"][0].endswith(".png"))
            self.assertTrue(os.path.islink(str(sym_old)))
            self.assertTrue(outside_file.exists())

            # 7) 嵌套合并转发子项图片由 _t 升级为 hardlink.db 高清 .webp，并清理旧孤儿缩略图
            new_rec = json.loads(msg_map[f"{tbl}:7"][1])
            inner_img = new_rec["items"][0]["record"]["items"][0]
            self.assertTrue(inner_img["media_path"].endswith(".webp"))
            self.assertEqual((out_dir / inner_img["media_path"]).read_bytes(), rec_hd_webp)
            self.assertFalse(old_rec_thumb.exists())

    def test_paths_hardening_kvcomm_symlinks_clean_wxid_and_pick_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1) 缺 xwechat_files 返回 []
            empty_c = base / "empty_container"
            empty_c.mkdir()
            self.assertEqual(wx_paths.find_accounts(str(empty_c)), [])

            # 2) _find_kvcomm 对含 [1]/* 的容器路径正确工作、剪枝 xwechat_files、跳过软链
            special_c = base / "box_[1]_*"
            kv_ok = special_c / "app_data" / "net" / "kvcomm" / "key_123456_a.statistic"
            kv_ok.parent.mkdir(parents=True)
            kv_ok.write_bytes(b"ok")
            kv_in_xwechat = special_c / "xwechat_files" / "kvcomm" / "key_999999_b.statistic"
            kv_in_xwechat.parent.mkdir(parents=True)
            kv_in_xwechat.write_bytes(b"should-prune")
            kv_sym_target = base / "outside_kv.statistic"
            kv_sym_target.write_bytes(b"outside")
            os.symlink(str(kv_sym_target), str(kv_ok.parent / "key_777777_sym.statistic"))

            found_kv = wx_paths._find_kvcomm(str(special_c))
            self.assertEqual(found_kv, [str(kv_ok)])

            # 3) find_accounts / find_message_shards / db_files 过滤软链并容错 OSError
            acc1_db = special_c / "xwechat_files" / "wxid_a_b_8a1e" / "db_storage" / "message"
            acc1_db.mkdir(parents=True)
            (acc1_db / "message_0.db").write_bytes(b"db0")
            outside_db = base / "outside.db"
            outside_db.write_bytes(b"ext")
            os.symlink(str(outside_db), str(acc1_db / "message_1.db"))
            os.symlink(str(outside_db), str(acc1_db.parent / "linked.db"))

            # 软链账号目录与软链 db_storage 均被跳过
            real_other = base / "real_other_acc"
            (real_other / "db_storage").mkdir(parents=True)
            os.symlink(str(real_other), str(special_c / "xwechat_files" / "wxid_sym_acc"))
            sym_db_acc = special_c / "xwechat_files" / "wxid_sym_db"
            sym_db_acc.mkdir(parents=True)
            os.symlink(str(real_other / "db_storage"), str(sym_db_acc / "db_storage"))

            accts = wx_paths.find_accounts(str(special_c))
            self.assertEqual([a.wxid for a in accts], ["wxid_a_b_8a1e"])
            acc1 = accts[0]
            self.assertEqual([idx for idx, _ in wx_paths.find_message_shards(str(acc1_db))], [0])
            self.assertEqual([os.path.basename(p) for p in acc1.db_files()], ["message_0.db"])

            # 4) clean_wxid 覆盖 wxid_a_b_8a1e 与 alice_1a2b，且 media.clean_wxid 复用同一实现
            self.assertIs(media_mod.clean_wxid, wx_paths.clean_wxid)
            self.assertEqual(wx_paths.clean_wxid("wxid_a_b_8a1e"), "wxid_a_b")
            self.assertEqual(wx_paths.clean_wxid("alice_1a2b"), "alice")
            self.assertEqual(wx_paths.clean_wxid("_1a2b"), "_1a2b")
            self.assertEqual(wx_paths.clean_wxid("wxid_plain"), "wxid_plain")
            self.assertEqual(acc1.wxid_clean, "wxid_a_b")
            self.assertTrue(acc1.is_me("wxid_a_b_8a1e"))
            self.assertTrue(acc1.is_me("wxid_a_b"))

            # 5) pick_account 兼容 wxid_clean，且多账号同 wxid_clean 时明确报错列出候选目录名
            self.assertEqual(wx_paths.pick_account(wxid="wxid_a_b", container=str(special_c)).wxid, "wxid_a_b_8a1e")
            acc2_db = special_c / "xwechat_files" / "wxid_a_b_9f00" / "db_storage" / "message"
            acc2_db.mkdir(parents=True)
            (acc2_db / "message_0.db").write_bytes(b"db0")
            self.assertEqual(wx_paths.pick_account(wxid="wxid_a_b_9f00", container=str(special_c)).wxid, "wxid_a_b_9f00")
            with self.assertRaises(SystemExit) as cm_amb:
                wx_paths.pick_account(wxid="wxid_a_b", container=str(special_c))
            self.assertIn("wxid_a_b_8a1e", str(cm_amb.exception))
            self.assertIn("wxid_a_b_9f00", str(cm_amb.exception))


if __name__ == "__main__":
    unittest.main()
