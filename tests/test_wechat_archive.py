"""个人微信归档构建与导出回归测试（全合成数据 + tempfile）。"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wxarchive.archive import Builder, SCHEMA, export_segment_markdown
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


if __name__ == "__main__":
    unittest.main()
