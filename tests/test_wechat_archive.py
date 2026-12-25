"""个人微信归档构建与导出回归测试（全合成数据 + tempfile）。"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wxarchive import media as media_mod
from wxarchive import paths as wx_paths
from wxarchive.archive import (
    Builder,
    MAX_UNZSTD_BYTES,
    SCHEMA,
    _collect_record_media_paths,
    _is_safe_archive_media,
    _render_record_md,
    _uid_tag,
    export_segment_markdown,
    normalize_ts,
    unzstd,
)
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
        self.assertRegex(media_mod._month_dir(1767225600000), r"^(2025-12|2026-01)$")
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
            b1.con.commit()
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

    def test_builder_init_failure_closes_connection_and_context_manager_idempotent(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            out_dir.mkdir(parents=True)
            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")

            # 1) 损坏 DB 导致 __init__ 失败时自动关闭连接，不泄漏
            bad_db = out_dir / "corrupt.db"
            bad_db.write_bytes(b"NOT A SQLITE DATABASE HEADER" * 8)
            opened_cons: list[sqlite3.Connection] = []
            orig_connect = sqlite3.connect

            def _track_connect(*args, **kwargs):
                c = orig_connect(*args, **kwargs)
                opened_cons.append(c)
                return c

            with mock.patch("wxarchive.archive.sqlite3.connect", side_effect=_track_connect):
                with self.assertRaises(sqlite3.DatabaseError):
                    Builder(acc, str(dec_dir), str(out_dir), str(bad_db))
            self.assertEqual(len(opened_cons), 1)
            with self.assertRaises(sqlite3.ProgrammingError):
                opened_cons[0].execute("SELECT 1")

            # 2) RecIndex 初始化异常时同样自动关闭连接
            good_db = out_dir / "rec_fail.db"
            opened_cons.clear()
            with mock.patch("wxarchive.archive.sqlite3.connect", side_effect=_track_connect):
                with mock.patch("wxarchive.media.RecIndex", side_effect=RuntimeError("boom rec")):
                    with self.assertRaisesRegex(RuntimeError, "boom rec"):
                        Builder(acc, str(dec_dir), str(out_dir), str(good_db))
            self.assertEqual(len(opened_cons), 1)
            with self.assertRaises(sqlite3.ProgrammingError):
                opened_cons[0].execute("SELECT 1")

            # 3) 旧库缺少 extra 列时，__init__ 迁移后立即 close() 仍保留 extra 列
            legacy_db = out_dir / "legacy.db"
            con = sqlite3.connect(str(legacy_db))
            con.execute(
                "CREATE TABLE messages("
                "uid TEXT PRIMARY KEY, talker TEXT, talker_name TEXT, sender TEXT,"
                "sender_name TEXT, is_self INTEGER DEFAULT 0, ts INTEGER, local_type INTEGER,"
                "kind TEXT, text TEXT, url TEXT, quoted TEXT, media_path TEXT,"
                "media_kind TEXT, src_table TEXT)"
            )
            con.commit()
            con.close()

            with Builder(acc, str(dec_dir), str(out_dir), str(legacy_db)) as b:
                # 幂等 close：显式多次调用不抛异常
                b.close()
                b.close()
            # __exit__ 再次调用 close() 也安全幂等

            con2 = sqlite3.connect(str(legacy_db))
            cols = {r[1] for r in con2.execute("PRAGMA table_info(messages)")}
            con2.close()
            self.assertIn("extra", cols)

    def test_builder_run_rollback_preserves_db_and_old_media_on_failure(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_rb"
            tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            h_img = "11111111222222223333333344444444"
            img_xml = f'<msg><img md5="{h_img}" /></msg>'

            img_dir = Path(acc.attach_dir) / acc.md5(talker) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)
            thumb_jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x00" * 32
            (img_dir / f"{h_img}_t.dat").write_bytes(thumb_jpg)

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "初始名", "Init")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [(1, 10, 3, ts0, img_xml, b"", 0, 1)],
            )

            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b1:
                b1.run(verbose=False)

            con = sqlite3.connect(str(archive_db))
            old_mpath = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:1",)).fetchone()[0]
            con.close()
            old_abs = out_dir / old_mpath
            self.assertTrue(old_abs.is_file())

            # 第二轮：更新联系人名 + 提供高清图（触发替换旧图）+ 新增一条消息，但在 _rebuild_sessions 中途抛异常
            hd_png = b"\x89PNG\r\n\x1a\n" + b"H" * 128
            (img_dir / f"{h_img}_h.dat").write_bytes(hd_png)
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "变更后名", "New"), ("wxid_new", "新联系人", "N")],
            )
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [
                    (1, 10, 3, ts0, img_xml, b"", 0, 1),
                    (2, 11, 1, ts0 + 60, "新消息不应提交", b"", 0, 1),
                ],
            )

            b2 = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
            try:
                with mock.patch.object(b2, "_rebuild_sessions", side_effect=RuntimeError("mid-run crash")):
                    with self.assertRaisesRegex(RuntimeError, "mid-run crash"):
                        b2.run(verbose=False)
            finally:
                b2.close()

            # 验证事务完全回滚：contacts / messages / sessions 均保持第一轮一致，且旧图未被提前删除
            con = sqlite3.connect(str(archive_db))
            contacts = con.execute("SELECT username, name FROM contacts ORDER BY username").fetchall()
            msgs = con.execute("SELECT uid, media_path FROM messages ORDER BY uid").fetchall()
            sessions = con.execute("SELECT talker, name, msg_count FROM sessions").fetchall()
            con.close()
            self.assertEqual(contacts, [("wxid_me", "Me"), (talker, "初始名")])
            self.assertEqual(msgs, [(f"{tbl}:1", old_mpath)])
            self.assertEqual(sessions, [(talker, "初始名", 1)])
            self.assertTrue(old_abs.is_file())
            self.assertEqual(old_abs.read_bytes(), thumb_jpg)

    def test_builder_orphan_cleanup_apfs_case_equiv_revive_and_inode_replace(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            media_dir = out_dir / "media"
            media_dir.mkdir(parents=True)
            archive_db = out_dir / "archive.db"

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_ref"
            tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            img_dir = Path(acc.attach_dir) / acc.md5(talker) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)

            h1 = "aaaa1111aaaa1111aaaa1111aaaa1111"
            h2 = "bbbb2222bbbb2222bbbb2222bbbb2222"
            h3 = "cccc3333cccc3333cccc3333cccc3333"
            h4 = "dddd4444dddd4444dddd4444dddd4444"
            h5 = "eeee5555eeee5555eeee5555eeee5555"

            # 构造物理共享文件（APFS 大小写变体 & 等价路径）
            shared_case = media_dir / "SharedCase.PNG"
            shared_case.write_bytes(b"\x89PNG\r\n\x1a\n" + b"S" * 24)
            # 检测当前文件系统是否大小写不敏感；若是大小写敏感则创建硬链接模拟同 inode 变体
            case_variant_p = media_dir / "sharedcase.png"
            if not case_variant_p.exists():
                os.link(str(shared_case), str(case_variant_p))

            equiv_file = media_dir / "equiv.jpg"
            equiv_file.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x01" * 24)

            revive_file = media_dir / "revive_me.jpg"
            revive_file.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x02" * 24)

            # 同名 os.replace 升级换 inode 目标文件
            tag5 = _uid_tag(f"{tbl}:5")
            same_name_target = media_dir / f"{tag5}_{h5[:12]}.png"
            same_name_target.write_bytes(b"\x89PNG\r\n\x1a\n" + b"O" * 16)
            old_same_ino = os.lstat(str(same_name_target)).st_ino

            # 候选源：
            # h1 升级成新图（原指 media/SharedCase.PNG，另一条指 media/sharedcase.png）
            (img_dir / f"{h1}_h.dat").write_bytes(b"\x89PNG\r\n\x1a\n" + b"1" * 96)
            # h2 升级成新图（原指 ./media/equiv.jpg，另一条指 media//equiv.jpg）
            (img_dir / f"{h2}_h.dat").write_bytes(b"\x89PNG\r\n\x1a\n" + b"2" * 96)
            # h3 升级成新图（原指 media/revive_me.jpg），但同轮消息 4 新增又引用了 media/revive_me.jpg（先归零后复活）
            (img_dir / f"{h3}_h.dat").write_bytes(b"\x89PNG\r\n\x1a\n" + b"3" * 96)
            # h5 同名 os.replace 升级为更大 PNG（不带后缀的 h5.dat 产生同名 {tag5}_{h5[:12]}.png）
            new_same_png = b"\x89PNG\r\n\x1a\n" + b"N" * 256
            (img_dir / f"{h5}.dat").write_bytes(new_same_png)

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "引用测试", "Ref")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            # 预置历史 archive.db
            con = sqlite3.connect(str(archive_db))
            con.executescript(SCHEMA)
            preset = [
                (f"{tbl}:1", "media/SharedCase.PNG", f"{h1}_t.dat"),
                (f"{tbl}:10", "media/sharedcase.png", f"{h1}_h.dat"),
                (f"{tbl}:2", "./media/equiv.jpg", f"{h2}_t.dat"),
                (f"{tbl}:20", "media//equiv.jpg", f"{h2}_h.dat"),
                (f"{tbl}:3", "media/revive_me.jpg", f"{h3}_t.dat"),
                (f"{tbl}:5", f"media/{same_name_target.name}", f"{h5}_t.dat"),
            ]
            for idx, (uid, mpath, msrc) in enumerate(preset, start=1):
                con.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                    "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES(?,?,?,?,?,0,?,3,'image','[图片]','','',?,'image',?,'')",
                    (uid, talker, "引用测试", talker, "引用测试", ts0 + idx, mpath, tbl),
                )
                con.execute(
                    "INSERT INTO media(id,uid,kind,name,src,out,size,status) VALUES(?,?,?,?,?,?,?,?)",
                    (uid, uid, "image", os.path.basename(mpath), msrc, mpath, 32, "ok"),
                )
            con.commit()
            con.close()

            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [
                    (1, 1, 3, ts0 + 1, f'<msg><img md5="{h1}" /></msg>', b"", 0, 1),
                    (2, 2, 3, ts0 + 2, f'<msg><img md5="{h2}" /></msg>', b"", 0, 1),
                    (3, 3, 3, ts0 + 3, f'<msg><img md5="{h3}" /></msg>', b"", 0, 1),
                    (4, 4, 3, ts0 + 4, f'<msg><img md5="{h4}" /></msg>', b"", 0, 1),
                    (5, 5, 3, ts0 + 5, f'<msg><img md5="{h5}" /></msg>', b"", 0, 1),
                ],
            )

            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                orig_save = b._save_image

                def _save_with_revive(uid, *args, **kwargs):
                    if uid == f"{tbl}:4":
                        # 模拟同轮新消息复活引用 media/revive_me.jpg
                        return "media/revive_me.jpg", "revive.dat"
                    return orig_save(uid, *args, **kwargs)

                with mock.patch.object(b, "_save_image", side_effect=_save_with_revive):
                    b.run(verbose=False)

            # 1) 大小写共享文件未被误删
            self.assertTrue(shared_case.is_file())
            # 2) 等价路径共享文件未被误删
            self.assertTrue(equiv_file.is_file())
            # 3) 先归零后复活引用的文件未被误删
            self.assertTrue(revive_file.is_file())
            # 4) 同名升级遵循防原地覆写保护：新图写入带哈希后缀的新路径，旧目标文件在 commit 后清理
            self.assertFalse(same_name_target.exists())
            con_chk = sqlite3.connect(str(archive_db))
            new_same_rel = con_chk.execute(
                "SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:5",)
            ).fetchone()[0]
            con_chk.close()
            self.assertNotEqual(new_same_rel, f"media/{same_name_target.name}")
            new_same_path = out_dir / new_same_rel
            self.assertTrue(new_same_path.is_file())
            self.assertEqual(new_same_path.read_bytes(), new_same_png)
            self.assertNotEqual(os.lstat(str(new_same_path)).st_ino, old_same_ino)

    def test_builder_sql_injection_table_filter_ro_uri_and_jsonl_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 路径包含 ? # % 特殊字符，验证只读 URI 编码兼容
            base = Path(tmp) / "dir?a=1#frag%20space"
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=str(base), wxid="wxid_me")
            talker = "wxid_safe"
            valid_tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "安全好友", "Safe")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            msg_db = dec_dir / "message" / "message_0.db"
            _init_msg_db(
                msg_db,
                [(1, talker)],
                valid_tbl,
                [
                    (1, 10, 1, ts0, "第一条合法消息", b"", 0, 1),
                    (2, 11, 1, ts0 + 10, "第二条合法消息", b"", 0, 1),
                    (3, 12, 1, ts0 + 20, "第三条合法消息", b"", 0, 1),
                ],
            )

            # 注入恶意表名、非 32 位 hex 杂表与小写前缀表，并开启 WAL 模式
            con = sqlite3.connect(str(msg_db))
            con.execute("PRAGMA journal_mode=WAL")
            evil_tbl = "Msg_deadbeef] UNION SELECT 99,99,1,1767225600,'INJECTED',X'',0,1 --"
            con.execute(f'CREATE TABLE "{evil_tbl}"(x TEXT)')
            con.execute(f'INSERT INTO "{evil_tbl}" VALUES(\'secret\')')
            con.execute(
                "CREATE TABLE [Msg_short]("
                "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
                "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
                "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
            )
            con.execute("INSERT INTO [Msg_short] VALUES(1,1,1,1767225600,'杂表',X'',0,1)")
            con.execute(
                f"CREATE TABLE [msg_{acc.md5('wxid_lower')}]("
                "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
                "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
                "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
            )
            con.execute(
                f"INSERT INTO [msg_{acc.md5('wxid_lower')}] VALUES(1,1,1,1767225600,'小写前缀',X'',0,1)"
            )
            con.commit()
            con.close()

            # 将 message 目录设为只读（0o555），验证 WAL 库能自动回退 immutable=1 只读打开
            msg_dir = msg_db.parent
            os.chmod(str(msg_dir), 0o555)
            try:
                with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                    stats = b.run(verbose=False)
                    self.assertEqual(stats["new"], 3)

                    # export_jsonl limit 正数生效，0/负数/bool 不拼接非法 SQL
                    j_pos = out_dir / "lim2.jsonl"
                    self.assertEqual(b.export_jsonl(str(j_pos), limit=2), 2)
                    self.assertEqual(len(j_pos.read_text(encoding="utf-8").splitlines()), 2)

                    j_zero = out_dir / "lim0.jsonl"
                    self.assertEqual(b.export_jsonl(str(j_zero), limit=0), 3)

                    j_neg = out_dir / "limneg.jsonl"
                    self.assertEqual(b.export_jsonl(str(j_neg), limit=-5), 3)

                    j_bool = out_dir / "limbool.jsonl"
                    self.assertEqual(b.export_jsonl(str(j_bool), limit=True), 3)
            finally:
                os.chmod(str(msg_dir), 0o755)

            con = sqlite3.connect(str(archive_db))
            sessions = con.execute("SELECT talker, msg_count FROM sessions").fetchall()
            texts = [r[0] for r in con.execute("SELECT text FROM messages ORDER BY ts")]
            con.close()
            self.assertEqual(sessions, [(talker, 3)])
            self.assertEqual(texts, ["第一条合法消息", "第二条合法消息", "第三条合法消息"])

            # 验证 export_segment_markdown 也能以只读模式打开含特殊字符路径的 WAL 归档库
            con = sqlite3.connect(str(archive_db))
            con.execute("PRAGMA journal_mode=WAL")
            con.commit()
            con.close()
            os.chmod(str(out_dir), 0o555)
            try:
                md_out = base / "md_export" / "seg.md"
                res = export_segment_markdown(
                    str(archive_db), str(out_dir), str(md_out), talker=talker, copy_media=False
                )
                self.assertEqual(res["messages"], 3)
                self.assertTrue(md_out.is_file())
            finally:
                os.chmod(str(out_dir), 0o755)

    def test_builder_degraded_image_state_machine_no_downgrade_and_platform_meta(self) -> None:
        import json
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_deg"
            tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            img_dir = Path(acc.attach_dir) / acc.md5(talker) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)

            h_wxgf = "10101010101010101010101010101010"
            h_bin = "20202020202020202020202020202020"
            h_rec_wxgf = "30303030303030303030303030303030"
            h_rec_bin = "40404040404040404040404040404040"

            wxgf_bytes = b"wxgf" + b"\x00\x00\x01\x40" + b"W" * 32
            bin_bytes = b"UNKNOWN_RAW_PAYLOAD_" + b"B" * 24

            (img_dir / f"{h_wxgf}.dat").write_bytes(wxgf_bytes)
            (img_dir / f"{h_bin}.dat").write_bytes(bin_bytes)

            # 合并转发记录里的两张降级子图（.wxgf 与 .bin），经 hardlink.db 定位
            hl_db = dec_dir / "hardlink" / "hardlink.db"
            hl_db.parent.mkdir(parents=True, exist_ok=True)
            rec_img_dir = Path(acc.attach_dir) / "u1" / "u2" / "Img"
            rec_img_dir.mkdir(parents=True, exist_ok=True)
            (rec_img_dir / f"{h_rec_wxgf}.dat").write_bytes(wxgf_bytes)
            (rec_img_dir / f"{h_rec_bin}.dat").write_bytes(bin_bytes)

            hl_con = sqlite3.connect(str(hl_db))
            hl_con.execute("CREATE TABLE dir2id(rowid INTEGER PRIMARY KEY, username TEXT)")
            hl_con.execute(
                "CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, dir1 INTEGER, dir2 INTEGER)"
            )
            hl_con.execute("INSERT INTO dir2id(rowid, username) VALUES(1, 'u1'), (2, 'u2')")
            hl_con.execute(
                "INSERT INTO image_hardlink_info_v4(md5, file_name, dir1, dir2) VALUES(?, ?, 1, 2)",
                (h_rec_wxgf, f"{h_rec_wxgf}.dat"),
            )
            hl_con.execute(
                "INSERT INTO image_hardlink_info_v4(md5, file_name, dir1, dir2) VALUES(?, ?, 1, 2)",
                (h_rec_bin, f"{h_rec_bin}.dat"),
            )
            hl_con.commit()
            hl_con.close()

            rec_xml = (
                "<msg><appmsg><type>19</type><title>降级图转发</title>"
                "<recorditem><![CDATA[<recordinfo><title>降级图转发</title><datalist>"
                f"<dataitem datatype=\"2\" dataid=\"d1\"><fullmd5>{h_rec_wxgf}</fullmd5></dataitem>"
                f"<dataitem datatype=\"2\" dataid=\"d2\"><fullmd5>{h_rec_bin}</fullmd5></dataitem>"
                "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
            )

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "降级测试", "Deg")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [
                    (1, 1, 3, ts0, f'<msg><img md5="{h_wxgf}" /></msg>', b"", 0, 1),
                    (2, 2, 3, ts0 + 1, f'<msg><img md5="{h_bin}" /></msg>', b"", 0, 1),
                    (3, 3, 49, ts0 + 2, rec_xml, b"", 0, 1),
                ],
            )

            with mock.patch("wxarchive.media.shutil.which", return_value=None):
                with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b1:
                    s1 = b1.run(verbose=False)
                self.assertEqual(s1["media_ok"], 4)

                con = sqlite3.connect(str(archive_db))
                meta = dict(con.execute("SELECT k, v FROM meta").fetchall())
                m1 = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:1",)).fetchone()[0]
                m2 = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:2",)).fetchone()[0]
                ex3 = json.loads(con.execute("SELECT extra FROM messages WHERE uid=?", (f"{tbl}:3",)).fetchone()[0])
                con.close()
                self.assertEqual(meta.get("platform"), "wechat")
                self.assertTrue(m1.endswith(".wxgf"))
                self.assertTrue(m2.endswith(".bin"))
                rec_m1 = ex3["items"][0]["media_path"]
                rec_m2 = ex3["items"][1]["media_path"]
                self.assertTrue(rec_m1.endswith(".wxgf"))
                self.assertTrue(rec_m2.endswith(".bin"))

                ino_before = {
                    p: os.lstat(str(out_dir / p)).st_ino for p in (m1, m2, rec_m1, rec_m2)
                }

                # 第二轮无 ffmpeg 增量重跑：media_ok 必须为 0，且 4 个文件均不被覆写
                with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b2:
                    s2 = b2.run(verbose=False)
                self.assertEqual(s2["media_ok"], 0)
                for p, old_ino in ino_before.items():
                    self.assertEqual(os.lstat(str(out_dir / p)).st_ino, old_ino)

                # 第三轮：把 .wxgf 源退化为 .bin，把 .bin 源升档为 .wxgf
                (img_dir / f"{h_wxgf}.dat").write_bytes(bin_bytes)
                (rec_img_dir / f"{h_rec_wxgf}.dat").write_bytes(bin_bytes)
                (img_dir / f"{h_bin}.dat").write_bytes(wxgf_bytes)
                (rec_img_dir / f"{h_rec_bin}.dat").write_bytes(wxgf_bytes)

                with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b3:
                    s3 = b3.run(verbose=False)
                # 仅 2 张 .bin -> .wxgf 严格升档，2 张健康 .wxgf 绝不退化为 .bin
                self.assertEqual(s3["media_ok"], 2)

                con = sqlite3.connect(str(archive_db))
                m1_after = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:1",)).fetchone()[0]
                m2_after = con.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl}:2",)).fetchone()[0]
                ex3_after = json.loads(
                    con.execute("SELECT extra FROM messages WHERE uid=?", (f"{tbl}:3",)).fetchone()[0]
                )
                con.close()
                self.assertEqual(m1_after, m1)
                self.assertEqual((out_dir / m1_after).read_bytes(), wxgf_bytes)
                self.assertTrue(m2_after.endswith(".wxgf"))
                self.assertEqual(ex3_after["items"][0]["media_path"], rec_m1)
                self.assertEqual((out_dir / rec_m1).read_bytes(), wxgf_bytes)
                self.assertTrue(ex3_after["items"][1]["media_path"].endswith(".wxgf"))

    def test_builder_safe_name_control_chars_and_short_video_no_double_ext(self) -> None:
        from unittest import mock
        from wxarchive.archive import _safe_name

        self.assertEqual(_safe_name("."), "x")
        self.assertEqual(_safe_name(".."), "x")
        self.assertEqual(_safe_name("..."), "...")
        self.assertEqual(_safe_name("a\tb\nc"), "a_b_c")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            talker = "wxid_ctrl"
            tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)

            # 短视频名 a.mp4 与含 \t/\n 控制字符的媒体文件名
            v_dir = Path(acc.video_dir) / month
            v_dir.mkdir(parents=True, exist_ok=True)
            short_vid = v_dir / "a.mp4"
            short_vid.write_bytes(b"MP4_SHORT")
            ctrl_vid = v_dir / "bad\tname\n1.mp4"
            ctrl_vid.write_bytes(b"MP4_CTRL")

            img_dir = Path(acc.attach_dir) / acc.md5(talker) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)
            h_ctrl = "50505050505050505050505050505050"
            ctrl_img = img_dir / "bad\tname\n.dat"
            ctrl_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"P" * 24)

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "控制字符测试", "Ctrl")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [
                    (1, 1, 43, ts0, '<msg><videomsg md5="a" /></msg>', b"", 0, 1),
                    (2, 2, 43, ts0 + 1, '<msg><videomsg md5="ctrlv" /></msg>', b"", 0, 1),
                    (3, 3, 3, ts0 + 2, f'<msg><img md5="{h_ctrl}" /></msg>', b"", 0, 1),
                ],
            )

            def _fake_find_video(_acc, names, _ts, index=None):
                if "a" in names:
                    return str(short_vid), None
                if "ctrlv" in names:
                    return str(ctrl_vid), None
                return None, None

            with mock.patch("wxarchive.media.find_video", side_effect=_fake_find_video):
                with mock.patch("wxarchive.media.find_image_variants", return_value=[str(ctrl_img)]):
                    with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                        stats = b.run(verbose=False)
            self.assertEqual(stats["new"], 3)
            self.assertEqual(stats["media_ok"], 3)

            con = sqlite3.connect(str(archive_db))
            rows = dict(con.execute("SELECT uid, media_path FROM messages").fetchall())
            con.close()
            # 短视频名不产生 .mp4.mp4 双后缀
            self.assertTrue(rows[f"{tbl}:1"].endswith(".mp4"))
            self.assertFalse(rows[f"{tbl}:1"].endswith(".mp4.mp4"))
            # 控制字符文件名成功净化落盘且不含 \t/\n
            self.assertNotIn("\t", rows[f"{tbl}:2"])
            self.assertNotIn("\n", rows[f"{tbl}:2"])
            self.assertTrue((out_dir / rows[f"{tbl}:2"]).is_file())
            self.assertNotIn("\t", rows[f"{tbl}:3"])
            self.assertNotIn("\n", rows[f"{tbl}:3"])
            self.assertTrue((out_dir / rows[f"{tbl}:3"]).is_file())

    def test_high1_media_root_narrowing_symlink_and_segment_export_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            media_dir = out_dir / "media"
            sub_dir = media_dir / "sub"
            sub_dir.mkdir(parents=True)

            # 敏感文件（与 media/ 同级或在 decrypted/ 下）
            (out_dir / "keys.json").write_text('{"secret": "k"}', encoding="utf-8")
            (out_dir / "decrypted" / "message").mkdir(parents=True)
            (out_dir / "decrypted" / "message" / "message_0.db").write_bytes(b"SQLite format 3\x00")
            archive_db = out_dir / "archive.db"

            # 合法媒体文件与含控制字符的异常媒体文件
            png_bytes = b"\x89PNG\r\n\x1a\n" + b"A" * 32
            (media_dir / "foo.png").write_bytes(png_bytes)
            (sub_dir / "a.png").write_bytes(png_bytes)
            (media_dir / "bad\tctrl\n.png").write_bytes(png_bytes)

            # 软链 base_dir 指向 out_dir（模拟 /var -> /private/var 或符号链接工作目录）
            sym_base = base / "sym_out"
            os.symlink(str(out_dir), str(sym_base))

            # 预置归档库
            con = sqlite3.connect(str(archive_db))
            con.executescript(SCHEMA)
            ts0 = 1767225600
            msgs = [
                ("u1", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 1, 3, "image", "[图片]", "keys.json"),
                ("u2", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 2, 3, "image", "[图片]", "decrypted/message/message_0.db"),
                ("u3", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 3, 3, "image", "[图片]", "archive.db"),
                ("u4", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 4, 3, "image", "[图片]", "media/../keys.json"),
                ("u5", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 5, 3, "image", "[图片]", "media/foo.png"),
                ("u6", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 6, 3, "image", "[图片]", "media/./foo.png"),
                ("u7", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 7, 3, "image", "[图片]", "media/sub/a.png"),
                ("u8", "wxid_a", "Alice", "wxid_a", "Alice", 0, ts0 + 8, 3, "image", "[图片]", "media/bad\tctrl\n.png"),
            ]
            for row in msgs:
                con.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                    "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,'','',?,'image','Msg_a','')",
                    row,
                )
            con.execute(
                "INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('wxid_a','Alice',?,?,?)",
                (len(msgs), ts0 + 1, ts0 + len(msgs)),
            )
            con.commit()
            con.close()

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                for bad in ("keys.json", "decrypted/message/message_0.db", "archive.db", "media/../keys.json", "", "/etc/passwd", "media/a\x00b.png"):
                    self.assertFalse(_is_safe_archive_media(bad, str(out_dir)), bad)
                    self.assertFalse(b._is_healthy_media_file(bad), bad)
                for good in ("media/foo.png", "media/sub/a.png", "media/./foo.png"):
                    self.assertTrue(_is_safe_archive_media(good, str(out_dir)), good)
                    self.assertTrue(_is_safe_archive_media(good, str(sym_base)), good)
                    self.assertTrue(b._is_healthy_media_file(good), good)

            # 1) copy_media=True：拒绝敏感文件、去重 media/foo.png 与 media/./foo.png、安全跳过控制字符文件名不崩导出
            seg_copy = base / "seg_copy"
            res_copy = export_segment_markdown(
                str(archive_db), str(out_dir), str(seg_copy), talker="wxid_a", copy_media=True
            )
            self.assertEqual(res_copy["messages"], len(msgs))
            self.assertEqual(res_copy["media"], 2)  # 仅 foo.png 与 a.png，不重复计数、不含敏感文件与控制字符文件
            md_copy_text = Path(res_copy["md"]).read_text(encoding="utf-8")
            for forbidden in ("keys.json", "message_0.db", "archive.db"):
                self.assertNotIn(forbidden, md_copy_text)
            copied_files = sorted(p.name for p in Path(res_copy["media_dir"]).iterdir())
            self.assertEqual(copied_files, ["a.png", "foo.png"])

            # 2) copy_media=False：同样拒绝敏感文件、放行合法 media/
            seg_nocopy = base / "seg_nocopy.md"
            res_nocopy = export_segment_markdown(
                str(archive_db), str(sym_base), str(seg_nocopy), talker="wxid_a", copy_media=False
            )
            md_nocopy_text = Path(res_nocopy["md"]).read_text(encoding="utf-8")
            for forbidden in ("keys.json", "message_0.db", "archive.db"):
                self.assertNotIn(forbidden, md_nocopy_text)
            self.assertIn("foo.png", md_nocopy_text)
            self.assertIn("a.png", md_nocopy_text)

            # 3) base_dir/media 自身为外部软链时，双重校验必须拒绝
            outside = base / "outside_media"
            outside.mkdir()
            (outside / "leak.png").write_bytes(png_bytes)
            sym_media_out = base / "out_sym_media"
            sym_media_out.mkdir()
            os.symlink(str(outside), str(sym_media_out / "media"))
            sym_db = sym_media_out / "archive.db"
            con = sqlite3.connect(str(sym_db))
            con.executescript(SCHEMA)
            con.execute(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                " VALUES('u_leak','wxid_a','Alice','wxid_a','Alice',0,?,3,'image','[图片]','','','media/leak.png','image','Msg_a','')",
                (ts0 + 1,),
            )
            con.execute(
                "INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('wxid_a','Alice',1,?,?)",
                (ts0 + 1, ts0 + 1),
            )
            con.commit()
            con.close()

            with Builder(acc, str(dec_dir), str(sym_media_out), str(sym_db)) as b_sym:
                self.assertFalse(_is_safe_archive_media("media/leak.png", str(sym_media_out)))
                self.assertFalse(b_sym._is_healthy_media_file("media/leak.png"))

            res_leak_copy = export_segment_markdown(
                str(sym_db), str(sym_media_out), str(base / "seg_leak_copy"), talker="wxid_a", copy_media=True
            )
            self.assertEqual(res_leak_copy["media"], 0)
            self.assertNotIn("leak.png", Path(res_leak_copy["md"]).read_text(encoding="utf-8"))

            res_leak_nocopy = export_segment_markdown(
                str(sym_db), str(sym_media_out), str(base / "seg_leak_nocopy.md"), talker="wxid_a", copy_media=False
            )
            self.assertNotIn("leak.png", Path(res_leak_nocopy["md"]).read_text(encoding="utf-8"))

    def test_med3_uid_tag_no_collision_and_legacy_incremental_idempotent(self) -> None:
        import json

        # 1) 同 local_id、前 9+ 位 MD5 相同的非 0 分片 uid 不碰撞
        md5_a = "abcdef1234567890aaaaaaaaaaaaaaaa"
        md5_b = "abcdef1234567890bbbbbbbbbbbbbbbb"
        u1 = f"m1:Msg_{md5_a}:7"
        u2 = f"m1:Msg_{md5_b}:7"
        self.assertNotEqual(_uid_tag(u1), _uid_tag(u2))
        self.assertNotEqual(_uid_tag(f"Msg_{md5_a}:7"), _uid_tag(f"Msg_{md5_b}:7"))

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            out_dir.mkdir(parents=True)
            archive_db = out_dir / "archive.db"
            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")

            ts0 = 1767225600
            month = media_mod._month_dir(ts0)
            same_img_md5 = "11112222333344445555666677778888"
            png_a = b"\x89PNG\r\n\x1a\n" + b"A" * 64
            png_b = b"\x89PNG\r\n\x1a\n" + b"B" * 64
            dir_a = Path(acc.attach_dir) / md5_a / month / "Img"
            dir_b = Path(acc.attach_dir) / md5_b / month / "Img"
            dir_a.mkdir(parents=True, exist_ok=True)
            dir_b.mkdir(parents=True, exist_ok=True)
            (dir_a / f"{same_img_md5}.dat").write_bytes(png_a)
            (dir_b / f"{same_img_md5}.dat").write_bytes(png_b)

            _init_contact_db(dec_dir / "contact" / "contact.db", [("wxid_me", "", "Me")])
            _init_session_db(dec_dir / "session" / "session.db", [])

            # message_1.db 中两张同前缀 MD5 表、同 local_id=7、同图片名，验证不碰撞覆写
            msg1 = dec_dir / "message" / "message_1.db"
            msg1.parent.mkdir(parents=True, exist_ok=True)
            con = sqlite3.connect(str(msg1))
            con.execute("CREATE TABLE Name2Id(user_name TEXT)")
            con.execute("INSERT INTO Name2Id VALUES('wxid_other')")
            for tbl in (f"Msg_{md5_a}", f"Msg_{md5_b}"):
                con.execute(
                    f"CREATE TABLE [{tbl}]("
                    "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
                    "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
                    "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
                )
                con.execute(
                    f"INSERT INTO [{tbl}] VALUES(7, 70, 3, ?, ?, X'', 0, 1)",
                    (ts0, f'<msg><img md5="{same_img_md5}" /></msg>'),
                )
            con.commit()
            con.close()

            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                stats = b.run(verbose=False)
            self.assertEqual(stats["new"], 2)
            self.assertEqual(stats["media_ok"], 2)

            con = sqlite3.connect(str(archive_db))
            m_map = dict(con.execute("SELECT uid, media_path FROM messages").fetchall())
            con.close()
            self.assertNotEqual(m_map[u1], m_map[u2])
            self.assertEqual((out_dir / m_map[u1]).read_bytes(), png_a)
            self.assertEqual((out_dir / m_map[u2]).read_bytes(), png_b)

            # 2) 存量旧格式 _uid_tag 归档库增量重跑 100% 幂等（顶层图/视频/文件 + 合并转发子媒体）
            leg_dir = base / "legacy_out"
            leg_media = leg_dir / "media"
            leg_media.mkdir(parents=True)
            leg_db = leg_dir / "archive.db"

            talker = "wxid_leg"
            ltbl = "Msg_" + acc.md5(talker)
            old_prefix = ltbl[:16]
            leg_img = f"media/{old_prefix}_1_aabbccddeeff.png"
            leg_vid = f"media/{old_prefix}_2_vid.mp4"
            leg_file = f"media/{old_prefix}_3_report.pdf"
            leg_sub_img = f"media/{old_prefix}_4_r0_sub.png"
            leg_sub_vid = f"media/{old_prefix}_4_r1_sub.mp4"
            leg_sub_file = f"media/{old_prefix}_4_r2_doc.pdf"

            for rp, content in (
                (leg_img, b"\x89PNG\r\n\x1a\n" + b"I" * 64),
                (leg_vid, b"MP4_LEGACY_DATA"),
                (leg_file, b"%PDF-1.4 LEGACY"),
                (leg_sub_img, b"\x89PNG\r\n\x1a\n" + b"S" * 64),
                (leg_sub_vid, b"MP4_SUB_LEGACY"),
                (leg_sub_file, b"%PDF-1.4 SUB"),
            ):
                (leg_dir / rp).write_bytes(content)

            old_rec_extra = json.dumps({
                "title": "旧转发",
                "items": [
                    {"kind": "image", "text": "[图片]", "media_path": leg_sub_img, "media_src": "aabb_h.dat"},
                    {"kind": "video", "text": "[视频]", "media_path": leg_sub_vid},
                    {"kind": "file", "title": "doc.pdf", "text": "[文件] doc.pdf", "media_path": leg_sub_file},
                ],
            }, ensure_ascii=False)

            con = sqlite3.connect(str(leg_db))
            con.executescript(SCHEMA)
            preset_rows = [
                (f"{ltbl}:1", "image", "[图片]", leg_img, "image", ""),
                (f"{ltbl}:2", "video", "[视频]", leg_vid, "video", ""),
                (f"{ltbl}:3", "file", "[文件] report.pdf", leg_file, "file", ""),
                (f"{ltbl}:4", "record", "[聊天记录] 旧转发", "", "", old_rec_extra),
            ]
            for idx, (uid, kind, txt, mp, mk, ex) in enumerate(preset_rows, start=1):
                con.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                    "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES(?,?,?,?,?,0,?,3,?,?,'','',?,?,?,?)",
                    (uid, talker, "老友", talker, "老友", ts0 + idx, kind, txt, mp, mk, ltbl, ex),
                )
                if mk:
                    con.execute(
                        "INSERT INTO media(id,uid,kind,name,src,out,size,status) VALUES(?,?,?,?,?,?,?,?)",
                        (uid, uid, kind, os.path.basename(mp), "orig_h.dat", mp, 64, "ok"),
                    )
            con.commit()
            con.close()

            leg_dec = base / "legacy_dec"
            _init_contact_db(leg_dec / "contact" / "contact.db", [("wxid_me", "", "Me"), (talker, "老友", "L")])
            _init_session_db(leg_dec / "session" / "session.db", [talker])
            rec_xml = (
                "<msg><appmsg><type>19</type><title>旧转发</title>"
                "<recorditem><![CDATA[<recordinfo><title>旧转发</title><datalist>"
                '<dataitem datatype="2" dataid="d0"><fullmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</fullmd5></dataitem>'
                '<dataitem datatype="4" dataid="d1"></dataitem>'
                '<dataitem datatype="8" dataid="d2"><datatitle>doc.pdf</datatitle></dataitem>'
                "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
            )
            _init_msg_db(
                leg_dec / "message" / "message_0.db",
                [(1, talker)],
                ltbl,
                [
                    (1, 1, 3, ts0 + 1, '<msg><img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" /></msg>', b"", 0, 1),
                    (2, 2, 43, ts0 + 2, '<msg><videomsg md5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" /></msg>', b"", 0, 1),
                    (3, 3, 49, ts0 + 3, '<msg><appmsg><type>6</type><title>report.pdf</title></appmsg></msg>', b"", 0, 1),
                    (4, 4, 49, ts0 + 4, rec_xml, b"", 0, 1),
                ],
            )

            all_leg_paths = (leg_img, leg_vid, leg_file, leg_sub_img, leg_sub_vid, leg_sub_file)
            ino_before = {rp: os.lstat(str(leg_dir / rp)).st_ino for rp in all_leg_paths}

            with Builder(acc, str(leg_dec), str(leg_dir), str(leg_db)) as b_leg:
                st_leg = b_leg.run(verbose=False)
            self.assertEqual(st_leg["new"], 0)
            self.assertEqual(st_leg["dup"], 4)
            self.assertEqual(st_leg["media_ok"], 0)

            con = sqlite3.connect(str(leg_db))
            after_rows = dict(con.execute("SELECT uid, media_path FROM messages").fetchall())
            after_extra = json.loads(con.execute("SELECT extra FROM messages WHERE uid=?", (f"{ltbl}:4",)).fetchone()[0])
            con.close()
            self.assertEqual(after_rows[f"{ltbl}:1"], leg_img)
            self.assertEqual(after_rows[f"{ltbl}:2"], leg_vid)
            self.assertEqual(after_rows[f"{ltbl}:3"], leg_file)
            self.assertEqual([it["media_path"] for it in after_extra["items"]], [leg_sub_img, leg_sub_vid, leg_sub_file])
            for rp, old_ino in ino_before.items():
                self.assertTrue((leg_dir / rp).is_file())
                self.assertEqual(os.lstat(str(leg_dir / rp)).st_ino, old_ino)

    def test_med6_record_recursion_depth_and_cycle_guard(self) -> None:
        import json
        from unittest import mock

        # 构造 1500 层嵌套 record（浅层含 media/shallow.png，最深层含 media/deep.png）
        deep: dict = {
            "title": "leaf",
            "items": [{"kind": "image", "media_path": "media/deep.png", "dataid": "d_leaf"}],
        }
        for i in range(1500):
            deep = {
                "title": f"L{i}",
                "items": [
                    {
                        "kind": "record",
                        "sender": "Alice",
                        "dataid": f"d{i}",
                        "fullmd5": "a" * 32,
                        "thumbfullmd5": "b" * 32,
                        "record": deep,
                    }
                ],
            }
        deep["items"].insert(0, {"kind": "image", "media_path": "media/shallow.png"})

        # 构造环引用 record
        cyc: dict = {
            "title": "cyc",
            "items": [
                {"kind": "image", "media_path": "media/cyc_shallow.png"},
                {"kind": "record", "sender": "Bob", "dataid": "d_cyc", "fullmd5": "c" * 32},
            ],
        }
        cyc["items"][1]["record"] = cyc

        # 1) _collect_record_media_paths 不抛 RecursionError 且不漏浅层路径
        self.assertEqual(_collect_record_media_paths(deep), ["media/shallow.png"])
        self.assertEqual(_collect_record_media_paths(cyc), ["media/cyc_shallow.png"])

        # 2) _render_record_md 不抛 RecursionError 且输出省略提示
        md_deep = _render_record_md(deep, lambda p: p)
        self.assertTrue(any("嵌套过深，已省略" in ln for ln in md_deep))
        md_cyc = _render_record_md(cyc, lambda p: p)
        self.assertTrue(any("嵌套过深，已省略" in ln for ln in md_cyc))

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            (out_dir / "media").mkdir(parents=True)
            archive_db = out_dir / "archive.db"
            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")

            # 3) _resolve_record_media 对 1500 层嵌套与环引用不抛 RecursionError 且清理边界层临时键
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                b._resolve_record_media("Msg_1:1", "1" * 32, 1, 1767225600, b"", deep)
                b._resolve_record_media("Msg_1:2", "1" * 32, 2, 1767225600, b"", cyc)
                self.assertNotIn("dataid", deep["items"][1])
                self.assertNotIn("fullmd5", deep["items"][1])
                self.assertNotIn("thumbfullmd5", deep["items"][1])
                self.assertNotIn("dataid", cyc["items"][1])
                self.assertNotIn("fullmd5", cyc["items"][1])

                # 4) export_jsonl 与 export_segment_markdown 遇 1500+ 层 extra JSON 不抛 RecursionError
                deep_json = '{"title":"top","items":[' + '{"kind":"record","record":{"title":"n","items":[' * 1500 + '{"kind":"text","text":"x"}' + ']}}' * 1500 + ']}'
                shallow_json = json.dumps({"title": "ok", "items": [{"kind": "text", "text": "hello"}]}, ensure_ascii=False)
                b.cur.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                    "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES('u_deep','wxid_r','Rec','wxid_r','Rec',0,1767225601,49,'record','[聊天记录]','','','','','Msg_r',?)",
                    (deep_json,),
                )
                b.cur.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                    "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES('u_ok','wxid_r','Rec','wxid_r','Rec',0,1767225602,49,'record','[聊天记录]','','','','','Msg_r',?)",
                    (shallow_json,),
                )
                b.cur.execute(
                    "INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('wxid_r','Rec',2,1767225601,1767225602)"
                )
                b.con.commit()

                jsonl_p = out_dir / "out.jsonl"
                cnt = b.export_jsonl(str(jsonl_p))
                self.assertEqual(cnt, 2)
                exported = [json.loads(ln) for ln in jsonl_p.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([r["uid"] for r in exported], ["u_deep", "u_ok"])

                # 模拟 json.dumps 因深层 record 抛 RecursionError 时的兜底写出
                orig_dumps = json.dumps
                def _boom_on_record(obj, *args, **kwargs):
                    if isinstance(obj, dict) and "record" in obj:
                        raise RecursionError("simulated dumps depth")
                    return orig_dumps(obj, *args, **kwargs)

                jsonl_p2 = out_dir / "out2.jsonl"
                with mock.patch("wxarchive.archive.json.dumps", side_effect=_boom_on_record):
                    cnt2 = b.export_jsonl(str(jsonl_p2))
                self.assertEqual(cnt2, 2)
                exported2 = [json.loads(ln) for ln in jsonl_p2.read_text(encoding="utf-8").splitlines()]
                self.assertTrue(all("record" not in r for r in exported2))

            seg_md = base / "deep_seg.md"
            res_seg = export_segment_markdown(
                str(archive_db), str(out_dir), str(seg_md), talker="wxid_r", copy_media=False
            )
            self.assertEqual(res_seg["messages"], 2)
            self.assertTrue(seg_md.is_file())

    def test_med8_unzstd_truncation_buffer_types_and_multiframe_partial(self) -> None:
        import zstandard

        # 1) max_bytes <= 0 统一返回 ""
        self.assertEqual(unzstd(b"hello", max_bytes=0), "")
        self.assertEqual(unzstd("hello", max_bytes=0), "")
        self.assertEqual(unzstd(b"hello", max_bytes=-5), "")
        self.assertEqual(unzstd(None, max_bytes=100), "")
        self.assertEqual(unzstd(12345, max_bytes=100), "")

        # 2) 24 MiB 非 zstd 字节串与超长 str 严格受 max_bytes 截断
        big_plain = b"A" * (24 * 1024 * 1024)
        res_big_small = unzstd(big_plain, max_bytes=1024)
        self.assertEqual(len(res_big_small.encode("utf-8")), 1024)
        res_big_default = unzstd(big_plain)
        self.assertEqual(len(res_big_default.encode("utf-8")), MAX_UNZSTD_BYTES)

        long_str = "中" * 5000  # 15000 UTF-8 bytes
        res_str = unzstd(long_str, max_bytes=100)
        self.assertLessEqual(len(res_str.encode("utf-8")), 100)
        self.assertTrue(res_str.startswith("中"))

        # 3) memoryview / bytearray 正常解码（含压缩与非压缩）不抛 AttributeError
        cctx = zstandard.ZstdCompressor()
        frame1 = cctx.compress("第一帧正常文本".encode("utf-8"))
        self.assertEqual(unzstd(memoryview(frame1)), "第一帧正常文本")
        self.assertEqual(unzstd(bytearray(frame1)), "第一帧正常文本")
        self.assertEqual(unzstd(memoryview(b"plain_mv"), max_bytes=5), "plain")
        self.assertEqual(unzstd(bytearray(b"plain_ba"), max_bytes=5), "plain")

        # 4) 多帧：第 1 帧正常 + 第 2 帧损坏 -> 保留第 1 帧内容
        corrupt_frame2 = b"\x28\xb5\x2f\xfd" + b"\xff\xee\xdd\xcc" * 8
        self.assertEqual(unzstd(frame1 + corrupt_frame2), "第一帧正常文本")

        # 5) 带 zstd 魔数或 skippable 魔数的损坏首帧 -> 返回 "" 不吐乱码
        self.assertEqual(unzstd(b"\x28\xb5\x2f\xfd" + b"\xff\x00\xde\xad" * 8), "")
        self.assertEqual(unzstd(b"\x50\x2a\x4d\x18" + b"\xff\x00\xde\xad" * 8), "")

    def test_is_fts_index_db_and_account_db_files_filtering(self) -> None:
        true_cases = [
            "contact_fts.db",
            "message_fts.db",
            "favorite_fts.db",
            "message_fts_0.db",
            "fts.db",
            "fts_1.db",
            "CONTACT_FTS.DB",
            "/tmp/db_storage/contact/contact_fts.db",
            "message/message_fts_0.db",
            "favorite/FAVORITE_FTS.DB",
        ]
        for name in true_cases:
            with self.subTest(true_case=name):
                self.assertTrue(wx_paths.is_fts_index_db(name))

        false_cases = [
            "message_0.db",
            "contact.db",
            "favorite.db",
            "drafts.db",
            "gifts.db",
            "fts_notes.db",
            "contact_fts.db-wal",
            "",
            "hardlink.db",
            "/tmp/db_storage/misc/drafts.db",
        ]
        for name in false_cases:
            with self.subTest(false_case=name):
                self.assertFalse(wx_paths.is_fts_index_db(name))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "xwechat_files" / "wxid_me_1234"
            db_storage = root / "db_storage"
            sample_files = [
                "message/message_0.db",
                "message/message_0.db-wal",
                "message/message_fts.db",
                "message/message_fts_0.db",
                "contact/contact.db",
                "contact/contact_fts.db",
                "contact/CONTACT_FTS.DB",
                "favorite/favorite_fts.db",
                "misc/drafts.db",
                "misc/EXTRA.DB",
                "misc/fts.db",
                "misc/notes.txt",
            ]
            for rel in sample_files:
                p = db_storage / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"x")

            acc = Account(root=str(root), container=tmp, wxid="wxid_me_1234")
            got_rels = [os.path.relpath(p, db_storage) for p in acc.db_files()]
            self.assertEqual(
                got_rels,
                sorted([
                    os.path.join("contact", "contact.db"),
                    os.path.join("message", "message_0.db"),
                    os.path.join("misc", "EXTRA.DB"),
                    os.path.join("misc", "drafts.db"),
                ]),
            )

    def test_v2_corrupt_truncated_images_and_dangling_media_path_self_heal(self) -> None:
        import json
        import struct
        from Crypto.Cipher import AES

        def _encode_v2(plain: bytes, key: media_mod.MediaKey) -> bytes:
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
            aes_ct = AES.new(key.aes, AES.MODE_ECB).encrypt(
                plain[:aes_size] + bytes([pad_len]) * pad_len
            )
            xor_table = bytes(i ^ (key.xor & 0xFF) for i in range(256))
            xor_ct = xor_plain.translate(xor_table)
            return (
                media_mod.V2_SIG
                + struct.pack("<II", aes_size, len(xor_ct))
                + b"\x01"
                + aes_ct
                + raw_mid
                + xor_ct
            )

        def _make_hd_png(extra_bytes: int = 8192) -> bytes:
            body_len = 1024 * 1024 + extra_bytes
            return (
                b"\x89PNG\r\n\x1a\n"
                + (b"PNG_BODY" * ((body_len // 8) + 1))[:body_len]
                + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
            )

        def _make_hd_jpg(extra_bytes: int = 12288) -> bytes:
            body_len = 1024 * 1024 + extra_bytes
            return (
                b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01"
                + (b"JPG_BODY" * ((body_len // 8) + 1))[:body_len]
                + b"\xff\xd9"
            )

        def _make_legacy_corrupt_v2_output(plain: bytes, key: media_mod.MediaKey) -> bytes:
            """模拟旧版 Bug 产物：前 1024 B 头合法，后半截被错误异或并截断至 1024 + 1 MiB。"""
            xor_table = bytes(i ^ (key.xor & 0xFF) for i in range(256))
            return plain[:1024] + plain[1024 : 1024 + 1024 * 1024].translate(xor_table)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            media_dir = out_dir / "media"
            media_dir.mkdir(parents=True)
            archive_db = out_dir / "archive.db"

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            mkey = media_mod._derive(1234567890, "wxid_me")
            talker = "wxid_v2_peer"
            t_md5 = acc.md5(talker)
            tbl = "Msg_" + t_md5
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)

            img_dir = Path(acc.attach_dir) / t_md5 / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)

            # 1) 顶层高清 PNG（> 1 MB）与顶层高清 JPG（> 1 MB）
            h_png = "10101010101010101010101010101010"
            h_jpg = "20202020202020202020202020202020"
            full_png = _make_hd_png(8192)
            full_jpg = _make_hd_jpg(12288)
            (img_dir / f"{h_png}_h.dat").write_bytes(_encode_v2(full_png, mkey))
            (img_dir / f"{h_jpg}_h.dat").write_bytes(_encode_v2(full_jpg, mkey))

            # 2) 既有健康图（小图）不重复重解
            h_ok = "30303030303030303030303030303030"
            healthy_png = b"\x89PNG\r\n\x1a\n" + b"H" * 128 + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
            (img_dir / f"{h_ok}_h.dat").write_bytes(_encode_v2(healthy_png, mkey))

            # 3) 已有完好缩略图，但源 _h.dat 损坏 -> 绝不反向破坏缩略图
            h_bad_hd = "40404040404040404040404040404040"
            good_thumb = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + b"T" * 128 + b"\xff\xd9"
            (img_dir / f"{h_bad_hd}_t.dat").write_bytes(_encode_v2(good_thumb, mkey))
            (img_dir / f"{h_bad_hd}_h.dat").write_bytes(
                media_mod.V2_SIG + struct.pack("<II", 1024, 100) + b"\x01" + b"\xff" * 40
            )

            # 4) 合并转发内嵌高清 PNG 与 JPG（通过 Rec/ 定位）
            slot_hex = "aabbccddeeff0011"
            rec_img_dir = Path(acc.attach_dir) / t_md5 / month / "Rec" / slot_hex / "Img"
            rec_img_dir.mkdir(parents=True, exist_ok=True)
            rec_full_png = _make_hd_png(4096)
            rec_full_jpg = _make_hd_jpg(6144)
            (rec_img_dir / "0_h.dat").write_bytes(_encode_v2(rec_full_png, mkey))
            (rec_img_dir / "1_h.dat").write_bytes(_encode_v2(rec_full_jpg, mkey))

            # 预置旧版 Bug 留下的残损文件与健康文件
            old_png_rel = "media/legacy_corrupt_png.png"
            old_jpg_rel = "media/legacy_corrupt_jpg.jpg"
            old_ok_rel = "media/legacy_healthy.png"
            old_thumb_rel = "media/legacy_good_thumb.jpg"
            old_rec_png_rel = "media/legacy_rec_corrupt.png"
            old_rec_jpg_rel = "media/legacy_rec_corrupt.jpg"
            (out_dir / old_png_rel).write_bytes(_make_legacy_corrupt_v2_output(full_png, mkey))
            (out_dir / old_jpg_rel).write_bytes(_make_legacy_corrupt_v2_output(full_jpg, mkey))
            (out_dir / old_ok_rel).write_bytes(healthy_png)
            (out_dir / old_thumb_rel).write_bytes(good_thumb)
            (out_dir / old_rec_png_rel).write_bytes(_make_legacy_corrupt_v2_output(rec_full_png, mkey))
            (out_dir / old_rec_jpg_rel).write_bytes(_make_legacy_corrupt_v2_output(rec_full_jpg, mkey))

            ok_ino_before = os.lstat(str(out_dir / old_ok_rel)).st_ino
            thumb_ino_before = os.lstat(str(out_dir / old_thumb_rel)).st_ino

            # 预置存量 archive.db（含悬空 media/lost.jpg 与 record 悬空 media/rec_lost.jpg）
            old_rec_extra = json.dumps({
                "title": "高清图转发",
                "items": [
                    {"kind": "image", "text": "[图片]", "media_path": old_rec_png_rel, "media_src": "0_h.dat"},
                    {"kind": "image", "text": "[图片]", "media_path": old_rec_jpg_rel, "media_src": "1_h.dat"},
                    {"kind": "image", "text": "[图片]", "media_path": "media/rec_lost.jpg", "media_src": "2_h.dat"},
                ],
            }, ensure_ascii=False)

            con = sqlite3.connect(str(archive_db))
            con.executescript(SCHEMA)
            preset_msgs = [
                (f"{tbl}:1", "image", "[图片]", old_png_rel, "image", "", f"{h_png}_h.dat"),
                (f"{tbl}:2", "image", "[图片]", old_jpg_rel, "image", "", f"{h_jpg}_h.dat"),
                (f"{tbl}:3", "image", "[图片]", "media/lost.jpg", "image", "", "lost_h.dat"),
                (f"{tbl}:4", "image", "[图片]", old_ok_rel, "image", "", f"{h_ok}_h.dat"),
                (f"{tbl}:5", "image", "[图片]", old_thumb_rel, "image", "", f"{h_bad_hd}_t.dat"),
                (f"{tbl}:6", "record", "[聊天记录] 高清图转发", "", "", old_rec_extra, ""),
            ]
            for idx_m, (uid, kind, txt, mp, mk, ex, msrc) in enumerate(preset_msgs, start=1):
                con.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,"
                    "ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES(?,?,?,?,?,0,?,3,?,?,'','',?,?,?,?)",
                    (uid, talker, "V2好友", talker, "V2好友", ts0 + idx_m, kind, txt, mp, mk, tbl, ex),
                )
                if mk:
                    sz = (out_dir / mp).stat().st_size if (out_dir / mp).is_file() else 1234
                    con.execute(
                        "INSERT INTO media(id,uid,kind,name,src,out,size,status) VALUES(?,?,?,?,?,?,?,?)",
                        (uid, uid, kind, os.path.basename(mp), msrc, mp, sz, "ok"),
                    )
            con.commit()
            con.close()

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_me", "", "Me"), (talker, "V2好友", "V2")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            rec_xml = (
                "<msg><appmsg><type>19</type><title>高清图转发</title>"
                "<recorditem><![CDATA[<recordinfo><title>高清图转发</title><datalist>"
                '<dataitem datatype="2" dataid="d0"></dataitem>'
                '<dataitem datatype="2" dataid="d1"></dataitem>'
                '<dataitem datatype="2" dataid="d2"></dataitem>'
                "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
            )
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, talker)],
                tbl,
                [
                    (1, 1, 3, ts0 + 1, f'<msg><img md5="{h_png}" /></msg>', b"", 0, 1),
                    (2, 2, 3, ts0 + 2, f'<msg><img md5="{h_jpg}" /></msg>', b"", 0, 1),
                    (3, 3, 3, ts0 + 3, '<msg><img md5="99999999999999999999999999999999" /></msg>', b"", 0, 1),
                    (4, 4, 3, ts0 + 4, f'<msg><img md5="{h_ok}" /></msg>', b"", 0, 1),
                    (5, 5, 3, ts0 + 5, f'<msg><img md5="{h_bad_hd}" /></msg>', b"", 0, 1),
                    (6, 6, 49, ts0 + 6, rec_xml, slot_hex.encode("ascii"), 0, 1),
                ],
            )

            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db), media_key=mkey) as b:
                stats = b.run(verbose=False)
            self.assertEqual(stats["new"], 0)
            self.assertEqual(stats["dup"], 6)
            # 顶层 2 张 + 合并转发内嵌 2 张自愈成功
            self.assertEqual(stats["media_ok"], 4)

            con = sqlite3.connect(str(archive_db))
            msg_rows = dict(con.execute("SELECT uid, media_path FROM messages").fetchall())
            media_rows = {
                r[0]: (r[1], r[2], r[3], r[4])
                for r in con.execute("SELECT uid, status, src, out, size FROM media")
            }
            rec_extra_after = json.loads(
                con.execute("SELECT extra FROM messages WHERE uid=?", (f"{tbl}:6",)).fetchone()[0]
            )
            con.close()

            # 1) 顶层高清 PNG / JPG 完整字节恢复，且旧残损孤儿文件已清理
            new_png_rel = msg_rows[f"{tbl}:1"]
            new_jpg_rel = msg_rows[f"{tbl}:2"]
            self.assertEqual((out_dir / new_png_rel).read_bytes(), full_png)
            self.assertEqual((out_dir / new_jpg_rel).read_bytes(), full_jpg)
            self.assertFalse((out_dir / old_png_rel).exists())
            self.assertFalse((out_dir / old_jpg_rel).exists())
            self.assertEqual(media_rows[f"{tbl}:1"][0], "ok")
            self.assertEqual(media_rows[f"{tbl}:1"][3], len(full_png))
            self.assertEqual(media_rows[f"{tbl}:2"][0], "ok")
            self.assertEqual(media_rows[f"{tbl}:2"][3], len(full_jpg))

            # 2) 悬空 media/lost.jpg 被清空且 media.status 更新为 missing
            self.assertEqual(msg_rows[f"{tbl}:3"], "")
            self.assertEqual(media_rows[f"{tbl}:3"][0], "missing")
            self.assertEqual(media_rows[f"{tbl}:3"][2], "")

            # 3) 既有健康图不重复重解，源 _h.dat 损坏时绝不破坏完好缩略图
            self.assertEqual(msg_rows[f"{tbl}:4"], old_ok_rel)
            self.assertEqual(os.lstat(str(out_dir / old_ok_rel)).st_ino, ok_ino_before)
            self.assertEqual((out_dir / old_ok_rel).read_bytes(), healthy_png)
            self.assertEqual(msg_rows[f"{tbl}:5"], old_thumb_rel)
            self.assertEqual(os.lstat(str(out_dir / old_thumb_rel)).st_ino, thumb_ino_before)
            self.assertEqual((out_dir / old_thumb_rel).read_bytes(), good_thumb)

            # 4) 合并转发内嵌高清 PNG / JPG 完整恢复、旧残损文件清理、悬空 media_path 清空
            rec_items = rec_extra_after["items"]
            self.assertEqual((out_dir / rec_items[0]["media_path"]).read_bytes(), rec_full_png)
            self.assertEqual((out_dir / rec_items[1]["media_path"]).read_bytes(), rec_full_jpg)
            self.assertFalse((out_dir / old_rec_png_rel).exists())
            self.assertFalse((out_dir / old_rec_jpg_rel).exists())
            self.assertNotIn("media_path", rec_items[2])

            # 5) 再次增量重跑应完全幂等（0 重复重解）
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db), media_key=mkey) as b2:
                stats2 = b2.run(verbose=False)
            self.assertEqual(stats2["new"], 0)
            self.assertEqual(stats2["media_ok"], 0)
            self.assertEqual(stats2["media_miss"], 0)

    def test_group_sender_prefix_backfill_and_incremental_archive_self_heal(self) -> None:
        """Issue #65: 群聊前缀剥离、历史迁移发言人反补及存量 archive.db 增量原地清洗与 FTS 对齐。"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_me"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            archive_db = out_dir / "archive.db"
            out_dir.mkdir(parents=True)

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_me")
            group_id = "123456@chatroom"
            tbl = "Msg_" + acc.md5(group_id)
            ts0 = 1767225600

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [
                    ("wxid_me", "", "我本人"),
                    (group_id, "研发群", "研发群"),
                    ("wxid_member_demo01", "测试成员", "TM"),
                    ("custom_member", "王小明", "XM"),
                ],
            )
            _init_session_db(dec_dir / "session" / "session.db", [group_id])

            img_xml = 'wxid_member_demo01:\n<msg><img md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" /></msg>'
            quote_xml = (
                "wxid_member_demo01:\n"
                "<msg><appmsg><type>57</type><title>收到确认</title>"
                "<refermsg><type>1</type><displayname>测试成员</displayname>"
                "<chatusr>wxid_member_demo01</chatusr><fromusr>123456@chatroom</fromusr>"
                "<content>wxid_member_demo01:\n有</content>"
                "</refermsg></appmsg></msg>"
            )
            revoke_xml = (
                '<sysmsg type="revokemsg"><revokemsg>'
                "<session>123456@chatroom</session>"
                "<msgid>1001</msgid><newmsgid>2002</newmsgid>"
                '<replacemsg><![CDATA["测试成员" 撤回了一条消息]]></replacemsg>'
                "<announcement_id>0</announcement_id>"
                "</revokemsg></sysmsg>"
            )

            # 第一阶段：全新入库（含 real_sender_id == 0 的历史迁移群文本与群图片、自定义微信号前缀与普通手打 TODO:）
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_me"), (2, "wxid_member_demo01"), (3, "custom_member")],
                tbl,
                [
                    (1, 101, 1, ts0 + 1, "wxid_member_demo01:\n有", b"", 0, 0),
                    (2, 102, 3, ts0 + 2, img_xml, b"", 0, 0),
                    (3, 103, 1, ts0 + 3, "custom_member:\n自定义账号发言", b"", 0, 0),
                    (4, 104, 1, ts0 + 4, "TODO:\n1. 检查", b"", 0, 1),
                    (5, 105, 49, ts0 + 5, quote_xml, b"", 0, 2),
                    (6, 106, 10000, ts0 + 6, revoke_xml, b"", 0, 0),
                ],
            )

            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b:
                stats = b.run(verbose=False)
            self.assertEqual(stats["new"], 6)

            con = sqlite3.connect(str(archive_db))
            rows = {
                r[0]: r[1:]
                for r in con.execute(
                    "SELECT uid, sender, sender_name, kind, text, quoted FROM messages"
                )
            }
            # 1) real_sender_id == 0 的历史迁移群文本：剥离前缀且反补 sender / sender_name
            self.assertEqual(rows[f"{tbl}:1"], ("wxid_member_demo01", "测试成员", "text", "有", ""))
            # 2) real_sender_id == 0 的历史迁移群图片：反补 sender / sender_name
            self.assertEqual(rows[f"{tbl}:2"][:3], ("wxid_member_demo01", "测试成员", "image"))
            # 3) 群聊 known_users 中的自定义微信号前缀剥离与反补
            self.assertEqual(rows[f"{tbl}:3"], ("custom_member", "王小明", "text", "自定义账号发言", ""))
            # 4) 手打 TODO:\n1. 检查 100% 原样保留
            self.assertEqual(rows[f"{tbl}:4"][3], "TODO:\n1. 检查")
            # 5) 引用回复干净无 wxid_ 前缀
            self.assertEqual(rows[f"{tbl}:5"][3:], ("收到确认", "测试成员：有"))
            # 6) 撤回系统消息无尾部 0 噪声
            self.assertEqual(rows[f"{tbl}:6"][2:4], ("system", '"测试成员" 撤回了一条消息'))

            # 第二阶段：模拟存量已污染 archive.db（注入未剥离正文、污染引用、尾部 0 撤回、空 sender 与手工 quoted）
            con.execute(
                "UPDATE messages SET sender='', sender_name='', text='wxid_member_demo01:\n有' WHERE uid=?",
                (f"{tbl}:1",),
            )
            con.execute(
                "UPDATE messages SET sender='', sender_name='' WHERE uid=?",
                (f"{tbl}:2",),
            )
            con.execute(
                "UPDATE messages SET quoted='手工历史引用保留' WHERE uid=?",
                (f"{tbl}:4",),
            )
            con.execute(
                "UPDATE messages SET quoted='测试成员：wxid_member_demo01:\n有' WHERE uid=?",
                (f"{tbl}:5",),
            )
            con.execute(
                "UPDATE messages SET text='\"测试成员\" 撤回了一条消息0' WHERE uid=?",
                (f"{tbl}:6",),
            )
            con.execute("DELETE FROM msg_fts")
            con.execute(
                "INSERT INTO msg_fts(rowid, text, talker_name, uid)"
                " SELECT rowid,"
                "  coalesce(text, '') || CASE WHEN quoted IS NOT NULL AND quoted != '' THEN char(10) || quoted ELSE '' END,"
                "  coalesce(talker_name, ''), uid FROM messages"
            )
            con.commit()
            # 确认清洗前 FTS 确实存在 wxid_member_demo01 污染命中
            dirty_hits = con.execute(
                "SELECT uid FROM msg_fts WHERE msg_fts MATCH 'wxid_member_demo01'"
            ).fetchall()
            self.assertEqual(sorted(r[0] for r in dirty_hits), [f"{tbl}:1", f"{tbl}:5"])
            con.close()

            # 执行一次增量 Builder.run() 原地自愈
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b2:
                stats2 = b2.run(verbose=False)
            self.assertEqual(stats2["new"], 0)
            self.assertEqual(stats2["dup"], 6)

            con = sqlite3.connect(str(archive_db))
            healed = {
                r[0]: r[1:]
                for r in con.execute(
                    "SELECT uid, sender, sender_name, kind, text, quoted FROM messages"
                )
            }
            self.assertEqual(healed[f"{tbl}:1"], ("wxid_member_demo01", "测试成员", "text", "有", ""))
            self.assertEqual(healed[f"{tbl}:2"][:3], ("wxid_member_demo01", "测试成员", "image"))
            # 无 <refermsg> 的存量手工 quoted 不被清空
            self.assertEqual(healed[f"{tbl}:4"][4], "手工历史引用保留")
            self.assertEqual(healed[f"{tbl}:5"][3:], ("收到确认", "测试成员：有"))
            self.assertEqual(healed[f"{tbl}:6"][2:4], ("system", '"测试成员" 撤回了一条消息'))

            # FTS 原地清洗对齐：已剥离的 wxid_member_demo01 不再误命中，新文本正常命中
            self.assertEqual(
                con.execute(
                    "SELECT uid FROM msg_fts WHERE msg_fts MATCH 'wxid_member_demo01'"
                ).fetchall(),
                [],
            )
            self.assertEqual(
                [r[0] for r in con.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '撤回了一条消息'").fetchall()],
                [f"{tbl}:6"],
            )
            self.assertEqual(
                [r[0] for r in con.execute("SELECT uid FROM msg_fts WHERE msg_fts MATCH '收到确认'").fetchall()],
                [f"{tbl}:5"],
            )
            misaligned = con.execute(
                "SELECT COUNT(*) FROM messages m JOIN msg_fts f ON m.uid = f.uid WHERE m.rowid != f.rowid"
            ).fetchone()[0]
            self.assertEqual(misaligned, 0)
            con.close()

    def test_single_account_media_dedup_legacy_merge_shared_heal_and_orphan_gc(self) -> None:
        import json
        import stat
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)

            png_shared = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR" + b"S" * 64 + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
            png_hd = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR" + b"H" * 160 + b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
            vid_bytes = b"\x00\x00\x00\x18ftypmp42" + b"V" * 128
            doc_bytes = b"%PDF-1.7\n" + b"D" * 128
            img_md5 = "11112222333344445555666677778888"
            vid_md5 = "9999aaaabbbbccccddddeeeeffff0000"

            def _setup_acc(wxid: str, out_name: str):
                acc_root = base / "xwechat_files" / wxid
                dec_dir = base / f"dec_{out_name}"
                out_dir = base / out_name
                out_dir.mkdir(parents=True)
                acc = Account(root=str(acc_root), container=tmp, wxid=wxid)
                t1, t2 = "wxid_chat_a", "123456@chatroom"
                tbl1, tbl2 = "Msg_" + acc.md5(t1), "Msg_" + acc.md5(t2)

                _init_contact_db(
                    dec_dir / "contact" / "contact.db",
                    [(wxid, "", "Me"), (t1, "好友A", "A"), (t2, "转发群", "G")],
                )
                _init_session_db(dec_dir / "session" / "session.db", [t1, t2])

                img_d1 = Path(acc.attach_dir) / acc.md5(t1) / month / "Img"
                img_d2 = Path(acc.attach_dir) / acc.md5(t2) / month / "Img"
                img_d1.mkdir(parents=True, exist_ok=True)
                img_d2.mkdir(parents=True, exist_ok=True)
                (img_d1 / f"{img_md5}.dat").write_bytes(png_shared)
                (img_d2 / f"{img_md5}.dat").write_bytes(png_shared)

                vid_dir = Path(acc.video_dir) / month
                vid_dir.mkdir(parents=True, exist_ok=True)
                vid_file = vid_dir / f"{vid_md5}.mp4"
                vid_file.write_bytes(vid_bytes)
                os.chmod(vid_file, 0o644)

                file_dir = Path(acc.file_dir) / month
                file_dir.mkdir(parents=True, exist_ok=True)
                doc_file = file_dir / "shared.pdf"
                doc_file.write_bytes(doc_bytes)
                os.chmod(doc_file, 0o644)

                img_xml = f'<msg><img md5="{img_md5}" /></msg>'
                vid_xml = f'<msg><videomsg md5="{vid_md5}" /></msg>'
                file_xml = "<msg><appmsg><type>6</type><title>shared.pdf</title></appmsg></msg>"
                fwd_xml = (
                    "<msg><appmsg><type>19</type><title>聊天记录</title>"
                    "<recorditem><![CDATA[<recordinfo><datalist>"
                    '<dataitem datatype="8"><datatitle>shared.pdf</datatitle>'
                    "<datadesc>shared.pdf</datadesc></dataitem>"
                    "</datalist></recordinfo>]]></recorditem>"
                    "</appmsg></msg>"
                )

                _init_msg_db(
                    dec_dir / "message" / "message_0.db",
                    [(1, wxid), (2, t1)],
                    tbl1,
                    [
                        (1, 10, 3, ts0, img_xml, b"", 0, 2),
                        (2, 11, 43, ts0 + 1, vid_xml, b"", 0, 2),
                        (3, 12, 49, ts0 + 2, file_xml, b"", 0, 2),
                    ],
                )
                con = sqlite3.connect(str(dec_dir / "message" / "message_0.db"))
                con.execute(
                    f"CREATE TABLE [{tbl2}]("
                    "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
                    "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
                    "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
                )
                con.executemany(
                    f"INSERT INTO [{tbl2}] VALUES(?,?,?,?,?,?,?,?)",
                    [
                        (1, 20, 3, ts0 + 3, img_xml, b"", 0, 2),
                        (2, 21, 43, ts0 + 4, vid_xml, b"", 0, 2),
                        (3, 22, 49, ts0 + 5, file_xml, b"", 0, 2),
                        (4, 23, 49, ts0 + 6, fwd_xml, b"", 0, 2),
                    ],
                )
                con.commit()
                con.close()
                return acc, dec_dir, out_dir, tbl1, tbl2, t1, t2, vid_file, doc_file

            # 1) 跨会话与合并转发去重仅存 1 份，且双账号目录严格隔离
            acc_a, dec_a, out_a, tbl1_a, tbl2_a, t1_a, t2_a, vid_a, doc_a = _setup_acc("wxid_acc_a", "out_a")
            acc_b, dec_b, out_b, _tbl1_b, _tbl2_b, _t1_b, _t2_b, _vid_b, _doc_b = _setup_acc("wxid_acc_b", "out_b")

            db_a = out_a / "archive.db"
            db_b = out_b / "archive.db"
            with Builder(acc_a, str(dec_a), str(out_a), str(db_a)) as ba:
                ba.run(verbose=False)
            with Builder(acc_b, str(dec_b), str(out_b), str(db_b)) as bb:
                bb.run(verbose=False)

            files_a = sorted(p.name for p in (out_a / "media").iterdir() if not p.name.startswith("."))
            files_b = sorted(p.name for p in (out_b / "media").iterdir() if not p.name.startswith("."))
            self.assertEqual(len(files_a), 3)  # 1 png + 1 mp4 + 1 pdf
            self.assertEqual(len(files_b), 3)
            for p in (out_a / "media").iterdir():
                if p.is_file():
                    self.assertEqual(stat.S_IMODE(os.lstat(str(p)).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(str(vid_a)).st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.lstat(str(doc_a)).st_mode), 0o644)

            con_a = sqlite3.connect(str(db_a))
            mpaths_a = {
                uid: mp for uid, mp in con_a.execute("SELECT uid, media_path FROM messages")
            }
            self.assertEqual(mpaths_a[f"{tbl1_a}:1"], mpaths_a[f"{tbl2_a}:1"])
            self.assertEqual(mpaths_a[f"{tbl1_a}:2"], mpaths_a[f"{tbl2_a}:2"])
            self.assertEqual(mpaths_a[f"{tbl1_a}:3"], mpaths_a[f"{tbl2_a}:3"])
            rec_extra = json.loads(
                con_a.execute("SELECT extra FROM messages WHERE uid=?", (f"{tbl2_a}:4",)).fetchone()[0]
            )
            self.assertEqual(rec_extra["items"][0]["media_path"], mpaths_a[f"{tbl1_a}:3"])
            con_a.close()

            # 2) 存量多份重复附件 + 零引用残留文件（及保留隐藏文件与软链）在下次 run() 后自动归并回收
            media_a = out_a / "media"
            dup_png = media_a / "zzz_legacy_dup.png"
            dup_png.write_bytes(png_shared)
            dup_rec_pdf = media_a / "zzz_legacy_rec_dup.pdf"
            dup_rec_pdf.write_bytes(doc_bytes)
            orphan_file = media_a / "stale_orphan.dat"
            orphan_file.write_bytes(b"ORPHAN-DATA")
            hidden_keep = media_a / ".keep_hidden"
            hidden_keep.write_bytes(b"KEEP")
            outside_target = base / "outside_keep.txt"
            outside_target.write_text("KEEP_LINK_TARGET", encoding="utf-8")
            sym_keep = media_a / "sym_keep.txt"
            os.symlink(str(outside_target), str(sym_keep))

            con_a = sqlite3.connect(str(db_a))
            con_a.execute(
                "UPDATE messages SET media_path='media/zzz_legacy_dup.png' WHERE uid=?",
                (f"{tbl2_a}:1",),
            )
            con_a.execute(
                "UPDATE media SET out='media/zzz_legacy_dup.png' WHERE uid=?",
                (f"{tbl2_a}:1",),
            )
            rec_extra["items"][0]["media_path"] = "media/zzz_legacy_rec_dup.pdf"
            con_a.execute(
                "UPDATE messages SET extra=? WHERE uid=?",
                (json.dumps(rec_extra, ensure_ascii=False), f"{tbl2_a}:4"),
            )
            con_a.commit()
            con_a.close()

            with Builder(acc_a, str(dec_a), str(out_a), str(db_a)) as ba2:
                ba2.run(verbose=False)

            self.assertFalse(dup_png.exists())
            self.assertFalse(dup_rec_pdf.exists())
            self.assertFalse(orphan_file.exists())
            self.assertTrue(hidden_keep.exists())
            self.assertTrue(sym_keep.is_symlink())
            self.assertTrue(outside_target.exists())

            con_a = sqlite3.connect(str(db_a))
            canon_img = con_a.execute(
                "SELECT media_path FROM messages WHERE uid=?", (f"{tbl1_a}:1",)
            ).fetchone()[0]
            self.assertEqual(
                con_a.execute("SELECT media_path FROM messages WHERE uid=?", (f"{tbl2_a}:1",)).fetchone()[0],
                canon_img,
            )
            self.assertEqual(
                con_a.execute("SELECT out FROM media WHERE uid=?", (f"{tbl2_a}:1",)).fetchone()[0],
                canon_img,
            )
            rec_after = json.loads(
                con_a.execute("SELECT extra FROM messages WHERE uid=?", (f"{tbl2_a}:4",)).fetchone()[0]
            )
            canon_pdf = con_a.execute(
                "SELECT media_path FROM messages WHERE uid=?", (f"{tbl1_a}:3",)
            ).fetchone()[0]
            self.assertEqual(rec_after["items"][0]["media_path"], canon_pdf)
            con_a.close()

            # 3) 多消息共享同一媒体文件时，仅单条自愈升级为高清图不误删共享文件
            img_d1 = Path(acc_a.attach_dir) / acc_a.md5(t1_a) / month / "Img"
            (img_d1 / f"{img_md5}_h.dat").write_bytes(png_hd)
            with Builder(acc_a, str(dec_a), str(out_a), str(db_a)) as ba3:
                ba3.run(verbose=False)

            self.assertTrue((out_a / canon_img).is_file())
            con_a = sqlite3.connect(str(db_a))
            p_after_1 = con_a.execute(
                "SELECT media_path FROM messages WHERE uid=?", (f"{tbl1_a}:1",)
            ).fetchone()[0]
            p_after_2 = con_a.execute(
                "SELECT media_path FROM messages WHERE uid=?", (f"{tbl2_a}:1",)
            ).fetchone()[0]
            con_a.close()
            self.assertNotEqual(p_after_1, canon_img)
            self.assertEqual(p_after_2, canon_img)
            self.assertTrue((out_a / p_after_1).is_file())
            self.assertTrue((out_a / p_after_2).is_file())
            self.assertEqual((out_a / p_after_1).read_bytes(), png_hd)
            self.assertEqual((out_a / p_after_2).read_bytes(), png_shared)

    def test_dedup_index_invalidation_and_non_overwrite_guards(self) -> None:
        import hashlib
        import json
        import time
        from unittest import mock
        from wxarchive.archive import _AccountMediaDedupIndex

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            out_dir = base / "out"
            media_dir = out_dir / "media"
            media_dir.mkdir(parents=True)

            # BLOCKER-01 A: register() 原地覆写（同大小同 inode）后立即驱逐旧 _canonical 映射
            data_old = b"\x89PNG\r\n\x1a\n" + b"A" * 64
            data_new = b"\x89PNG\r\n\x1a\n" + b"B" * 64
            self.assertEqual(len(data_old), len(data_new))
            sha_old = hashlib.sha256(data_old).hexdigest()
            sha_new = hashlib.sha256(data_new).hexdigest()

            fa = media_dir / "a.png"
            fa.write_bytes(data_old)
            idx = _AccountMediaDedupIndex(str(out_dir))
            idx.register_lazy("media/a.png")
            self.assertEqual(idx.find_existing(len(data_old), sha_old, ".png"), "media/a.png")

            # 同大小原地覆写（保持 inode）并显式 register 新内容
            with open(str(fa), "r+b") as f:
                f.seek(0)
                f.write(data_new)
                f.truncate(len(data_new))
            idx.register("media/a.png", size=len(data_new), sha256=sha_new)
            self.assertIsNone(idx.find_existing(len(data_old), sha_old, ".png"))
            self.assertEqual(idx.find_existing(len(data_new), sha_new, ".png"), "media/a.png")

            # BLOCKER-01 B: 外部原地覆写（未调用 register()）命中 _canonical 时重新核验并回退扫描
            fb = media_dir / "b.png"
            fc = media_dir / "c.png"
            fb.write_bytes(data_old)
            fc.write_bytes(data_old)
            idx2 = _AccountMediaDedupIndex(str(out_dir))
            idx2.register_lazy("media/b.png")
            idx2.register_lazy("media/c.png")
            self.assertEqual(idx2.find_existing(len(data_old), sha_old, ".png"), "media/b.png")
            time.sleep(0.02)
            with open(str(fb), "r+b") as f:
                f.seek(0)
                f.write(data_new)
                f.truncate(len(data_new))
            st_b = os.lstat(str(fb))
            os.utime(str(fb), ns=(st_b.st_atime_ns, st_b.st_mtime_ns + 1_000_000_000))
            self.assertEqual(idx2.find_existing(len(data_old), sha_old, ".png"), "media/c.png")

            # BLOCKER-02: 个人微信 _copy_or_reuse_media 与 _resolve_record_media 防原地覆写
            acc_root = base / "xwechat_files" / "wxid_ow"
            dec_dir = base / "dec_ow"
            ow_out = base / "ow_out"
            ow_media = ow_out / "media"
            ow_media.mkdir(parents=True)
            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_ow")
            talker = "wxid_peer"
            tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600
            month = media_mod._month_dir(ts0)

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_ow", "", "Me"), (talker, "Peer", "P")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])

            src_dir = base / "src"
            src_dir.mkdir()
            src_f = src_dir / "doc.pdf"
            doc_v1 = b"%PDF-1.7\n" + b"1" * 40
            doc_v2 = b"%PDF-1.7\n" + b"2" * 40
            src_f.write_bytes(doc_v2)
            existing_target = ow_media / "collision.pdf"
            existing_target.write_bytes(doc_v1)

            # 预置冲突文件名 + _sha8 碰撞测试
            sha_v2 = hashlib.sha256(doc_v2).hexdigest()
            existing_sha8 = ow_media / f"collision_{sha_v2[:8]}.pdf"
            existing_sha8.write_bytes(b"%PDF-1.7\n" + b"X" * 40)

            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_ow"), (2, talker)],
                tbl,
                [],
            )
            ow_db = ow_out / "archive.db"
            with Builder(acc, str(dec_dir), str(ow_out), str(ow_db)) as b:
                new_rel = b._copy_or_reuse_media(str(src_f), "collision.pdf")
                self.assertEqual(new_rel, f"media/collision_{sha_v2[:8]}_2.pdf")
                self.assertEqual(existing_target.read_bytes(), doc_v1)
                self.assertEqual((ow_out / new_rel).read_bytes(), doc_v2)

                # 合并转发子图同文件名自愈升级不覆写共享文件
                rec_md5 = "abcd1234abcd1234abcd1234abcd1234"
                img_dir = Path(acc.attach_dir) / acc.md5(talker) / month / "Img"
                img_dir.mkdir(parents=True, exist_ok=True)
                img_small = b"\x89PNG\r\n\x1a\n" + b"s" * 40
                img_big = b"\x89PNG\r\n\x1a\n" + b"H" * 160
                (img_dir / f"{rec_md5}.dat").write_bytes(img_big)

                uid_rec = f"{tbl}:99"
                shared_name = f"{_uid_tag(uid_rec)}_r0_{rec_md5[:12]}.png"
                shared_abs = ow_media / shared_name
                shared_abs.write_bytes(img_small)
                shared_rel = f"media/{shared_name}"

                b._media_dedup.reset_and_preload({shared_rel})
                rec_new = {"title": "聊天记录", "items": [{"kind": "image", "fullmd5": rec_md5}]}
                rec_old = {"title": "聊天记录", "items": [{"kind": "image", "fullmd5": rec_md5, "media_path": shared_rel}]}
                # 绕过槽位直接提供候选源验证 _resolve_record_media 内所有 _save_image_from_variants 路径
                b.rec_index._slots = {}
                with mock.patch.object(b.rec_index, "find_image", return_value=[str(img_dir / f"{rec_md5}.dat")]):
                    changed, changes = b._resolve_record_media(
                        uid_rec, acc.md5(talker), 99, ts0, b"", rec_new, old_rec=rec_old,
                    )
                self.assertTrue(changed)
                upgraded_rel = rec_new["items"][0]["media_path"]
                self.assertNotEqual(upgraded_rel, shared_rel)
                self.assertEqual(shared_abs.read_bytes(), img_small)
                self.assertEqual((ow_out / upgraded_rel).read_bytes(), img_big)
                self.assertEqual(changes, [(shared_rel, upgraded_rel)])

    def test_builder_noop_skip_and_change_detection(self) -> None:
        """连续两次无变更 Builder.run() 返回 changed=False 且不刷新 built_at；新增/改名/自愈返回 changed=True。"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            acc_root = base / "xwechat_files" / "wxid_noop"
            dec_dir = base / "decrypted"
            out_dir = base / "out"
            out_dir.mkdir(parents=True)
            archive_db = out_dir / "archive.db"

            acc = Account(root=str(acc_root), container=tmp, wxid="wxid_noop")
            talker = "wxid_peer"
            tbl = "Msg_" + acc.md5(talker)
            ts0 = 1767225600
            h_img = "12121212343434345656565678787878"

            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_noop", "", "Me"), (talker, "旧备注", "Peer")],
            )
            _init_session_db(dec_dir / "session" / "session.db", [talker])
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_noop"), (2, talker)],
                tbl,
                [
                    (1, 10, 1, ts0, "你好", b"", 0, 2),
                    (2, 11, 3, ts0 + 5, f'<msg><img md5="{h_img}" /></msg>', b"", 0, 2),
                ],
            )

            # 1) 首轮构建：changed=True
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b1:
                st1 = b1.run(verbose=False)
            self.assertIs(st1["changed"], True)
            self.assertEqual(st1["new"], 2)

            # 将 built_at 置为历史值以便无 sleep 精确验证是否刷新
            sentinel_ts = "2020-01-01T00:00:00"
            con = sqlite3.connect(str(archive_db))
            con.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            con.commit()
            con.close()

            # 2) 无任何变更的次轮：changed=False，built_at 不变，不改写 archive.db
            before_stat = os.lstat(str(archive_db))
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b2:
                st2 = b2.run(verbose=False)
            after_stat = os.lstat(str(archive_db))
            self.assertIs(st2["changed"], False)
            self.assertEqual(st2["new"], 0)
            self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)
            con = sqlite3.connect(str(archive_db))
            self.assertEqual(con.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            con.close()

            # 3) 新增消息：changed=True 且 built_at 刷新
            _init_msg_db(
                dec_dir / "message" / "message_0.db",
                [(1, "wxid_noop"), (2, talker)],
                tbl,
                [
                    (1, 10, 1, ts0, "你好", b"", 0, 2),
                    (2, 11, 3, ts0 + 5, f'<msg><img md5="{h_img}" /></msg>', b"", 0, 2),
                    (3, 12, 1, ts0 + 10, "新消息", b"", 0, 2),
                ],
            )
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b3:
                st3 = b3.run(verbose=False)
            self.assertIs(st3["changed"], True)
            self.assertEqual(st3["new"], 1)
            con = sqlite3.connect(str(archive_db))
            self.assertNotEqual(con.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            con.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            con.commit()
            con.close()

            # 4) 联系人改名：changed=True 且 built_at 刷新
            _init_contact_db(
                dec_dir / "contact" / "contact.db",
                [("wxid_noop", "", "Me"), (talker, "新备注", "Peer")],
            )
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b4:
                st4 = b4.run(verbose=False)
            self.assertIs(st4["changed"], True)
            self.assertEqual(st4["new"], 0)
            con = sqlite3.connect(str(archive_db))
            self.assertNotEqual(con.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            self.assertEqual(con.execute("SELECT name FROM sessions WHERE talker=?", (talker,)).fetchone()[0], "新备注")
            con.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            con.commit()
            con.close()

            # 5) 媒体自愈（补入缺失图片）：changed=True 且 built_at 刷新
            month = media_mod._month_dir(ts0 + 5)
            img_dir = Path(acc.attach_dir) / acc.md5(talker) / month / "Img"
            img_dir.mkdir(parents=True, exist_ok=True)
            (img_dir / f"{h_img}.dat").write_bytes(b"\x89PNG\r\n\x1a\n" + b"P" * 64)
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b5:
                st5 = b5.run(verbose=False)
            self.assertIs(st5["changed"], True)
            self.assertEqual(st5["media_ok"], 1)
            con = sqlite3.connect(str(archive_db))
            self.assertNotEqual(con.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            con.execute("UPDATE meta SET v=? WHERE k='built_at'", (sentinel_ts,))
            con.commit()
            con.close()

            # 6) 自愈完成后的再次无变更同步：changed=False
            with Builder(acc, str(dec_dir), str(out_dir), str(archive_db)) as b6:
                st6 = b6.run(verbose=False)
            self.assertIs(st6["changed"], False)
            con = sqlite3.connect(str(archive_db))
            self.assertEqual(con.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()[0], sentinel_ts)
            con.close()


if __name__ == "__main__":
    unittest.main()
