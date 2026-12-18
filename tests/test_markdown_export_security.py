import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wxarchive import archive as archive_mod
from wxarchive.archive import Builder, export_segment_markdown
from wxarchive.markdown import (
    md_escape_dest,
    md_escape_label,
    md_inline_code,
    md_media_line,
    md_safe_url,
    md_single_line,
)
from wxarchive.paths import Account
from wxarchive.wecom.builder import WeComBuilder
from wxarchive.wecom.paths import WeComAccount


def _make_wechat_builder(base: Path) -> tuple[Builder, Path, Path]:
    acc_root = base / "xwechat_files" / "wxid_me"
    dec_dir = base / "decrypted"
    out_dir = base / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_db = out_dir / "archive.db"
    acc = Account(root=str(acc_root), container=str(base), wxid="wxid_me")
    b = Builder(acc, str(dec_dir), str(out_dir), str(archive_db))
    return b, out_dir, archive_db


def _make_wecom_builder(base: Path) -> tuple[WeComBuilder, Path, Path]:
    container = base / "wecom_container"
    data_root = container / "Library" / "Application Support" / "WXWork" / "Data" / "1688850000000001"
    profile_dir = container / "Documents" / "Profiles" / ("A" * 32)
    dec_dir = base / "wecom_dec"
    out_dir = base / "wecom_out"
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_db = out_dir / "archive.db"
    acc = WeComAccount(
        vid="1688850000000001",
        container=str(container),
        data_root=str(data_root),
        profile_id="A" * 32,
        profile_dir=str(profile_dir),
    )
    b = WeComBuilder(acc, str(dec_dir), str(out_dir), str(archive_db))
    return b, out_dir, archive_db


class MarkdownPureFunctionTests(unittest.TestCase):
    def test_md_single_line(self) -> None:
        self.assertEqual(md_single_line(None), "")
        self.assertEqual(md_single_line(""), "")
        self.assertEqual(md_single_line(12345), "12345")
        self.assertEqual(md_single_line("a\r\nb\rc\nd"), "a b c d")
        self.assertEqual(md_single_line("line1\n\nline2"), "line1  line2")

    def test_md_inline_code_commonmark_6_1(self) -> None:
        # 普通路径保持单反引号
        self.assertEqual(md_inline_code("media/a.png"), "`media/a.png`")
        # 含单反引号 -> 双反引号定界
        self.assertEqual(md_inline_code("media/a`b.png"), "``media/a`b.png``")
        # 含双反引号 -> 三反引号定界
        self.assertEqual(md_inline_code("media/a``b.png"), "```media/a``b.png```")
        # 首尾反引号 -> 首尾补单空格
        self.assertEqual(md_inline_code("`lead"), "`` `lead ``")
        self.assertEqual(md_inline_code("trail`"), "`` trail` ``")
        self.assertEqual(md_inline_code("`"), "`` ` ``")
        self.assertEqual(md_inline_code("``"), "``` `` ```")
        # 首尾均为空格且含非空白字符 -> 首尾各补 1 空格
        self.assertEqual(md_inline_code(" foo "), "`  foo  `")
        # 全空格串 -> 不额外补空格
        self.assertEqual(md_inline_code("   "), "`   `")
        self.assertEqual(md_inline_code(" "), "` `")
        # 换行压平
        self.assertEqual(md_inline_code("a\r\nb"), "`a b`")
        # None / 空串
        self.assertEqual(md_inline_code(None), "``")
        self.assertEqual(md_inline_code(""), "``")

    def test_md_escape_label(self) -> None:
        self.assertEqual(md_escape_label(None), "")
        self.assertEqual(md_escape_label("a\\b"), "a\\\\b")
        self.assertEqual(md_escape_label("[a]"), "\\[a\\]")
        # 必须先转义 \ 再转义 ]，防止 a\]b 提前闭合
        self.assertEqual(md_escape_label(r"a\]b"), r"a\\\]b")
        self.assertEqual(
            md_escape_label("evil](javascript:alert(1))"),
            "evil\\](javascript:alert(1))",
        )
        # 压平换行并移除其余 ASCII 控制字符 (0x00-0x1f / 0x7f)
        self.assertEqual(md_escape_label("a\r\nb\x00c\x07d\x1fe\x7ff"), "a bcdef")

    def test_md_escape_dest(self) -> None:
        self.assertEqual(md_escape_dest(""), "")
        # 先编 % 再编 < > \ # ? 与控制符；保留 /、中文、空格与括号
        raw = "media/2026-01/测试 (1) a%20b<c>d\\e#f?g\nh\x00i\x1fj\x7fk.png"
        expected = "media/2026-01/测试 (1) a%2520b%3Cc%3Ed%5Ce%23f%3Fg%0Ah%00i%1Fj%7Fk.png"
        self.assertEqual(md_escape_dest(raw), expected)

    def test_md_safe_url(self) -> None:
        self.assertEqual(md_safe_url("https://example.com/a?x=1&y=2"), "https://example.com/a?x=1&y=2")
        self.assertEqual(md_safe_url("http://127.0.0.1:8080/ok"), "http://127.0.0.1:8080/ok")
        bad_urls = [
            None,
            "",
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "https://a.com>[evil](javascript:alert(1))",
            "https://a.com/x\ny",
            "https://a.com/<tag>",
            'https://a.com/"quoted"',
            "https://a.com/'single'",
            "https://a.com/`bt`",
            "https://a.com/\\back",
            "https://a.com/with space",
            "https://",
            "https://a.com:99999/badport",
        ]
        for u in bad_urls:
            self.assertEqual(md_safe_url(u), "", msg=f"should reject {u!r}")

    def test_md_media_line_and_archive_alias(self) -> None:
        self.assertIs(archive_mod._md_media_line, md_media_line)
        self.assertEqual(md_media_line(""), "")
        self.assertEqual(
            md_media_line("media/a>b#c?d%e.png", "evil](javascript:alert(1))"),
            "![evil\\](javascript:alert(1))](<media/a%3Eb%23c%3Fd%25e.png>)",
        )
        self.assertEqual(
            md_media_line("media/demo.mp4", ""),
            "[🎬 视频：demo.mp4](<media/demo.mp4>)",
        )
        self.assertEqual(
            md_media_line("media/demo.m4v", ""),
            "[🎬 视频：demo.m4v](<media/demo.m4v>)",
        )
        self.assertEqual(
            md_media_line("media/demo.webm", ""),
            "[🎬 视频：demo.webm](<media/demo.webm>)",
        )
        self.assertEqual(
            md_media_line("media/hero.avif", ""),
            "![hero.avif](<media/hero.avif>)",
        )
        self.assertEqual(
            md_media_line("media/vector.svg", ""),
            "![vector.svg](<media/vector.svg>)",
        )
        self.assertEqual(
            md_media_line("media/doc [1].pdf", ""),
            "[📎 doc \\[1\\].pdf](<media/doc [1].pdf>)",
        )


class MarkdownExportSecurityTests(unittest.TestCase):
    def _insert_url_and_media_cases(self, con: sqlite3.Connection, out_dir: Path, talker: str) -> None:
        media_dir = out_dir / "media"
        media_dir.mkdir(parents=True, exist_ok=True)

        # 合法媒体文件（含普通文件、反引号文件名、尾部反引号文件名）
        (media_dir / "ok.png").write_bytes(b"\x89PNG\r\n\x1a\nOK")
        (media_dir / "a`b.png").write_bytes(b"\x89PNG\r\n\x1a\nBT")
        (media_dir / "trail`").write_bytes(b"\x89PNG\r\n\x1a\nLD")

        # 敏感/越界/软链目标
        (out_dir / "keys.json").write_text('{"secret": 1}', encoding="utf-8")
        dec_sub = out_dir / "decrypted"
        dec_sub.mkdir(exist_ok=True)
        (dec_sub / "raw.db").write_text("RAW", encoding="utf-8")
        outside = out_dir.parent / "outside_secret.txt"
        outside.write_text("OUTSIDE", encoding="utf-8")
        os.symlink(str(outside), str(media_dir / "sym_outside.png"))

        con.execute(
            "INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES(?,?,?,?,?)",
            (talker, "测试\n会话\r标题", 14, 1767225600, 1767225700),
        )
        rows = [
            # 1) 合法 URL（不在正文中 -> 输出）
            ("u1", talker, "测试\n会话\r标题", talker, "张三\n测试", 0, 1767225600, 1,
             "text", "看链接\r\n第二行", "https://example.com/ok", "引用\n多行", "", "", "m", ""),
            # 2) 合法 URL（已在正文中 -> 不重复输出）
            ("u2", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225601, 1,
             "text", "访问 https://example.com/dup 即可", "https://example.com/dup", "", "", "", "m", ""),
            # 3-8) 非法/危险 URL -> 全部省略
            ("u3", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225602, 1,
             "link", "js", "javascript:alert(1)", "", "", "", "m", ""),
            ("u4", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225603, 1,
             "link", "data", "data:text/html,<h1>x</h1>", "", "", "", "m", ""),
            ("u5", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225604, 1,
             "link", "file", "file:///etc/passwd", "", "", "", "m", ""),
            ("u6", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225605, 1,
             "link", "inject", "https://a.com>[evil](javascript:alert(1))", "", "", "", "m", ""),
            ("u7", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225606, 1,
             "link", "nl", "https://a.com/x\nfoo", "", "", "", "m", ""),
            ("u8", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225607, 1,
             "link", "quote", 'https://a.com/"q"', "", "", "", "m", ""),
            # 9-11) 合法 media/ 文件与反引号文件名
            ("u9", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225608, 3,
             "image", "[图片]", "", "", "media/ok.png", "image", "m", ""),
            ("u10", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225609, 3,
             "image", "[图片]", "", "", "media/a`b.png", "image", "m", ""),
            ("u11", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225610, 3,
             "image", "[图片]", "", "", "media/trail`", "image", "m", ""),
            # 12-16) 敏感/越界/软链/悬空媒体路径 -> 全部拦截
            ("u12", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225611, 3,
             "image", "[图片]", "", "", "keys.json", "image", "m", ""),
            ("u13", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225612, 3,
             "image", "[图片]", "", "", "decrypted/raw.db", "image", "m", ""),
            ("u14", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225613, 3,
             "image", "[图片]", "", "", "media/../../outside_secret.txt", "image", "m", ""),
            ("u15", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225614, 3,
             "image", "[图片]", "", "", "media/sym_outside.png", "image", "m", ""),
            ("u16", talker, "测试\n会话\r标题", talker, "张三", 0, 1767225615, 3,
             "image", "[图片]", "", "", "media/missing_dangling.png", "image", "m", ""),
        ]
        con.executemany(
            "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
            "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        con.commit()

    def test_wechat_builder_chats_md_security_and_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            b, out_dir, _ = _make_wechat_builder(base)
            try:
                self._insert_url_and_media_cases(b.con, out_dir, "wxid_peer")
                md_path = out_dir / "chats.md"
                self.assertEqual(b.export_markdown(str(md_path)), 1)
            finally:
                b.close()

            md = md_path.read_text(encoding="utf-8")
            # 会话标题、发送者、正文、引用换行均已压平
            self.assertIn("## 测试 会话 标题（14 条）", md)
            self.assertIn("**张三 测试**：看链接 第二行（引用：引用 多行） <https://example.com/ok>", md)
            # 正文中已含 URL 时不重复输出 <url>
            self.assertIn("访问 https://example.com/dup 即可\n", md)
            self.assertNotIn("<https://example.com/dup>", md)
            # 非法 URL 全部省略
            for bad in ("javascript:", "data:text/html", "file://", "[evil]", 'https://a.com/"q"', "https://a.com/x"):
                self.assertNotIn(bad, md)
            # 合法 media/ 输出与动态反引号定界
            self.assertIn("→ `media/ok.png`", md)
            self.assertIn("→ ``media/a`b.png``", md)
            self.assertIn("→ `` media/trail` ``", md)
            # 越界/敏感/软链/悬空路径全部拦截
            for forbidden in ("keys.json", "decrypted/raw.db", "outside_secret.txt", "sym_outside.png", "missing_dangling.png"):
                self.assertNotIn(forbidden, md)

    def test_wecom_builder_chats_md_security_and_unknown_ts_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            b, out_dir, _ = _make_wecom_builder(base)
            try:
                self._insert_url_and_media_cases(b.con, out_dir, "S:1688850000000001_2002")
                # 额外插入异常时间戳行，验证保留 "未知" fallback
                b.con.execute(
                    "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                    "kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("u_bad_ts", "S:1688850000000001_2002", "测试\n会话\r标题", "2002", "同事", 0, 0, 2,
                     "text", "异常时间测试", "", "", "", "", "m", ""),
                )
                b.con.commit()
                # 验证 _is_safe_archive_media 不再通过 .strip() 放行首尾空白
                self.assertTrue(b._is_safe_archive_media("media/ok.png"))
                self.assertFalse(b._is_safe_archive_media(" media/ok.png "))
                self.assertFalse(b._is_safe_archive_media("keys.json"))
                self.assertFalse(b._is_safe_archive_media("media/sym_outside.png"))

                md_path = out_dir / "chats.md"
                self.assertEqual(b.export_markdown(str(md_path)), 1)
            finally:
                b.close()

            md = md_path.read_text(encoding="utf-8")
            self.assertIn("## 测试 会话 标题（14 条）", md)
            self.assertIn("**张三 测试**：看链接 第二行（引用：引用 多行） <https://example.com/ok>", md)
            self.assertNotIn("<https://example.com/dup>", md)
            for bad in ("javascript:", "data:text/html", "file://", "[evil]", 'https://a.com/"q"', "https://a.com/x"):
                self.assertNotIn(bad, md)
            self.assertIn("→ `media/ok.png`", md)
            self.assertIn("→ ``media/a`b.png``", md)
            self.assertIn("→ `` media/trail` ``", md)
            for forbidden in ("keys.json", "decrypted/raw.db", "outside_secret.txt", "sym_outside.png", "missing_dangling.png"):
                self.assertNotIn(forbidden, md)
            # 企微异常时间仍保留 "未知"
            self.assertIn("### 未知", md)
            self.assertIn("- `未知` **同事**：异常时间测试", md)

    def test_export_segment_markdown_urls_record_escaping_and_placeholder_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            b, out_dir, archive_db = _make_wechat_builder(base)
            media_dir = out_dir / "media"
            media_dir.mkdir(parents=True, exist_ok=True)
            special_fname = "a>b#c?d%e.png"
            (media_dir / special_fname).write_bytes(b"\x89PNG\r\n\x1a\nSPECIAL")
            (media_dir / "good.png").write_bytes(b"\x89PNG\r\n\x1a\nGOOD")
            # 含控制字符的文件名（copy_media=True 时应跳过）
            ctrl_fname = "bad\x07name.png"
            (media_dir / ctrl_fname).write_bytes(b"\x89PNG\r\n\x1a\nCTRL")

            rec_obj = {
                "title": "转发\n标题",
                "items": [
                    {
                        "kind": "link",
                        "sender": "子发送者\nA",
                        "time": "12:`00`",
                        "text": "子项合法链接",
                        "url": "https://example.com/sub-ok",
                        "quoted": "子项\r\n引用",
                    },
                    {
                        "kind": "link",
                        "sender": "子发送者B",
                        "time": "12:01",
                        "text": "子项重复 https://example.com/sub-dup",
                        "url": "https://example.com/sub-dup",
                    },
                    {
                        "kind": "link",
                        "sender": "子发送者C",
                        "time": "12:02",
                        "text": "子项危险链接",
                        "url": "https://a.com>[evil](javascript:alert(1))",
                    },
                    {
                        "kind": "link",
                        "sender": "子发送者D",
                        "time": "12:03",
                        "text": "子项 js 链接",
                        "url": "javascript:alert(1)",
                    },
                    {
                        "kind": "image",
                        "sender": "子发送者E",
                        "time": "12:04",
                        "text": "[图片]",
                        "title": "evil](javascript:alert(1))",
                        "media_path": "media/" + special_fname,
                    },
                    {
                        "kind": "image",
                        "sender": "子发送者F",
                        "time": "12:05",
                        "text": "[图片]",
                        "media_path": "media/nonexistent_blocked.png",
                    },
                ],
            }

            b.con.execute("INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('t1','群`1`\n名',6,1767225600,1767225610)")
            b.con.execute("INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('t2','群2',1,1767225611,1767225611)")
            rows = [
                # 主消息：合法 URL + 重复 URL + 非法 URL
                ("m1", "t1", "群`1`\n名", "t1", "发言\n人", 0, 1767225600, 1,
                 "text", "正文含关键字", "https://example.com/main-ok", "主引用\r\n换行", "", "", "m", ""),
                ("m2", "t1", "群`1`\n名", "t1", "发言人", 0, 1767225601, 1,
                 "text", "已有 https://example.com/main-dup", "https://example.com/main-dup", "", "", "", "m", ""),
                ("m3", "t1", "群`1`\n名", "t1", "发言人", 0, 1767225602, 1,
                 "link", "坏链接", "data:text/html,1", "", "", "", "m", ""),
                ("m4", "t1", "群`1`\n名", "t1", "发言人", 0, 1767225603, 1,
                 "link", "坏链接2", "https://a.com>[evil](javascript:alert(1))", "", "", "", "m", ""),
                # 媒体被拦截时（越界/控制符名），保留 [图片] 占位文案
                ("m5", "t1", "群`1`\n名", "t1", "发言人", 0, 1767225604, 3,
                 "image", "[图片]", "", "", "media/" + ctrl_fname, "image", "m", ""),
                # 媒体合法时，隐藏 [图片] 占位文案并输出图片语法
                ("m6", "t1", "群`1`\n名", "t1", "发言人", 0, 1767225605, 3,
                 "image", "[图片]", "", "", "media/good.png", "image", "m", ""),
                # 合并转发记录
                ("m7", "t2", "群2", "t2", "转发人", 0, 1767225606, 49,
                 "record", "[聊天记录]", "", "", "", "", "m", json.dumps(rec_obj, ensure_ascii=False)),
            ]
            b.con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            b.con.commit()
            b.close()

            seg_dir = out_dir / "seg_out"
            res = export_segment_markdown(str(archive_db), str(out_dir), str(seg_dir), copy_media=True)
            self.assertEqual(res["messages"], 7)
            # 仅 good.png 与 special_fname 被拷贝，ctrl_fname 与 nonexistent 被跳过
            self.assertEqual(res["media"], 2)
            self.assertFalse((seg_dir / "media" / ctrl_fname).exists())

            md = Path(res["md"]).read_text(encoding="utf-8")
            # 多会话 tlabel 与子项 time 使用 md_inline_code
            self.assertIn("· ``群`1` 名``", md)
            self.assertIn("**子发送者 A** `` 12:`00` ``", md)
            # 标题、发送者、引用换行已压平
            self.assertIn("**📦 转发 标题**（共 6 条）", md)
            self.assertIn("> 引用：主引用 换行", md)
            self.assertIn(">   > 引用：子项 引用", md)
            # 主消息与子项 URL 校验
            self.assertIn("<https://example.com/main-ok>", md)
            self.assertNotIn("<https://example.com/main-dup>", md)
            self.assertIn("<https://example.com/sub-ok>", md)
            self.assertNotIn("<https://example.com/sub-dup>", md)
            self.assertNotIn("data:text/html", md)
            self.assertNotIn("https://a.com>", md)
            # title 与 dest 均正确转义，未产生裸 ](javascript:
            self.assertIn(
                "![evil\\](javascript:alert(1))](<media/a%3Eb%23c%3Fd%25e.png>)",
                md,
            )
            # 合法图片隐藏 [图片]，被拦截图片（主消息与子项）均保留 [图片]
            self.assertIn("![good.png](<media/good.png>)", md)
            self.assertEqual(md.count("[图片]"), 2)

            # 关键词含反引号时也按 CommonMark 动态定界
            seg_kw = out_dir / "seg_kw"
            res_kw = export_segment_markdown(
                str(archive_db), str(out_dir), str(seg_kw), keyword="正文", copy_media=False
            )
            self.assertIn("- **关键词筛选**：`正文`", Path(res_kw["md"]).read_text(encoding="utf-8"))

    def test_export_segment_markdown_cross_dir_and_case_collision_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            b, out_dir, archive_db = _make_wechat_builder(base)
            media_dir = out_dir / "media"
            (media_dir / "2026-01").mkdir(parents=True)
            (media_dir / "2026-02").mkdir(parents=True)
            (media_dir / "subA").mkdir(parents=True)
            (media_dir / "subB").mkdir(parents=True)

            # 1) 跨子目录同名不同内容
            bytes_a1 = b"\x89PNG\r\n\x1a\nA_JAN"
            bytes_a2 = b"\x89PNG\r\n\x1a\nA_FEB"
            (media_dir / "2026-01" / "a.png").write_bytes(bytes_a1)
            (media_dir / "2026-02" / "a.png").write_bytes(bytes_a2)

            # 2) APFS 大小写撞名不同内容
            bytes_p1 = b"\x89PNG\r\n\x1a\nPHOTO_UPPER"
            bytes_p2 = b"\x89PNG\r\n\x1a\nPHOTO_LOWER"
            (media_dir / "subA" / "Photo.PNG").write_bytes(bytes_p1)
            (media_dir / "subB" / "photo.png").write_bytes(bytes_p2)

            # 3) 同物理文件重复引用（media/foo.png 与 media/./foo.png）
            bytes_foo = b"\x89PNG\r\n\x1a\nFOO_SINGLE"
            (media_dir / "foo.png").write_bytes(bytes_foo)

            # 4) 目标目录预先存在同名但内容不同的文件（验证不覆写）
            bytes_pre_old = b"\x89PNG\r\n\x1a\nPRE_EXISTING_OLD"
            bytes_pre_new = b"\x89PNG\r\n\x1a\nPRE_EXISTING_NEW"
            (media_dir / "pre.png").write_bytes(bytes_pre_new)

            b.con.execute("INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('t1','Peer',7,1767225600,1767225606)")
            rows = [
                ("c1", "t1", "Peer", "t1", "Peer", 0, 1767225600, 3, "image", "[图片]", "", "", "media/2026-01/a.png", "image", "m", ""),
                ("c2", "t1", "Peer", "t1", "Peer", 0, 1767225601, 3, "image", "[图片]", "", "", "media/2026-02/a.png", "image", "m", ""),
                ("c3", "t1", "Peer", "t1", "Peer", 0, 1767225602, 3, "image", "[图片]", "", "", "media/subA/Photo.PNG", "image", "m", ""),
                ("c4", "t1", "Peer", "t1", "Peer", 0, 1767225603, 3, "image", "[图片]", "", "", "media/subB/photo.png", "image", "m", ""),
                ("c5", "t1", "Peer", "t1", "Peer", 0, 1767225604, 3, "image", "[图片]", "", "", "media/foo.png", "image", "m", ""),
                ("c6", "t1", "Peer", "t1", "Peer", 0, 1767225605, 3, "image", "[图片]", "", "", "media/./foo.png", "image", "m", ""),
                ("c7", "t1", "Peer", "t1", "Peer", 0, 1767225606, 3, "image", "[图片]", "", "", "media/pre.png", "image", "m", ""),
            ]
            b.con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            b.con.commit()
            b.close()

            seg_dir = out_dir / "seg_collision"
            (seg_dir / "media").mkdir(parents=True)
            (seg_dir / "media" / "pre.png").write_bytes(bytes_pre_old)

            res = export_segment_markdown(str(archive_db), str(out_dir), str(seg_dir), copy_media=True)
            # 6 个不同物理文件（foo.png 重复引用只计 1 份）
            self.assertEqual(res["media"], 6)

            dst_media = seg_dir / "media"
            self.assertEqual((dst_media / "a.png").read_bytes(), bytes_a1)
            self.assertEqual((dst_media / "a_2.png").read_bytes(), bytes_a2)
            self.assertEqual((dst_media / "Photo.PNG").read_bytes(), bytes_p1)
            self.assertEqual((dst_media / "photo_2.png").read_bytes(), bytes_p2)
            self.assertEqual((dst_media / "foo.png").read_bytes(), bytes_foo)
            # 预存 pre.png 未被覆写，新文件自动重命名为 pre_2.png
            self.assertEqual((dst_media / "pre.png").read_bytes(), bytes_pre_old)
            self.assertEqual((dst_media / "pre_2.png").read_bytes(), bytes_pre_new)

            md = Path(res["md"]).read_text(encoding="utf-8")
            self.assertIn("![a.png](<media/a.png>)", md)
            self.assertIn("![a_2.png](<media/a_2.png>)", md)
            self.assertIn("![Photo.PNG](<media/Photo.PNG>)", md)
            self.assertIn("![photo_2.png](<media/photo_2.png>)", md)
            self.assertEqual(md.count("![foo.png](<media/foo.png>)"), 2)
            self.assertIn("![pre_2.png](<media/pre_2.png>)", md)


if __name__ == "__main__":
    unittest.main()
