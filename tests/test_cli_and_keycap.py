"""CLI、密钥捕获安全与短词检索离线回归测试。"""
from __future__ import annotations

import ast
import contextlib
import inspect
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from wxarchive import cli, keycap, paths
from wxarchive.archive import SCHEMA
from wxarchive.wecom import crypto as wecom_crypto
from wxarchive.wecom import keycap as wecom_keycap
from wxarchive.wecom.paths import WeComAccount


class SaveKeysSecurityTest(unittest.TestCase):
    """验证 save_keys() 的 0600 初始权限与原子替换行为。"""

    def test_save_keys_mode_0600_and_atomic_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            observed_tmp_modes: list[int] = []
            orig_replace = os.replace

            def spy_replace(src: str, dst: str) -> None:
                observed_tmp_modes.append(stat.S_IMODE(os.stat(src).st_mode))
                orig_replace(src, dst)

            with mock.patch("wxarchive.cli.os.replace", side_effect=spy_replace):
                cli.save_keys(tmpdir, {"wxid_test": {"db_key": "aa" * 32}})

            self.assertEqual(observed_tmp_modes, [0o600])
            target = Path(tmpdir) / "keys.json"
            self.assertTrue(target.is_file())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["wxid_test"]["db_key"], "aa" * 32)
            # 无残留临时文件
            self.assertEqual([p.name for p in Path(tmpdir).iterdir()], ["keys.json"])

    def test_save_keys_failure_preserves_existing_and_cleans_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cli.save_keys(tmpdir, {"wxid_old": {"db_key": "11" * 32}})
            with mock.patch("wxarchive.cli.os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    cli.save_keys(tmpdir, {"wxid_new": {"db_key": "22" * 32}})

            target = Path(tmpdir) / "keys.json"
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"wxid_old": {"db_key": "11" * 32}})
            self.assertEqual([p.name for p in Path(tmpdir).iterdir()], ["keys.json"])


class KeycapSecurityTest(unittest.TestCase):
    """验证个人微信与企微 keycap 临时目录清理、输出脱敏与架构拦截。"""

    def test_capture_rejects_non_arm64(self) -> None:
        acc = SimpleNamespace(message_db="/nonexistent/message_0.db")
        with mock.patch("wxarchive.keycap.platform.machine", return_value="x86_64"):
            with self.assertRaises(SystemExit) as ctx:
                keycap.capture(acc)
        self.assertIn("arm64", str(ctx.exception))

    def test_capture_masks_key_and_cleans_tmpdir_on_success(self) -> None:
        raw_key = bytes.fromhex("0123456789abcdef" * 4)
        full_hex = raw_key.hex()
        acc = SimpleNamespace(message_db="/fake/message_0.db")

        with tempfile.TemporaryDirectory() as parent_tmp:
            created_dirs: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wxcap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=parent_tmp)
                created_dirs.append(d)
                return d

            def fake_run(cmd, capture_output=True, text=True, timeout=None):
                # 验证 LLDB 脚本路径已做引号转义，且密钥文件可被解析
                import_arg = [x for x in cmd if isinstance(x, str) and x.startswith("command script import ")][0]
                script_file = created_dirs[0] + "/wxcap_lldb.py"
                self.assertIn("command script import ", import_arg)
                self.assertTrue(os.path.isfile(script_file))
                out_file = os.path.join(created_dirs[0], "keys.txt")
                Path(out_file).write_text(full_hex + "\n", encoding="utf-8")
                return subprocess.CompletedProcess(
                    cmd, 0,
                    stdout=f"WXCAP rounds=256000 len=32 key={full_hex[:8]}…\n",
                    stderr="",
                )

            buf = io.StringIO()
            with (
                mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"),
                mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"),
                mock.patch("wxarchive.keycap.sip_disabled", return_value=True),
                mock.patch("wxarchive.keycap.wechat_pid", return_value=12345),
                mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp),
                mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run),
                mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=256000),
                contextlib.redirect_stdout(buf),
            ):
                got = keycap.capture(acc, seconds=5, restart=False)

            self.assertEqual(got, raw_key)
            self.assertEqual(len(created_dirs), 1)
            self.assertFalse(os.path.exists(created_dirs[0]))
            out = buf.getvalue()
            self.assertIn(full_hex[:8] + "…", out)
            self.assertNotIn(full_hex, out)
            self.assertIn("hx[:8]", keycap._LLDB_SCRIPT)

    def test_capture_cleans_tmpdir_on_timeout(self) -> None:
        acc = SimpleNamespace(message_db="/fake/message_0.db")
        with tempfile.TemporaryDirectory() as parent_tmp:
            created_dirs: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wxcap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=parent_tmp)
                created_dirs.append(d)
                return d

            with (
                mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"),
                mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"),
                mock.patch("wxarchive.keycap.sip_disabled", return_value=True),
                mock.patch("wxarchive.keycap.wechat_pid", return_value=12345),
                mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp),
                mock.patch("wxarchive.keycap.subprocess.run",
                           side_effect=subprocess.TimeoutExpired(cmd="lldb", timeout=10)),
            ):
                with self.assertRaises(subprocess.TimeoutExpired):
                    keycap.capture(acc, seconds=5, restart=False)

            self.assertEqual(len(created_dirs), 1)
            self.assertFalse(os.path.exists(created_dirs[0]))

    def test_wecom_lldb_dump_script_unlimited_when_max_mb_non_positive(self) -> None:
        rendered = wecom_keycap._LLDB_DUMP_SCRIPT.format(outdir="/tmp/x", max_mb=0)
        self.assertIn("MAX_BYTES = 0 * 1024 * 1024", rendered)
        self.assertIn("while MAX_BYTES <= 0 or total < MAX_BYTES:", rendered)

    def test_lldb_scripts_handle_special_tempdir_paths(self) -> None:
        special_dir = '/tmp/wx "cap" \\path\\ {with braces} \'test\''
        out_path = os.path.join(special_dir, "keys.txt")

        rendered_wx = keycap._LLDB_SCRIPT.replace("{out}", repr(out_path))
        compile(rendered_wx, "<lldb>", "exec")
        wx_tree = ast.parse(rendered_wx)
        wx_out = None
        for node in wx_tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "OUT" for t in node.targets
            ):
                wx_out = ast.literal_eval(node.value)
        self.assertEqual(wx_out, out_path)

        rendered_wecom = wecom_keycap._LLDB_DUMP_SCRIPT.format(outdir=special_dir, max_mb=int(128))
        compile(rendered_wecom, "<lldb>", "exec")
        wecom_tree = ast.parse(rendered_wecom)
        wecom_outdir = None
        for node in wecom_tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "OUTDIR" for t in node.targets
            ):
                wecom_outdir = ast.literal_eval(node.value)
        self.assertEqual(wecom_outdir, special_dir)

    def test_wecom_c_scanner_offline_compile_and_scan(self) -> None:
        if shutil.which("clang") is None:
            self.skipTest("clang 不可用，跳过离线 C 扫描器测试")

        db_key = bytes.fromhex("0123456789abcdef1122334455667788")
        prof_key = bytes.fromhex("fedcba9876543210aabbccddeeff0011")

        with tempfile.TemporaryDirectory() as tmp:
            # 构造合法 4096B SQLite 首页明文
            plain_db = os.path.join(tmp, "plain.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            con.commit()
            con.close()
            plain_p1 = Path(plain_db).read_bytes()[: wecom_crypto.PAGE_SIZE]

            data_root = os.path.join(tmp, "WXWork", "Data", "1688850000000099")
            profile_dir = os.path.join(tmp, "Profiles", "B" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)

            acc = WeComAccount(
                vid="1688850000000099",
                container=tmp,
                data_root=data_root,
                profile_id="B" * 32,
                profile_dir=profile_dir,
            )
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(db_key, plain_p1, 1))
            Path(acc.profile_info_db).write_bytes(wecom_crypto.encrypt_page(prof_key, plain_p1, 1))

            # 合成内存切片：一个嵌入原始 16B 二进制 db_key，另一个嵌入 32B ASCII hex profile_key
            blob1 = os.path.join(tmp, "rw_0000.bin")
            blob2 = os.path.join(tmp, "rw_0001.bin")
            Path(blob1).write_bytes((b"\x00" * 512) + db_key + (b"\x5a" * 512))
            Path(blob2).write_bytes((b"\xaa" * 256) + prof_key.hex().encode("ascii") + (b"\xbb" * 256))

            work_tmp = os.path.join(tmp, "work")
            os.makedirs(work_tmp, exist_ok=True)
            found = wecom_keycap.scan_blobs_for_keys([acc], [blob1, blob2], work_tmp)
            self.assertEqual(
                found,
                {
                    acc.vid: {
                        "db_key": db_key.hex(),
                        "profile_key": prof_key.hex(),
                    }
                },
            )


class SearchCommandTest(unittest.TestCase):
    """验证 cmd_search 对空白、1~2 字、3+ 字、通配符字面量与多列检索的行为。"""

    def _build_db(self, tmpdir: str) -> str:
        adb = os.path.join(tmpdir, "archive.db")
        con = sqlite3.connect(adb)
        con.executescript(SCHEMA)
        rows = [
            ("u1", "t1", "群A", "s1", "张三", 0, 100, 1, "text", "合", "", ""),
            ("u2", "t2", "群B", "s2", "李四", 0, 200, 49, "quote", "收到", "", "王五：合同已签"),
            ("u3", "t3", "合同评审群", "s3", "赵六", 1, 300, 1, "text", "好的", "", ""),
            ("u4", "t4", "项目_组", "s4", "钱七", 0, 400, 1, "text", "进度 100% 完成", "", ""),
            ("u5", "t5", "法务", "s5", "周八", 0, 500, 1, "text", "采购合同已归档", "", ""),
        ]
        for uid, talker, tname, sender, sname, is_self, ts, ltype, kind, text, url, quoted in rows:
            con.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts, local_type, kind, text, url, quoted)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, talker, tname, sender, sname, is_self, ts, ltype, kind, text, url, quoted),
            )
            fts_text = text + ("\n" + quoted if quoted else "")
            con.execute("INSERT INTO msg_fts(text, talker_name, uid) VALUES (?,?,?)", (fts_text, tname, uid))
        con.commit()
        con.close()
        return adb

    def _run_search(self, tmpdir: str, keyword: str, limit: int = 30) -> str:
        buf = io.StringIO()
        args = SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None, keyword=keyword, limit=limit)
        with contextlib.redirect_stdout(buf):
            rc = cli.cmd_search(args)
        self.assertEqual(rc, 0)
        return buf.getvalue()

    def test_search_blank_short_long_and_wildcards(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            self._build_db(tmpdir)

            # 空白查询
            out_blank = self._run_search(tmpdir, "   ")
            self.assertIn("共 0 条", out_blank)

            # 1 字中文：命中 text / quoted / talker_name
            out_1 = self._run_search(tmpdir, "合")
            self.assertIn("共 4 条", out_1)
            self.assertIn("群A", out_1)
            self.assertIn("群B", out_1)
            self.assertIn("合同评审群", out_1)
            self.assertIn("法务", out_1)

            # 2 字中文：命中 quoted / talker_name / text，并输出缩进引用摘要
            out_2 = self._run_search(tmpdir, "合同")
            self.assertIn("共 3 条", out_2)
            self.assertNotIn("群A", out_2)
            self.assertIn("        ↳ 引用：王五：合同已签", out_2)

            # 通配符字面量 % 和 _ 不应匹配全部行
            out_pct = self._run_search(tmpdir, "%")
            self.assertIn("共 1 条", out_pct)
            self.assertIn("100%", out_pct)

            out_underscore = self._run_search(tmpdir, "_")
            self.assertIn("共 1 条", out_underscore)
            self.assertIn("项目_组", out_underscore)

            # 4 字中文走 FTS5，命中 quoted 时同样输出缩进引用摘要
            out_4 = self._run_search(tmpdir, "采购合同")
            self.assertIn("共 1 条", out_4)
            self.assertIn("采购合同已归档", out_4)

            out_4_quoted = self._run_search(tmpdir, "合同已签")
            self.assertIn("共 1 条", out_4_quoted)
            self.assertIn("群B", out_4_quoted)
            self.assertIn("        ↳ 引用：王五：合同已签", out_4_quoted)

    def test_search_fts_orders_by_ts_desc_and_quoted_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            adb = os.path.join(tmpdir, "archive.db")
            con = sqlite3.connect(adb)
            con.executescript(SCHEMA)
            # uid 字典序靠前但 ts 更早，uid 字典序靠后但 ts 更新；另有同秒记录与 text == quoted 记录
            rows = [
                ("Msg_0001:1", "t1", "早期会话", "s1", "甲", 0, 1000, 1, "text", "年度总结方案一", "", "", ""),
                ("Msg_0002:1", "t2", "中期会话", "s2", "乙", 0, 2000, 1, "text", "年度总结方案二", "", "", ""),
                ("Msg_zzzz:1", "t3", "最新会话A", "s3", "丙", 0, 3000, 49, "quote", "年度总结确认", "", "领导：请看\n年度总结附件", "media/a.pdf"),
                ("Msg_yyyy:2", "t4", "最新会话B", "s4", "丁", 0, 3000, 49, "quote", "年度总结纯引用", "", "年度总结纯引用", ""),
            ]
            for uid, talker, tname, sender, sname, is_self, ts, ltype, kind, text, url, quoted, mpath in rows:
                con.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                    " local_type, kind, text, url, quoted, media_path)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, talker, tname, sender, sname, is_self, ts, ltype, kind, text, url, quoted, mpath),
                )
                fts_text = text + ("\n" + quoted if quoted else "")
                con.execute("INSERT INTO msg_fts(text, talker_name, uid) VALUES (?,?,?)", (fts_text, tname, uid))
            con.commit()
            con.close()

            # 3+ 字 FTS5 检索 + --limit 2：必须严格按 ts DESC, rowid DESC 截取最新两条，而非按 uid 升序截断
            out = self._run_search(tmpdir, "年度总结", limit=2)
            self.assertIn("共 2 条", out)
            self.assertNotIn("早期会话", out)
            self.assertNotIn("中期会话", out)
            pos_b = out.index("最新会话B")
            pos_a = out.index("最新会话A")
            # 同秒（ts=3000）按 rowid DESC 排，最新会话B（rowid=4）在最新会话A（rowid=3）之前
            self.assertLess(pos_b, pos_a)
            # text == quoted 时不重复打印引用摘要；非重复 quoted 打印在 media_path 之前且换行替换为空格
            self.assertEqual(out.count("↳ 引用："), 1)
            pos_quote = out.index("        ↳ 引用：领导：请看 年度总结附件")
            pos_media = out.index("        → media/a.pdf")
            self.assertLess(pos_a, pos_quote)
            self.assertLess(pos_quote, pos_media)

    def test_search_fts_operational_error_falls_back_to_like(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            adb = self._build_db(tmpdir)
            con = sqlite3.connect(adb)
            con.execute("DROP TABLE msg_fts")
            con.commit()
            con.close()

            out = self._run_search(tmpdir, "合同已签")
            self.assertIn("共 1 条", out)
            self.assertIn("群B", out)


class CliRoutingAndArgsTest(unittest.TestCase):
    """验证 CLI 参数透传、doctor 检测、build_parser 与 _resolve_archive_base。"""

    def test_build_parser_no_private_name_parser_map(self) -> None:
        src = inspect.getsource(cli.build_parser)
        self.assertNotIn("_name_parser_map", src)
        parser = cli.build_parser()
        ns_key = parser.parse_args(["-p", "wecom", "key", "--max-dump-mb", "0"])
        self.assertEqual(ns_key.max_dump_mb, 0)
        ns_exp = parser.parse_args(["export", "--viewer-limit", "120"])
        self.assertEqual(ns_exp.viewer_limit, 120)
        ns_run = parser.parse_args(["run", "--no-restart", "--max-dump-mb", "512", "--viewer-limit", "50"])
        self.assertTrue(ns_run.no_restart)
        self.assertEqual(ns_run.max_dump_mb, 512)
        self.assertEqual(ns_run.viewer_limit, 50)

    def test_wx_run_passes_no_restart_and_viewer_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            acc = SimpleNamespace(wxid="wxid_1", message_db="/fake/msg.db", db_storage="/fake/db")
            mock_builder = mock.MagicMock()
            mock_builder.run.return_value = {"new": 1, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_builder.export_jsonl.return_value = 1
            mock_builder.export_markdown.return_value = 1

            with (
                mock.patch("wxarchive.cli.paths.pick_account", return_value=acc),
                mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=False),
                mock.patch("wxarchive.cli.keycap.capture", return_value=b"\x01" * 32) as m_cap,
                mock.patch("wxarchive.cli.sqlcipher.best_rounds", return_value=256000),
                mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])),
                mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None),
                mock.patch("wxarchive.cli.archive_mod.Builder", return_value=mock_builder),
                mock.patch("wxarchive.cli.viewer.build", return_value=os.path.join(tmpdir, "index.html")) as m_view,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = cli.main(["--workdir", tmpdir, "run", "--no-restart", "--viewer-limit", "42"])

            self.assertEqual(rc, 0)
            m_cap.assert_called_once_with(acc, seconds=45, restart=False)
            m_view.assert_called_once_with(os.path.join(tmpdir, "archive.db"), os.path.join(tmpdir, "index.html"), limit=42)

    def test_wecom_key_and_export_pass_max_dump_mb_and_viewer_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            acc = SimpleNamespace(vid="v1", message_db="/fake/m.db", profile_info_db=None)
            dec_dir = Path(tmpdir) / "v1" / "decrypted" / "data"
            dec_dir.mkdir(parents=True)
            (dec_dir / "message.db").write_bytes(b"")
            mock_builder = mock.MagicMock()
            mock_builder.run.return_value = {"new": 0, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_builder.export_jsonl.return_value = 0
            mock_builder.export_markdown.return_value = 0

            with (
                mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]),
                mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={"v1": {"db_key": "aa" * 16}}) as m_cap,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = cli.main(["-p", "wecom", "--workdir", tmpdir, "key", "--max-dump-mb", "0"])
            self.assertEqual(rc, 0)
            m_cap.assert_called_once_with([acc], max_mb=0)

            with (
                mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc),
                mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", return_value=mock_builder),
                mock.patch("wxarchive.cli.viewer.build", return_value=os.path.join(tmpdir, "v1", "index.html")) as m_view,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc2 = cli.main(["-p", "wecom", "--workdir", tmpdir, "export", "--viewer-limit", "77"])
            self.assertEqual(rc2, 0)
            m_view.assert_called_once_with(
                os.path.join(tmpdir, "v1", "archive.db"),
                os.path.join(tmpdir, "v1", "index.html"),
                limit=77,
            )

    def test_wx_doctor_checks_lldb_and_arch(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            args = SimpleNamespace(workdir=tmpdir, wxid=None)
            with (
                mock.patch("wxarchive.cli.paths.find_app", return_value=None),
                mock.patch("wxarchive.cli.platform.machine", return_value="x86_64"),
                mock.patch("wxarchive.cli.keycap.sip_status", return_value="System Integrity Protection status: enabled."),
                mock.patch("wxarchive.cli.keycap.sip_disabled", return_value=False),
                mock.patch("wxarchive.cli.shutil.which", return_value=None),
                mock.patch("wxarchive.cli.paths.find_accounts", return_value=[]),
                contextlib.redirect_stdout(buf),
            ):
                rc = cli._wx_doctor(args)
            self.assertEqual(rc, 1)
            out = buf.getvalue()
            self.assertIn("x86_64", out)
            self.assertIn("缺失", out)

    def test_wx_export_and_doctor_support_non_zero_first_shard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            work = base / "work"
            dec_msg = work / "decrypted" / "message"
            dec_msg.mkdir(parents=True)

            acc_root = base / "xwechat_files" / "wxid_shard2"
            acc_msg = acc_root / "db_storage" / "message"
            acc_msg.mkdir(parents=True)
            (acc_msg / "message_2.db").write_bytes(b"shard2")
            acc = paths.Account(root=str(acc_root), container=str(base), wxid="wxid_shard2")

            # 1) decrypted/message 为空目录时，_wx_export 仍拦截返回 1
            args_exp = SimpleNamespace(workdir=str(work), wxid=None, max_media_mb=50, viewer_limit=0)
            buf_empty = io.StringIO()
            with (
                mock.patch("wxarchive.cli.paths.pick_account", return_value=acc),
                contextlib.redirect_stdout(buf_empty),
            ):
                rc_empty = cli._wx_export(args_exp)
            self.assertEqual(rc_empty, 1)
            self.assertIn("还没有解密后的库", buf_empty.getvalue())

            # 2) decrypted/message 仅有 message_2.db（无 message_0.db）时，_wx_export 正常放行
            (dec_msg / "message_2.db").write_bytes(b"dec_shard2")
            mock_builder = mock.MagicMock()
            mock_builder.run.return_value = {"new": 2, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_builder.export_jsonl.return_value = 2
            mock_builder.export_markdown.return_value = 1
            with (
                mock.patch("wxarchive.cli.paths.pick_account", return_value=acc),
                mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None),
                mock.patch("wxarchive.cli.archive_mod.Builder", return_value=mock_builder),
                mock.patch("wxarchive.cli.viewer.build", return_value=str(work / "index.html")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc_ok = cli._wx_export(args_exp)
            self.assertEqual(rc_ok, 0)
            mock_builder.run.assert_called_once()

            # 3) _wx_doctor 对仅有 message_2.db 的账号展示分片数量，对无分片账号展示缺失
            acc_empty_root = base / "xwechat_files" / "wxid_empty"
            (acc_empty_root / "db_storage").mkdir(parents=True)
            acc_empty = paths.Account(root=str(acc_empty_root), container=str(base), wxid="wxid_empty")
            buf_doc = io.StringIO()
            args_doc = SimpleNamespace(workdir=str(work), wxid=None)
            with (
                mock.patch("wxarchive.cli.paths.find_app", return_value=None),
                mock.patch("wxarchive.cli.platform.machine", return_value="arm64"),
                mock.patch("wxarchive.cli.keycap.sip_status", return_value="disabled"),
                mock.patch("wxarchive.cli.keycap.sip_disabled", return_value=True),
                mock.patch("wxarchive.cli.shutil.which", return_value="/usr/bin/lldb"),
                mock.patch("wxarchive.cli.paths.find_accounts", return_value=[acc, acc_empty]),
                mock.patch("wxarchive.cli.paths.pick_account", return_value=acc),
                mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None),
                contextlib.redirect_stdout(buf_doc),
            ):
                rc_doc = cli._wx_doctor(args_doc)
            self.assertEqual(rc_doc, 0)
            out_doc = buf_doc.getvalue()
            self.assertIn("消息库     ok（1 个分片）", out_doc)
            self.assertIn("消息库     缺失", out_doc)

    def test_resolve_archive_base_avoids_double_vid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            vid_dir = os.path.join(tmpdir, "168885123456")
            os.makedirs(vid_dir)
            Path(os.path.join(vid_dir, "archive.db")).write_bytes(b"")

            # -w 指向 <vid> 目录且同时传 --vid <vid>：直接返回 vid_dir
            args_same = SimpleNamespace(platform="wecom", workdir=vid_dir, wxid="168885123456")
            self.assertEqual(cli._resolve_archive_base(args_same), os.path.abspath(vid_dir))

            # -w 指向 <vid> 目录且不传 --vid：直接返回 vid_dir
            args_none = SimpleNamespace(platform="wecom", workdir=vid_dir, wxid=None)
            self.assertEqual(cli._resolve_archive_base(args_none), os.path.abspath(vid_dir))

            # -w 指向根目录且传 --vid：走 pick_account 拼接
            args_root = SimpleNamespace(platform="wecom", workdir=tmpdir, wxid="168885123456")
            with mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=SimpleNamespace(vid="168885123456")):
                self.assertEqual(cli._resolve_archive_base(args_root), os.path.abspath(vid_dir))


if __name__ == "__main__":
    unittest.main()
