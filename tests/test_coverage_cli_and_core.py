"""低覆盖模块与局部盲区函数纯离线单测补强（Issue #57）。"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
import runpy
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from Crypto.Cipher import AES

from wxarchive import cli, keycap, paths, sqlcipher, viewer
from wxarchive.archive import SCHEMA
from wxarchive.wecom import crypto as wecom_crypto
from wxarchive.wecom import keycap as wecom_keycap
from wxarchive.wecom.paths import WeComAccount


def _make_plain_sqlite_bytes(path: str, page_size: int = 4096, reserve: int = 0) -> bytes:
    con = sqlite3.connect(path)
    con.execute(f"PRAGMA page_size={page_size}")
    con.execute("PRAGMA user_version=1")
    con.commit()
    con.close()
    if reserve:
        raw = bytearray(Path(path).read_bytes())
        raw[20] = reserve
        raw[105:107] = (page_size - reserve).to_bytes(2, "big")
        Path(path).write_bytes(bytes(raw))
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
    con.execute("INSERT INTO t(body) VALUES ('hello')")
    con.commit()
    con.close()
    return Path(path).read_bytes()


def _encrypt_sqlcipher_db(plain: bytes, raw_key: bytes, rounds: int = 4000) -> bytes:
    salt = b"\x11" * sqlcipher.SALT
    enc_key = sqlcipher._derive(raw_key, salt, rounds)
    mac_key = sqlcipher._derive_mac_key(enc_key, salt)
    out = bytearray()
    npages = len(plain) // sqlcipher.PAGE
    for idx in range(npages):
        page_no = idx + 1
        page = plain[idx * sqlcipher.PAGE : (idx + 1) * sqlcipher.PAGE]
        iv = hashlib.sha256(b"cov-iv-%d" % page_no).digest()[: sqlcipher.IV]
        aes = AES.new(enc_key, AES.MODE_CBC, iv)
        if page_no == 1:
            ct = aes.encrypt(page[sqlcipher.SALT : sqlcipher.PAGE - sqlcipher.RES])
            payload_and_iv = ct + iv
            prefix = salt
        else:
            ct = aes.encrypt(page[: sqlcipher.PAGE - sqlcipher.RES])
            payload_and_iv = ct + iv
            prefix = b""
        mac = hmac.new(
            mac_key,
            payload_and_iv + page_no.to_bytes(4, "little"),
            hashlib.sha512,
        ).digest()
        out.extend(prefix + payload_and_iv + mac)
    return bytes(out)


def _create_archive_db(adb: Path, msg_count: int = 2) -> None:
    con = sqlite3.connect(str(adb))
    con.executescript(SCHEMA)
    con.execute(
        "INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES (?,?,?,?,?)",
        ("t1", "测试群", msg_count, 1700000000, 1700000000 + msg_count * 60),
    )
    for i in range(msg_count):
        uid = f"u{i}"
        con.execute(
            "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
            " local_type, kind, text, url, quoted, media_path)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, "t1", "测试群", "s1", "张三", i % 2, 1700000000 + i * 60, 1, "text", f"消息{i}", "", "", ""),
        )
        con.execute("INSERT INTO msg_fts(text, talker_name, uid) VALUES (?,?,?)", (f"消息{i}", "测试群", uid))
    con.commit()
    con.close()


class MainEntrypointTest(unittest.TestCase):
    """覆盖 wxarchive/__main__.py 退出码透传。"""

    def test_module_main_exits_with_cli_return_code(self) -> None:
        for rc in (0, 2):
            with self.subTest(rc=rc):
                with mock.patch("wxarchive.cli.main", return_value=rc) as m_main:
                    with self.assertRaises(SystemExit) as ctx:
                        runpy.run_module("wxarchive", run_name="__main__")
                self.assertEqual(ctx.exception.code, rc)
                m_main.assert_called_once_with()


class CliCoverageTest(unittest.TestCase):
    """覆盖 wxarchive/cli.py 未覆盖的子命令、路由与回退分支。"""

    def test_wx_key_success_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            acc = SimpleNamespace(wxid="wxid_k1", message_db="/fake/message_0.db")
            args = SimpleNamespace(workdir=tmp, wxid=None, seconds=10, no_restart=False)

            buf_fail = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.capture", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_fail))
                rc_fail = cli._wx_key(args)
            self.assertEqual(rc_fail, 1)
            self.assertIn("没抓到可用的密钥", buf_fail.getvalue())

            raw_key = b"\x2a" * 32
            buf_ok = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.capture", return_value=raw_key))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.best_rounds", return_value=64000))
                stack.enter_context(contextlib.redirect_stdout(buf_ok))
                rc_ok = cli._wx_key(args)
            self.assertEqual(rc_ok, 0)
            saved = cli.load_keys(tmp)
            self.assertEqual(saved["wxid_k1"]["db_key"], raw_key.hex())
            self.assertEqual(saved["wxid_k1"]["kdf_rounds"], 64000)

    def test_wx_decrypt_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            acc = SimpleNamespace(wxid="wxid_d1", message_db="/fake/m.db", db_storage="/fake/db")
            args = SimpleNamespace(workdir=tmp, wxid=None)

            # 1) 无密钥
            buf1 = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(contextlib.redirect_stdout(buf1))
                self.assertEqual(cli._wx_decrypt(args), 1)
            self.assertIn("还没有可用密钥", buf1.getvalue())

            # 2) 密钥失效
            cli.save_keys(tmp, {"wxid_d1": {"db_key": "ab" * 32, "kdf_rounds": 256000}})
            buf2 = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=False))
                stack.enter_context(contextlib.redirect_stdout(buf2))
                self.assertEqual(cli._wx_decrypt(args), 1)
            self.assertIn("失效", buf2.getvalue())

            # 3) 成功与失败
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(2, [])))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_decrypt(args), 0)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(0, [("a.db", "err")])))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_decrypt(args), 1)

    def test_wx_run_no_capture_and_capture_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            acc = SimpleNamespace(wxid="wxid_r1", message_db="/fake/m.db", db_storage="/fake/db")
            args_nc = SimpleNamespace(
                workdir=tmp, wxid=None, no_capture=True, no_restart=False,
                seconds=10, max_media_mb=50, viewer_limit=0,
            )
            buf = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(contextlib.redirect_stdout(buf))
                self.assertEqual(cli._wx_run(args_nc), 1)
            self.assertIn("--no-capture", buf.getvalue())

            args_cap = SimpleNamespace(
                workdir=tmp, wxid=None, no_capture=False, no_restart=False,
                seconds=10, max_media_mb=50, viewer_limit=0,
            )
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.capture", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_run(args_cap), 1)

    def test_print_archive_summary_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1) 不存在
            buf0 = io.StringIO()
            with contextlib.redirect_stdout(buf0):
                cli._print_archive_summary(str(base / "missing.db"))
            self.assertIn("还没有归档", buf0.getvalue())

            # 2) 目录
            d = base / "dir_db"
            d.mkdir()
            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1):
                cli._print_archive_summary(str(d))
            self.assertIn("是目录而非文件", buf1.getvalue())

            # 3) 软链接
            real = base / "real.db"
            _create_archive_db(real, msg_count=2)
            sym = base / "sym.db"
            os.symlink(real, sym)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                cli._print_archive_summary(str(sym))
            self.assertIn("软链接", buf2.getvalue())

            # 4) 正常归档库
            buf3 = io.StringIO()
            with contextlib.redirect_stdout(buf3):
                cli._print_archive_summary(str(real))
            self.assertIn("2 / 1", buf3.getvalue())
            self.assertIn("text", buf3.getvalue())

    def test_wecom_doctor_no_accounts_and_multi_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(workdir=tmp, wxid=None)

            # 无账号
            buf_none = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.wecom_pid", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="enabled"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[]))
                stack.enter_context(contextlib.redirect_stdout(buf_none))
                self.assertEqual(cli._wecom_doctor(args), 1)
            self.assertIn("未找到企业微信", buf_none.getvalue())

            # 多账号：在线 WAL、主库+Profile 有效 / 已失效 / 未抓取、归档库正常 / 损坏 / 未归档
            a1 = mock.MagicMock()
            a1.vid = "1688850000000001"
            a1.message_db = "/f/1/m.db"
            a1.profile_info_db = "/f/1/Info.db"
            a1.profile_id = "P" * 32
            a1.has_active_wal.return_value = True
            a1.latest_mtime.return_value = 1700000000.0
            a1.conv_name_hints.return_value = {"c1": "群1"}
            a1.msg_storage_size.return_value = 2_000_000

            a2 = mock.MagicMock()
            a2.vid = "1688850000000002"
            a2.message_db = "/f/2/m.db"
            a2.profile_info_db = ""
            a2.profile_id = ""
            a2.has_active_wal.return_value = False
            a2.latest_mtime.return_value = 0.0
            a2.conv_name_hints.return_value = {}
            a2.msg_storage_size.return_value = 100_000

            a3 = mock.MagicMock()
            a3.vid = "1688850000000003"
            a3.message_db = "/f/3/m.db"
            a3.profile_info_db = ""
            a3.profile_id = ""
            a3.has_active_wal.return_value = False
            a3.latest_mtime.return_value = 0.0
            a3.conv_name_hints.return_value = {}
            a3.msg_storage_size.return_value = 0

            os.makedirs(os.path.join(tmp, a1.vid), exist_ok=True)
            _create_archive_db(Path(tmp) / a1.vid / "archive.db", msg_count=3)
            os.makedirs(os.path.join(tmp, a2.vid), exist_ok=True)
            (Path(tmp) / a2.vid / "archive.db").write_bytes(b"corrupt")

            cli.save_keys(tmp, {
                a1.vid: {"db_key": "11" * 16, "profile_key": "22" * 16},
                a2.vid: {"db_key": "33" * 16},
            })

            def fake_match(dbp, cands):
                if dbp in (a1.message_db, a1.profile_info_db) and cands:
                    return b"\x11" * 16
                return None

            buf_ok = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_app", return_value="/Applications/企业微信.app"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.app_version", return_value="5.0.16"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.wecom_pid", return_value=4321))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="disabled"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[a1, a2, a3]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=a1))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.match_key_for_db", side_effect=fake_match))
                stack.enter_context(contextlib.redirect_stdout(buf_ok))
                self.assertEqual(cli._wecom_doctor(args), 0)
            out = buf_ok.getvalue()
            self.assertIn("主库有效 + Profile库有效", out)
            self.assertIn("[当前在线 WAL]", out)
            self.assertIn("3 条消息 / 1 个会话", out)
            self.assertIn("已失效", out)
            self.assertIn("库无法读取", out)
            self.assertIn("未抓取", out)
            self.assertIn("未归档", out)

    def test_wecom_key_select_decrypt_export_and_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            acc1 = SimpleNamespace(vid="v1", message_db="/f/1/m.db", profile_info_db=None)
            acc2 = SimpleNamespace(vid="v2", message_db="/f/2/m.db", profile_info_db=None)

            # _wecom_key: 无账号 / 抓取失败 / 成功但 --vid 不在 keys 中告警
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[]))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wecom_key(SimpleNamespace(workdir=tmp, wxid=None, max_dump_mb=16)), 1)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={}))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wecom_key(SimpleNamespace(workdir=tmp, wxid=None, max_dump_mb=16)), 1)

            buf_kw = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1, acc2]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={"v1": {"db_key": "aa" * 16}}))
                stack.enter_context(contextlib.redirect_stdout(buf_kw))
                self.assertEqual(cli._wecom_key(SimpleNamespace(workdir=tmp, wxid="v2", max_dump_mb=16)), 0)
            self.assertIn("不在企微进程内存中", buf_kw.getvalue())

            # _wecom_select_targets --all：无已解锁报错，有已解锁返回列表
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1, acc2]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=False))
                with self.assertRaises(SystemExit):
                    cli._wecom_select_targets(SimpleNamespace(all=True, wxid=None), tmp, {})

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1, acc2]))
                stack.enter_context(mock.patch(
                    "wxarchive.cli.wecom_crypto.account_has_valid_key",
                    side_effect=lambda a, rec: a.vid == "v1",
                ))
                got = cli._wecom_select_targets(SimpleNamespace(all=True, wxid=None), tmp, {"v1": {"db_key": "aa" * 16}})
            self.assertEqual(got, [acc1])

            # _wecom_decrypt：跳过无有效密钥、成功解密
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli._wecom_select_targets", return_value=[acc1, acc2]))
                stack.enter_context(mock.patch(
                    "wxarchive.cli.wecom_crypto.account_has_valid_key",
                    side_effect=lambda a, rec: a.vid == "v1",
                ))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [])))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wecom_decrypt(SimpleNamespace(workdir=tmp, wxid=None, all=True)), 0)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli._wecom_select_targets", return_value=[acc2]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=False))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wecom_decrypt(SimpleNamespace(workdir=tmp, wxid="v2", all=False)), 1)

            # _wecom_export --all：先空目录返回 1，再构造解密库返回 0
            empty_root = os.path.join(tmp, "exp_empty")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1]))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(
                    cli._wecom_export(SimpleNamespace(workdir=empty_root, wxid=None, all=True, max_media_mb=50, viewer_limit=0)),
                    1,
                )

            dec_root = os.path.join(tmp, "exp_ok")
            (Path(dec_root) / "v1" / "decrypted" / "data").mkdir(parents=True)
            (Path(dec_root) / "v1" / "decrypted" / "data" / "message.db").write_bytes(b"")
            (Path(dec_root) / "v2" / "decrypted").mkdir(parents=True)  # 缺少消息库
            mock_b = mock.MagicMock()
            mock_b.__enter__.return_value = mock_b
            mock_b.run.return_value = {"new": 1, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_b.export_jsonl.return_value = 1
            mock_b.export_markdown.return_value = 1
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1, acc2]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", return_value=mock_b))
                stack.enter_context(mock.patch("wxarchive.cli.viewer.build", return_value=os.path.join(dec_root, "v1", "index.html")))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                # v2 缺消息库导致整体 rc == 1，但 v1 正常执行
                rc_exp = cli._wecom_export(SimpleNamespace(workdir=dec_root, wxid=None, all=True, max_media_mb=50, viewer_limit=0))
            self.assertEqual(rc_exp, 1)
            mock_b.run.assert_called_once()

            # _wecom_run：无账号 / --all --no-capture 无解锁 / 首次 capture_all 合并并跳过解密失败账号
            run_root = os.path.join(tmp, "run_root")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[]))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(
                    cli._wecom_run(SimpleNamespace(
                        workdir=run_root, wxid=None, all=True, no_capture=True, max_dump_mb=16, max_media_mb=50, viewer_limit=0,
                    )),
                    1,
                )

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=False))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(
                    cli._wecom_run(SimpleNamespace(
                        workdir=run_root, wxid=None, all=True, no_capture=True, max_dump_mb=16, max_media_mb=50, viewer_limit=0,
                    )),
                    1,
                )

            # 首次 capture_all 合并密钥，acc1 解密失败跳过，acc2 成功导出
            def fake_valid(a, rec):
                return bool(rec and rec.get("db_key"))

            def fake_dec(a, out_dir, rec):
                if a.vid == "v1":
                    return 0, [("data/message.db", "badkey")]
                os.makedirs(os.path.join(out_dir, "data"), exist_ok=True)
                Path(out_dir, "data", "message.db").write_bytes(b"")
                return 1, []

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc1, acc2]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", side_effect=fake_valid))
                stack.enter_context(mock.patch(
                    "wxarchive.cli.wecom_keycap.capture_all",
                    return_value={"v1": {"db_key": "11" * 16}, "v2": {"db_key": "22" * 16}},
                ))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", side_effect=fake_dec))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", return_value=mock_b))
                stack.enter_context(mock.patch("wxarchive.cli.viewer.build", return_value=os.path.join(run_root, "v2", "index.html")))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc_run = cli._wecom_run(SimpleNamespace(
                    workdir=run_root, wxid=None, all=True, no_capture=False, max_dump_mb=16, max_media_mb=50, viewer_limit=0,
                ))
            self.assertEqual(rc_run, 0)

    def test_routing_dispatch_resolve_archive_base_and_edge_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # cmd_doctor / cmd_decrypt / cmd_key / cmd_export / cmd_run 路由分发
            ns_wx = SimpleNamespace(platform="wechat")
            ns_wc = SimpleNamespace(platform="wecom")
            for cmd_fn, wx_name, wc_name in (
                (cli.cmd_doctor, "_wx_doctor", "_wecom_doctor"),
                (cli.cmd_key, "_wx_key", "_wecom_key"),
                (cli.cmd_decrypt, "_wx_decrypt", "_wecom_decrypt"),
                (cli.cmd_export, "_wx_export", "_wecom_export"),
                (cli.cmd_run, "_wx_run", "_wecom_run"),
            ):
                with mock.patch(f"wxarchive.cli.{wx_name}", return_value=11) as m_wx:
                    self.assertEqual(cmd_fn(ns_wx), 11)
                    m_wx.assert_called_once_with(ns_wx)
                with mock.patch(f"wxarchive.cli.{wc_name}", return_value=22) as m_wc:
                    self.assertEqual(cmd_fn(ns_wc), 22)
                    m_wc.assert_called_once_with(ns_wc)

            # _resolve_archive_base 多账号按消息数择优 + 损坏库按 0 计 + 无库时回退 pick_account
            root = Path(tmp) / "wc_multi"
            (root / "v_small").mkdir(parents=True)
            _create_archive_db(root / "v_small" / "archive.db", msg_count=1)
            (root / "v_big").mkdir(parents=True)
            _create_archive_db(root / "v_big" / "archive.db", msg_count=5)
            (root / "v_corrupt").mkdir(parents=True)
            (root / "v_corrupt" / "archive.db").write_bytes(b"corrupt")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                chosen = cli._resolve_archive_base(SimpleNamespace(platform="wecom", workdir=str(root), wxid=None))
            self.assertEqual(chosen, os.path.abspath(str(root / "v_big")))
            self.assertIn("v_big", buf.getvalue())

            empty_wc = Path(tmp) / "wc_empty"
            empty_wc.mkdir()
            with mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=SimpleNamespace(vid="v_fb")) as m_pick:
                fb = cli._resolve_archive_base(SimpleNamespace(platform="wecom", workdir=str(empty_wc), wxid=None))
            self.assertEqual(fb, os.path.abspath(str(empty_wc / "v_fb")))
            m_pick.assert_called_once()

            # cmd_list / cmd_search / cmd_md 缺失 archive.db 与目录型 archive.db 与 NUL 参数
            missing_dir = str(Path(tmp) / "no_db")
            os.makedirs(missing_dir)
            for fn, ns in (
                (cli.cmd_list, SimpleNamespace(platform="wechat", workdir=missing_dir, wxid=None)),
                (cli.cmd_search, SimpleNamespace(platform="wechat", workdir=missing_dir, wxid=None, keyword="abc", limit=5)),
                (cli.cmd_md, SimpleNamespace(
                    platform="wechat", workdir=missing_dir, wxid=None, talker=None,
                    date_from=None, date_to=None, keyword=None, out=None, no_copy_media=False,
                )),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(fn(ns), 1)

            dir_db = Path(tmp) / "dir_adb"
            (dir_db / "archive.db").mkdir(parents=True)
            for fn, ns in (
                (cli.cmd_list, SimpleNamespace(platform="wechat", workdir=str(dir_db), wxid=None)),
                (cli.cmd_search, SimpleNamespace(platform="wechat", workdir=str(dir_db), wxid=None, keyword="abc", limit=5)),
                (cli.cmd_md, SimpleNamespace(
                    platform="wechat", workdir=str(dir_db), wxid=None, talker=None,
                    date_from=None, date_to=None, keyword=None, out=None, no_copy_media=False,
                )),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(fn(ns), 1)

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli.cmd_md(SimpleNamespace(
                        platform="wechat", workdir=missing_dir, wxid=None, talker="a\x00b",
                        date_from=None, date_to=None, keyword=None, out=None, no_copy_media=False,
                    )),
                    1,
                )
                self.assertEqual(
                    cli.cmd_md(SimpleNamespace(
                        platform="wechat", workdir=missing_dir, wxid=None, talker=None,
                        date_from=None, date_to=None, keyword="k\x00v", out=None, no_copy_media=False,
                    )),
                    1,
                )

            # _positive_int / _non_negative_int 非整数输入
            with self.assertRaises(cli.argparse.ArgumentTypeError):
                cli._positive_int("abc")
            with self.assertRaises(cli.argparse.ArgumentTypeError):
                cli._non_negative_int("xyz")


class KeycapCoverageTest(unittest.TestCase):
    """覆盖 wxarchive/keycap.py 与 wxarchive/wecom/keycap.py 低覆盖分支。"""

    def test_wx_keycap_helpers_and_capture_branches(self) -> None:
        # sip_status
        with mock.patch("wxarchive.keycap.subprocess.run", return_value=subprocess.CompletedProcess(["csrutil"], 0, stdout="System Integrity Protection status: disabled.\n", stderr="")):
            self.assertIn("disabled", keycap.sip_status())
        with mock.patch("wxarchive.keycap.subprocess.run", return_value=subprocess.CompletedProcess(["csrutil"], 0, stdout="  ", stderr="")):
            self.assertEqual(keycap.sip_status(), "unknown")
        with mock.patch("wxarchive.keycap.subprocess.run", side_effect=OSError("no csrutil")):
            self.assertEqual(keycap.sip_status(), "unknown")

        # wechat_pid 多模式回退与空结果
        calls = {"n": 0}
        def fake_pgrep(cmd, capture_output=True, text=True, env=None, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("fail")
            if calls["n"] == 2:
                return subprocess.CompletedProcess(cmd, 0, stdout="notpid\n54321\n", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        with mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_pgrep):
            self.assertEqual(keycap.wechat_pid(), 54321)
        with mock.patch("wxarchive.keycap.subprocess.run", return_value=subprocess.CompletedProcess(["pgrep"], 1, stdout="", stderr="")):
            self.assertIsNone(keycap.wechat_pid())

        # _pid_alive
        with mock.patch("wxarchive.keycap.os.kill", return_value=None):
            self.assertTrue(keycap._pid_alive(123))
        with mock.patch("wxarchive.keycap.os.kill", side_effect=ProcessLookupError):
            self.assertFalse(keycap._pid_alive(123))
        with mock.patch("wxarchive.keycap.os.kill", side_effect=PermissionError):
            self.assertTrue(keycap._pid_alive(123))
        with mock.patch("wxarchive.keycap.os.kill", side_effect=OSError("other")):
            self.assertFalse(keycap._pid_alive(123))

        # _quit_wechat: osascript 成功且立即退出
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", return_value=subprocess.CompletedProcess(["osascript"], 0, "", "")))
            stack.enter_context(mock.patch("wxarchive.keycap._pid_alive", return_value=False))
            keycap._quit_wechat(111)

        # _launch_wechat: find_app() 优先、跳过 old_pid，超时返 None
        pid_seq = iter([100, 200])
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.paths.find_app", return_value="/Applications/WeChat.app"))
            stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=[OSError("err"), subprocess.CompletedProcess(["open"], 0, "", "")]))
            stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", side_effect=lambda: next(pid_seq)))
            stack.enter_context(mock.patch("wxarchive.keycap.time.sleep"))
            self.assertEqual(keycap._launch_wechat(old_pid=100), 200)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.paths.find_app", return_value=None))
            stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", return_value=subprocess.CompletedProcess(["open"], 0, "", "")))
            stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=None))
            stack.enter_context(mock.patch("wxarchive.keycap.time.sleep"))
            self.assertIsNone(keycap._launch_wechat())

        # _parse_keys 不存在路径
        self.assertEqual(keycap._parse_keys("/nonexistent/wxcap_keys.txt"), [])

        # capture: 缺 lldb / 未运行 / restart=True 启动失败 / 64B ASCII hex 命中 / 全不匹配返 None
        acc = SimpleNamespace(message_db="/fake/m.db")
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
            stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value=None))
            with self.assertRaises(SystemExit):
                keycap.capture(acc)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
            stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
            stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
            stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=None))
            with self.assertRaises(SystemExit):
                keycap.capture(acc, restart=False)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
            stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
            stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
            stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=777))
            stack.enter_context(mock.patch("wxarchive.keycap._quit_wechat"))
            stack.enter_context(mock.patch("wxarchive.keycap._launch_wechat", return_value=None))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaises(SystemExit):
                keycap.capture(acc, restart=True)

        # restart=True 成功 + 64B ASCII hex 密钥候选
        raw_key = bytes.fromhex("0123456789abcdef" * 4)
        ascii_hex_bytes_hex = raw_key.hex().encode("ascii").hex()  # 128 hex chars -> 64 bytes ASCII hex
        with tempfile.TemporaryDirectory() as parent_tmp:
            created: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wxcap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=parent_tmp)
                created.append(d)
                return d

            def fake_lldb_64b(cmd, capture_output=True, text=True, timeout=None):
                Path(created[-1], "keys.txt").write_text(ascii_hex_bytes_hex + "\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="lldb warning\n")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=777))
                stack.enter_context(mock.patch("wxarchive.keycap._quit_wechat"))
                stack.enter_context(mock.patch("wxarchive.keycap._launch_wechat", return_value=888))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_lldb_64b))
                stack.enter_context(mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=256000))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                got = keycap.capture(acc, seconds=5, restart=True)
            self.assertEqual(got, raw_key)

            # 候选全不匹配返 None
            buf_miss = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=888))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_lldb_64b))
                stack.enter_context(mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_miss))
                got_none = keycap.capture(acc, seconds=5, restart=False)
            self.assertIsNone(got_none)
            self.assertIn("都不匹配", buf_miss.getvalue())

    def test_wecom_keycap_helpers_and_capture_all_branches(self) -> None:
        # wecom_pid 异常与空结果
        with mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=OSError("fail")):
            self.assertIsNone(wecom_keycap.wecom_pid())

        with tempfile.TemporaryDirectory() as tmp:
            # compile_scanner: 缺 clang / symlink / 超时 / 编译失败
            with mock.patch("wxarchive.wecom.keycap.shutil.which", return_value=None):
                with self.assertRaises(SystemExit):
                    wecom_keycap.compile_scanner(os.path.join(tmp, "scan"))

            sym_bin = os.path.join(tmp, "sym_scan")
            os.symlink(os.path.join(tmp, "target"), sym_bin)
            with mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/clang"):
                with self.assertRaises(SystemExit):
                    wecom_keycap.compile_scanner(sym_bin)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/clang"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=subprocess.TimeoutExpired("clang", 60)))
                with self.assertRaises(SystemExit):
                    wecom_keycap.compile_scanner(os.path.join(tmp, "scan_to"))

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/clang"))
                stack.enter_context(mock.patch(
                    "wxarchive.wecom.keycap.subprocess.run",
                    return_value=subprocess.CompletedProcess(["clang"], 1, stdout="", stderr="compile error"),
                ))
                with self.assertRaises(SystemExit):
                    wecom_keycap.compile_scanner(os.path.join(tmp, "scan_err"))

            # build_scan_targets: 跳过缺失 / 无特征 / 不可读
            plain_p1 = _make_plain_sqlite_bytes(os.path.join(tmp, "plain.db"))[: wecom_crypto.PAGE_SIZE]
            shared_key = bytes.fromhex("aabbccddeeff00112233445566778899")
            data_root = os.path.join(tmp, "WXWork", "Data", "1688850000000011")
            prof_dir = os.path.join(tmp, "Profiles", "C" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(prof_dir, "Messages1"), exist_ok=True)
            acc = WeComAccount(
                vid="1688850000000011", container=tmp, data_root=data_root,
                profile_id="C" * 32, profile_dir=prof_dir,
            )
            # 无特征文件
            Path(acc.message_db).write_bytes(b"\x00" * wecom_crypto.PAGE_SIZE)
            targets0, _ = wecom_keycap.build_scan_targets([acc])
            self.assertEqual(targets0, [])

            # 写入同 key 加密的双库，测试 scan_blobs_for_keys 空切片与交叉补验双库同 key
            enc_p1 = wecom_crypto.encrypt_page(shared_key, plain_p1, 1)
            Path(acc.message_db).write_bytes(enc_p1)
            Path(acc.profile_info_db).write_bytes(enc_p1)
            self.assertEqual(wecom_keycap.scan_blobs_for_keys([acc], [], tmp), {})
            with self.assertRaises(ValueError):
                wecom_keycap.scan_blobs_for_keys([acc], ["/tmp/bad\n.bin"], tmp)

            blob = os.path.join(tmp, "rw_0000.bin")
            Path(blob).write_bytes(b"\x00" * 64)
            # 仅输出 db 命中，应自动交叉补验出 profile_key
            fake_hit = subprocess.CompletedProcess(
                ["scanner"], 0, stdout=f"HIT\t{acc.vid}:db\t{shared_key.hex()}\n", stderr="",
            )
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/scan"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_hit))
                found = wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp)
            self.assertEqual(found, {acc.vid: {"db_key": shared_key.hex(), "profile_key": shared_key.hex()}})

            # 扫描超时返 {}
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/scan"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=subprocess.TimeoutExpired("scan", 600)))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp), {})

            # capture_all: 缺 lldb / SIP 未关 / 未运行 / 无账号 / 无切片 / 成功导出+扫描
            with mock.patch("wxarchive.wecom.keycap.shutil.which", return_value=None):
                with self.assertRaises(SystemExit):
                    wecom_keycap.capture_all(accounts=[acc])

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=False))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(wecom_keycap.capture_all(accounts=[acc]), {})

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=None))
                with self.assertRaises(SystemExit):
                    wecom_keycap.capture_all(accounts=[acc])

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=999))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.paths.find_accounts", return_value=[]))
                with self.assertRaises(SystemExit):
                    wecom_keycap.capture_all(accounts=[])

            # 无切片返回 {}
            orig_mkdtemp = tempfile.mkdtemp
            created_dirs: list[str] = []

            def fake_wc_mkdtemp(prefix: str = "wecom-cap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=tmp)
                created_dirs.append(d)
                return d

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=999))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", side_effect=fake_wc_mkdtemp))
                stack.enter_context(mock.patch(
                    "wxarchive.wecom.keycap.subprocess.run",
                    return_value=subprocess.CompletedProcess(["lldb"], 1, stdout="WECOM_DUMP_DONE regions=0 mb=0.0\n", stderr="error: attach failed\n"),
                ))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(wecom_keycap.capture_all(accounts=[acc], max_mb=16), {})

            # 成功导出切片 + scan_blobs_for_keys 返回结果
            def fake_lldb_dump(cmd, capture_output=True, text=True, timeout=None):
                reg_dir = os.path.join(created_dirs[-1], "regions")
                Path(reg_dir, "rw_0000_1000.bin").write_bytes(b"\x00" * 64)
                return subprocess.CompletedProcess(cmd, 0, stdout="WECOM_DUMP_DONE regions=1 mb=0.0\n", stderr="")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=999))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", side_effect=fake_wc_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=fake_lldb_dump))
                stack.enter_context(mock.patch(
                    "wxarchive.wecom.keycap.scan_blobs_for_keys",
                    return_value={acc.vid: {"db_key": shared_key.hex()}},
                ))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                res = wecom_keycap.capture_all(accounts=[acc], max_mb=16)
            self.assertEqual(res, {acc.vid: {"db_key": shared_key.hex()}})


class CoreBlindSpotsCoverageTest(unittest.TestCase):
    """覆盖 sqlcipher、wecom/crypto、paths、viewer 中的局部低覆盖与 0% 盲区函数。"""

    def test_sqlcipher_decrypt_storage_looks_like_sqlite_and_clone_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            plain_path = base / "plain_src.db"
            plain_reserved = _make_plain_sqlite_bytes(str(plain_path), reserve=sqlcipher.RES)
            plain_normal = _make_plain_sqlite_bytes(str(base / "plain_normal.db"), reserve=0)

            # looks_like_sqlite
            self.assertTrue(sqlcipher.looks_like_sqlite(str(base / "plain_normal.db")))
            non_sql = base / "not_sql.bin"
            non_sql.write_bytes(b"NOT_SQLITE_DATA")
            self.assertFalse(sqlcipher.looks_like_sqlite(str(non_sql)))
            self.assertFalse(sqlcipher.looks_like_sqlite(str(base / "missing.db")))

            # _clone_or_copy_temp 流式拷贝回退
            with mock.patch("wxarchive.sqlcipher._CLONEFILE_FUNC", None):
                copied = sqlcipher._clone_or_copy_temp(str(non_sql), str(base), ".fallback.")
            try:
                self.assertEqual(Path(copied).read_bytes(), b"NOT_SQLITE_DATA")
                self.assertEqual(stat.S_IMODE(os.stat(copied).st_mode), 0o600)
            finally:
                os.unlink(copied)

            # decrypt_storage 完整目录遍历
            storage = base / "db_storage"
            (storage / "message").mkdir(parents=True)
            (storage / "misc").mkdir(parents=True)
            raw_key = b"\x33" * 32
            other_key = b"\x44" * 32

            (storage / "message" / "message_0.db").write_bytes(_encrypt_sqlcipher_db(plain_reserved, raw_key, rounds=4000))
            (storage / "message" / "wrong_key.db").write_bytes(_encrypt_sqlcipher_db(plain_reserved, other_key, rounds=4000))
            (storage / "misc" / "plain.db").write_bytes(plain_normal)
            (storage / "misc" / "empty.db").write_bytes(b"")
            (storage / "misc" / "ignore.txt").write_text("not db", encoding="utf-8")
            os.symlink(storage / "message" / "message_0.db", storage / "misc" / "link.db")

            out_dir = base / "decrypted"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok, failed = sqlcipher.decrypt_storage(str(storage), str(out_dir), raw_key, rounds=4000, verbose=True)

            self.assertEqual(ok, 1)
            self.assertEqual(len(failed), 1)
            self.assertEqual(failed[0][0], os.path.join("message", "wrong_key.db"))
            self.assertTrue((out_dir / "message" / "message_0.db").is_file())
            self.assertFalse((out_dir / "misc" / "link.db").exists())
            self.assertFalse((out_dir / "misc" / "plain.db").exists())
            self.assertIn("ok", buf.getvalue())
            self.assertIn("FAIL", buf.getvalue())

    def test_wecom_crypto_match_account_has_valid_key_and_decrypt_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            plain_bytes = _make_plain_sqlite_bytes(str(base / "plain_wc.db"))

            k_db = bytes.fromhex("11223344556677889900aabbccddeeff")
            k_prof = bytes.fromhex("ffeeddccbbaa00998877665544332211")
            k_wrong = bytes.fromhex("00000000000000000000000000000001")

            # extract_candidate_keys 多形态与去重
            self.assertEqual(wecom_crypto.extract_candidate_keys(None), [])
            self.assertEqual(wecom_crypto.extract_candidate_keys("bad"), [])  # type: ignore[arg-type]
            cands = wecom_crypto.extract_candidate_keys({
                "db_key": k_db.hex(),
                "profile_key": k_db.hex(),  # duplicate
                "extra_keys": [k_prof.hex(), "invalid_hex", "zz" * 16],
            })
            self.assertEqual(cands, [k_db, k_prof])

            # 构造完整企微账号目录（data / profile / cache_mapping / symlink / unknown / short / badkey）
            data_root = base / "WXWork" / "Data" / "1688850000000022"
            prof_dir = base / "Profiles" / ("D" * 32)
            (data_root / "Data").mkdir(parents=True)
            (data_root / "Caches" / "CacheMapping").mkdir(parents=True)
            (prof_dir / "Messages1").mkdir(parents=True)

            acc = WeComAccount(
                vid="1688850000000022",
                container=str(base),
                data_root=str(data_root),
                profile_id="D" * 32,
                profile_dir=str(prof_dir),
            )

            def enc_db(raw_key: bytes) -> bytes:
                out = bytearray()
                for idx in range(len(plain_bytes) // wecom_crypto.PAGE_SIZE):
                    page = plain_bytes[idx * wecom_crypto.PAGE_SIZE : (idx + 1) * wecom_crypto.PAGE_SIZE]
                    out.extend(wecom_crypto.encrypt_page(raw_key, page, idx + 1))
                return bytes(out)

            Path(acc.message_db).write_bytes(enc_db(k_db))
            (data_root / "Data" / "badkey.db").write_bytes(enc_db(k_wrong))
            (data_root / "Data" / "unknown.db").write_bytes(b"\x99" * wecom_crypto.PAGE_SIZE)
            (data_root / "Data" / "short.db").write_bytes(b"\x01\x02")
            os.symlink(acc.message_db, str(data_root / "Data" / "link.db"))

            Path(acc.profile_info_db).write_bytes(enc_db(k_prof))
            Path(acc.cache_mapping_dir).mkdir(parents=True, exist_ok=True)
            (Path(acc.cache_mapping_dir) / "map.db").write_bytes(plain_bytes)

            # match_key_for_db & account_has_valid_key
            self.assertEqual(wecom_crypto.match_key_for_db(acc.message_db, [k_wrong, k_db]), k_db)
            self.assertIsNone(wecom_crypto.match_key_for_db(acc.message_db, [k_wrong]))
            self.assertFalse(wecom_crypto.account_has_valid_key(acc, None))
            self.assertFalse(wecom_crypto.account_has_valid_key(acc, {"db_key": k_wrong.hex()}))
            self.assertTrue(wecom_crypto.account_has_valid_key(acc, {"db_key": k_db.hex()}))
            self.assertTrue(wecom_crypto.account_has_valid_key(acc, {"profile_key": k_prof.hex()}))

            # decrypt_account
            out_dir = base / "wc_dec"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok_cnt, failed = wecom_crypto.decrypt_account(
                    acc, str(out_dir), {"db_key": k_db.hex(), "profile_key": k_prof.hex()}, verbose=True,
                )
            self.assertEqual(ok_cnt, 3)  # data/message.db + profile/Messages1/Info.db + cache_mapping/map.db
            self.assertEqual(failed, [(os.path.join("data", "badkey.db"), "badkey")])
            self.assertTrue((out_dir / "data" / "message.db").is_file())
            self.assertTrue((out_dir / "profile" / "Messages1" / "Info.db").is_file())
            self.assertTrue((out_dir / "cache_mapping" / "map.db").is_file())
            self.assertFalse((out_dir / "data" / "link.db").exists())

    def test_paths_discovery_and_pick_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app_dir = base / "WeChat.app"
            app_dir.mkdir()
            container = base / "Documents"
            (container / "xwechat_files" / "wxid_alpha_1a2b" / "db_storage" / "message").mkdir(parents=True)
            (container / "xwechat_files" / "wxid_alpha_3c4d" / "db_storage" / "message").mkdir(parents=True)
            (container / "xwechat_files" / "wxid_beta_9f0e" / "db_storage" / "message").mkdir(parents=True)
            (container / "xwechat_files" / "wxid_alpha_1a2b" / "db_storage" / "message" / "message_0.db").write_bytes(b"x" * 100)
            (container / "xwechat_files" / "wxid_beta_9f0e" / "db_storage" / "message" / "message_0.db").write_bytes(b"y" * 500)
            legacy_dir = base / "legacy_3x"
            legacy_dir.mkdir()

            with mock.patch.object(paths, "WECHAT_APP_CANDIDATES", [str(base / "Missing.app"), str(app_dir)]):
                self.assertEqual(paths.find_app(), str(app_dir))
            with mock.patch.object(paths, "WECHAT_APP_CANDIDATES", [str(base / "Missing.app")]):
                self.assertIsNone(paths.find_app())

            with mock.patch.object(paths, "CONTAINER_CANDIDATES", [str(base / "NoContainer"), str(container)]):
                self.assertEqual(paths.find_container(), str(container))
            with mock.patch.object(paths, "CONTAINER_CANDIDATES", [str(base / "NoContainer")]):
                self.assertIsNone(paths.find_container())

            with mock.patch.object(paths, "LEGACY_CANDIDATES", [str(legacy_dir)]):
                self.assertEqual(paths.find_legacy_container(), str(legacy_dir))

            # 无账号：有/无 3.x 旧容器均抛 SystemExit
            empty_c = base / "EmptyDocs"
            (empty_c / "xwechat_files").mkdir(parents=True)
            with mock.patch.object(paths, "LEGACY_CANDIDATES", [str(legacy_dir)]):
                with self.assertRaises(SystemExit) as ctx_leg:
                    paths.pick_account(container=str(empty_c))
                self.assertIn("3.x", str(ctx_leg.exception))

            with mock.patch.object(paths, "LEGACY_CANDIDATES", [str(base / "no_legacy")]):
                with self.assertRaises(SystemExit) as ctx_none:
                    paths.pick_account(container=str(empty_c))
                self.assertIn("没有找到微信数据目录", str(ctx_none.exception))

            # 精确匹配 / clean_wxid 唯一匹配 / 歧义报错 / 未找到报错 / 多账号按体积择优
            self.assertEqual(paths.pick_account("wxid_alpha_1a2b", container=str(container)).wxid, "wxid_alpha_1a2b")
            self.assertEqual(paths.pick_account("wxid_beta", container=str(container)).wxid, "wxid_beta_9f0e")
            with self.assertRaises(SystemExit) as ctx_amb:
                paths.pick_account("wxid_alpha", container=str(container))
            self.assertIn("匹配到多个账号目录", str(ctx_amb.exception))
            with self.assertRaises(SystemExit) as ctx_nf:
                paths.pick_account("wxid_nonexistent", container=str(container))
            self.assertIn("找不到 wxid=", str(ctx_nf.exception))
            self.assertEqual(paths.pick_account(container=str(container)).wxid, "wxid_beta_9f0e")

            # 单账号直接返回
            single_c = base / "SingleDocs"
            (single_c / "xwechat_files" / "wxid_only" / "db_storage").mkdir(parents=True)
            self.assertEqual(paths.pick_account(container=str(single_c)).wxid, "wxid_only")

    def test_viewer_collect_limit_and_fmt_ts_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            adb = Path(tmp) / "archive.db"
            _create_archive_db(adb, msg_count=5)

            data_all = viewer.collect(str(adb), limit=0)
            self.assertEqual(len(data_all["messages"]), 5)

            data_lim = viewer.collect(str(adb), limit=2)
            self.assertEqual(len(data_lim["messages"]), 2)
            # 按 ts desc limit 2 再 reverse -> 最新的两条按时间正序
            self.assertEqual([m["uid"] for m in data_lim["messages"]], ["u3", "u4"])

            # _fmt_ts 溢出异常分支
            with mock.patch("wxarchive.viewer.datetime.datetime") as m_dt:
                m_dt.fromtimestamp.side_effect = OverflowError("ts overflow")
                self.assertEqual(viewer._fmt_ts(1700000000), "")
            self.assertEqual(viewer._fmt_ts(0), "")


if __name__ == "__main__":
    unittest.main()
