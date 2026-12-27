"""双端统一导航壳页（archive_hub.html）、别名管理与 sync / hub 命令纯离线测试。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from wxarchive import archive as archive_mod
from wxarchive import cli, hub, paths
from wxarchive.archive import SCHEMA
from wxarchive.wecom.paths import WeComAccount


def _make_archive_dir(
    target_dir: str,
    *,
    platform: str = "wechat",
    wxid: str = "wxid_alice_1a2b",
    profile_id: str = "",
    alias: str = "",
    corp_name: str = "",
    built_at: str = "2026-12-18T10:00:00",
    self_contact: tuple[str, str, str] | None = None,
    messages: list[tuple[str, str, int]] | None = None,
    sessions: list[tuple[str, str, int, int, int]] | None = None,
    create_index_html: bool = True,
) -> str:
    """在临时目录中构造合成归档目录（archive.db + index.html）。"""
    os.makedirs(target_dir, exist_ok=True)
    adb = os.path.join(target_dir, "archive.db")
    con = sqlite3.connect(adb)
    try:
        con.executescript(SCHEMA)
        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('platform', ?)", (platform,))
        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('wxid', ?)", (wxid,))
        if profile_id:
            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('profile_id', ?)", (profile_id,))
        if alias:
            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('alias', ?)", (alias,))
        if corp_name:
            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('corp_name', ?)", (corp_name,))
        if built_at:
            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('built_at', ?)", (built_at,))
        if self_contact is not None:
            uname, nick, name = self_contact
            con.execute(
                "INSERT OR REPLACE INTO contacts(username, name, remark, nick) VALUES(?,?,?,?)",
                (uname, name, "", nick),
            )
        for idx, (talker, text, ts) in enumerate(messages or []):
            con.execute(
                "INSERT OR REPLACE INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts, kind, text)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (f"u{idx}", talker, talker, wxid, "我", 1, ts, "text", text),
            )
        for tk, nm, cnt, fts, lts in (sessions or []):
            con.execute(
                "INSERT OR REPLACE INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES(?,?,?,?,?)",
                (tk, nm, cnt, fts, lts),
            )
        con.commit()
    finally:
        con.close()
    if create_index_html:
        Path(target_dir, "index.html").write_text("<!doctype html><html><body>ok</body></html>", encoding="utf-8")
    return target_dir


def _extract_hub_json(html_text: str) -> dict:
    m = re.search(r"const HUB_DATA = (\{.*?\});\n", html_text, re.DOTALL)
    if not m:
        raise AssertionError("未在 archive_hub.html 中找到 HUB_DATA JSON")
    return json.loads(m.group(1))


class HubDiscoveryAndBuildTest(unittest.TestCase):
    """验证只读账号发现、排序、相对路径编码、权限原子写盘与软链防御。"""

    def test_discover_sort_display_fallback_and_build_hub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wxarchive_data")
            wc_dir = os.path.join(tmp, "wecom_data")
            hub_path = os.path.join(tmp, "archive_hub.html")

            _make_archive_dir(
                wx_dir,
                platform="wechat",
                wxid="wxid_me_ab12",
                self_contact=("wxid_me", "小明</script>", "小明全名"),
                messages=[("t1", "hi", 1700000100)],
                sessions=[("t1", "朋友A", 1, 1700000100, 1700000100)],
            )
            # 企微 A：较新时间戳，设本人昵称，无 alias
            _make_archive_dir(
                os.path.join(wc_dir, "1688811112222001"),
                platform="wecom",
                wxid="1688811112222001",
                profile_id="ABCDEF123456",
                self_contact=("1688811112222001", "张三", "张三"),
                messages=[("g1", "m1", 1700000500), ("g1", "m2", 1700000600)],
                sessions=[("g1", "研发群", 2, 1700000500, 1700000600)],
            )
            # 企微 B：与 C 同时间戳但消息数更多，设自定义 alias
            _make_archive_dir(
                os.path.join(wc_dir, "1688811112222002"),
                platform="wecom",
                wxid="1688811112222002",
                profile_id="999999AABBCC",
                alias="外部合作企微",
                messages=[("g2", "m1", 1700000200), ("g2", "m2", 1700000200)],
                sessions=[("g2", "合作群", 2, 1700000200, 1700000200)],
            )
            # 企微 C：无 alias 无 contacts，回退原始 vid
            _make_archive_dir(
                os.path.join(wc_dir, "1688811112222003"),
                platform="wecom",
                wxid="1688811112222003",
                messages=[("g3", "m1", 1700000200)],
                sessions=[("g3", "通知群", 1, 1700000200, 1700000200)],
            )

            observed_modes: list[int] = []
            orig_replace = os.replace

            def spy_replace(src: str, dst: str) -> None:
                observed_modes.append(stat.S_IMODE(os.stat(src).st_mode))
                orig_replace(src, dst)

            with mock.patch("wxarchive.archive.os.replace", side_effect=spy_replace):
                out = hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)

            self.assertEqual(out, os.path.abspath(hub_path))
            self.assertEqual(observed_modes, [0o600])
            self.assertEqual(stat.S_IMODE(os.stat(hub_path).st_mode), 0o600)
            # 无残留临时文件
            leftovers = [p for p in os.listdir(tmp) if p.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            html_text = Path(hub_path).read_text(encoding="utf-8")
            # 确认无限制性 sandbox 属性
            self.assertNotIn("sandbox=", html_text)
            # 确认 </script> 已转义
            self.assertNotIn("小明</script>", html_text)
            self.assertIn(r"\u003c/script>", html_text)
            # 确认 location.hash 恢复逻辑与前端相对路径校验存在
            self.assertIn("location.hash", html_text)
            self.assertIn("isSafeRelHtml", html_text)

            data = _extract_hub_json(html_text)
            accts = data["accounts"]
            self.assertEqual(
                [a["id"] for a in accts],
                ["wxid_me_ab12", "1688811112222001", "1688811112222002", "1688811112222003"],
            )
            self.assertEqual(accts[0]["display_name"], "小明</script>")
            self.assertEqual(accts[1]["display_name"], "张三 (…2001)")
            self.assertEqual(accts[2]["display_name"], "外部合作企微")
            self.assertEqual(accts[3]["display_name"], "1688811112222003")
            self.assertEqual(accts[0]["src"], "wxarchive_data/index.html")
            self.assertEqual(accts[1]["src"], "wecom_data/1688811112222001/index.html")

    def test_relative_url_encoding_and_missing_dirs_not_created(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "未创建微信目录")
            wc_dir = os.path.join(tmp, "企微 目录")
            _make_archive_dir(
                os.path.join(wc_dir, "168880001"),
                platform="wecom",
                wxid="168880001",
                messages=[("g1", "hi", 1700000100)],
                sessions=[("g1", "群", 1, 1700000100, 1700000100)],
            )
            hub_dir = os.path.join(tmp, "sub dir")
            os.makedirs(hub_dir)
            hub_path = os.path.join(hub_dir, "archive_hub.html")

            out = hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertEqual(out, os.path.abspath(hub_path))
            # 不存在的微信目录绝不自动创建
            self.assertFalse(os.path.exists(wx_dir))

            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            self.assertEqual(len(data["accounts"]), 1)
            self.assertEqual(data["accounts"][0]["src"], "../%E4%BC%81%E5%BE%AE%20%E7%9B%AE%E5%BD%95/168880001/index.html")

    def test_rejects_symlinks_and_skips_corrupt_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            # 健康的企微账号
            _make_archive_dir(
                os.path.join(wc_dir, "168880010"),
                platform="wecom",
                wxid="168880010",
                messages=[("g1", "ok", 1700000100)],
                sessions=[("g1", "群", 1, 1700000100, 1700000100)],
            )
            # 软链企微子目录应被拒绝
            real_ext = _make_archive_dir(
                os.path.join(tmp, "ext_acct"),
                platform="wecom",
                wxid="168889999",
            )
            os.symlink(real_ext, os.path.join(wc_dir, "168889999"))

            # 损坏的微信 archive.db 应打印告警并跳过，不阻断健康账号
            os.makedirs(wx_dir, exist_ok=True)
            Path(wx_dir, "archive.db").write_bytes(b"not a valid sqlite file")
            Path(wx_dir, "index.html").write_text("<html></html>", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                accounts = hub.discover_accounts(wechat_dir=wx_dir, wecom_dir=wc_dir)

            self.assertEqual([a.account_id for a in accounts], ["168880010"])
            self.assertIn("告警", buf.getvalue())

            # 拒绝覆盖软链接目标 archive_hub.html
            victim = os.path.join(tmp, "victim.txt")
            Path(victim).write_text("keep", encoding="utf-8")
            link_hub = os.path.join(tmp, "link_hub.html")
            os.symlink(victim, link_hub)
            with self.assertRaises(OSError):
                hub.build_hub(hub_path=link_hub, wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertEqual(Path(victim).read_text(encoding="utf-8"), "keep")


class AliasAndHubCommandTest(unittest.TestCase):
    """验证 --alias 读写清除、模糊匹配歧义处理与 wxarchive hub 命令语义。"""

    def test_alias_set_persist_clear_and_error_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")

            _make_archive_dir(
                wx_dir,
                platform="wechat",
                wxid="wxid_alice_1a2b",
                self_contact=("wxid_alice", "爱丽丝", ""),
            )
            _make_archive_dir(
                os.path.join(wc_dir, "1688811119999"),
                platform="wecom",
                wxid="1688811119999",
                profile_id="AABB11223344",
                self_contact=("1688811119999", "员工甲", ""),
            )
            _make_archive_dir(
                os.path.join(wc_dir, "1688822229999"),
                platform="wecom",
                wxid="1688822229999",
                profile_id="AABB55667788",
            )

            # 1) 使用 clean_wxid 和唯一 profile_id 前缀设置别名
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "hub",
                    "--hub", hub_path,
                    "--wechat-dir", wx_dir,
                    "--wecom-dir", wc_dir,
                    "--alias", "wxid_alice=我的微信",
                    "--alias", "aabb1122=A公司",
                ])
            self.assertEqual(rc, 0)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            by_id = {a["id"]: a for a in data["accounts"]}
            self.assertEqual(by_id["wxid_alice_1a2b"]["display_name"], "我的微信")
            self.assertEqual(by_id["1688811119999"]["display_name"], "A公司")

            # 2) 模拟增量同步更新 built_at（不删未知 meta 键），确认 alias 保留
            con = sqlite3.connect(os.path.join(wx_dir, "archive.db"))
            try:
                con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('built_at', '2026-12-19T00:00:00')")
                con.commit()
            finally:
                con.close()
            accts = hub.discover_accounts(wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertEqual(accts[0].alias, "我的微信")

            # 3) 空值清除别名，回退到本人昵称
            with contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main([
                    "hub",
                    "--hub", hub_path,
                    "--wechat-dir", wx_dir,
                    "--wecom-dir", wc_dir,
                    "--alias", "wxid_alice=",
                    "--alias", "1688811119999=",
                ])
            self.assertEqual(rc, 0)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            by_id = {a["id"]: a for a in data["accounts"]}
            self.assertEqual(by_id["wxid_alice_1a2b"]["display_name"], "爱丽丝")
            self.assertEqual(by_id["1688811119999"]["display_name"], "员工甲 (…9999)")

            # 4) 非法格式 / 含 NUL / 未命中 / 多候选歧义（9999 后缀命中两个企微）均返回 1
            for bad_alias in ("no_equals_sign", "=empty_id", "wxid_alice=a\x00b", "not_found_id=X", "9999=歧义"):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = cli.main([
                        "hub",
                        "--hub", hub_path,
                        "--wechat-dir", wx_dir,
                        "--wecom-dir", wc_dir,
                        "--alias", bad_alias,
                    ])
                self.assertEqual(rc, 1, f"期望 {bad_alias!r} 返回 1")

    def test_hub_empty_returns_1_without_writing_and_rejects_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "empty_wx")
            wc_dir = os.path.join(tmp, "empty_wc")
            hub_path = os.path.join(tmp, "archive_hub.html")

            with contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(["hub", "--hub", hub_path, "--wechat-dir", wx_dir, "--wecom-dir", wc_dir])
            self.assertEqual(rc, 1)
            self.assertFalse(os.path.exists(hub_path))
            self.assertFalse(os.path.exists(wx_dir))
            self.assertFalse(os.path.exists(wc_dir))

            # 误传 -w 拦截
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_w = cli.main(["-w", tmp, "hub", "--hub", hub_path])
            self.assertEqual(rc_w, 1)
            self.assertIn("--wechat-dir", buf.getvalue())

    def test_hub_open_invokes_macos_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            _make_archive_dir(wx_dir, platform="wechat", wxid="wxid_open")

            with mock.patch(
                "wxarchive.hub.subprocess.run",
                return_value=subprocess.CompletedProcess(["open", hub_path], 0),
            ) as m_run, contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(["hub", "--hub", hub_path, "--wechat-dir", wx_dir, "--wecom-dir", wc_dir, "--open"])
            self.assertEqual(rc, 0)
            m_run.assert_called_once_with(["open", os.path.abspath(hub_path)], check=False)


class _DummyBuilder:
    """用于 sync 测试的合成 Builder，直接落盘最小有效 archive.db。"""

    def __init__(self, account, dec_dir, out_dir, adb, media_key=None, max_media_mb=50):
        self.account = account
        self.out_dir = out_dir
        self.adb = adb

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return None

    def run(self):
        wxid = getattr(self.account, "wxid", None) or getattr(self.account, "vid", "unknown")
        platform = "wecom" if hasattr(self.account, "vid") else "wechat"
        _make_archive_dir(
            self.out_dir,
            platform=platform,
            wxid=wxid,
            profile_id=getattr(self.account, "profile_id", ""),
            messages=[("t1", "synced", 1700001000)],
            sessions=[("t1", "测试会话", 1, 1700001000, 1700001000)],
            create_index_html=False,
        )
        return {"new": 1, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}

    def export_jsonl(self, path):
        Path(path).write_text("", encoding="utf-8")
        return 1

    def export_markdown(self, path):
        Path(path).write_text("# ok\n", encoding="utf-8")
        return 1


class SyncCommandTest(unittest.TestCase):
    """覆盖 wxarchive sync 全部退出码分支、隔离与安全校验。"""

    def _fake_wx_account(self, tmp: str, wxid: str = "wxid_sync_a1b2") -> paths.Account:
        root = os.path.join(tmp, "xwechat_files", wxid)
        os.makedirs(os.path.join(root, "db_storage", "message"), exist_ok=True)
        Path(root, "db_storage", "message", "message_0.db").write_bytes(b"fake")
        return paths.Account(root=root, container=tmp, wxid=wxid)

    def _fake_wecom_account(self, tmp: str, vid: str = "1688800011112222", profile_id: str = "PROF1111") -> WeComAccount:
        data_root = os.path.join(tmp, "wecom_container", vid)
        os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
        Path(data_root, "Data", "message.db").write_bytes(b"fake")
        return WeComAccount(vid=vid, container=tmp, data_root=data_root, profile_id=profile_id)

    def test_sync_both_platforms_succeed_and_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            wx_acc = self._fake_wx_account(tmp, "wxid_ok_1234")
            wc_acc = self._fake_wecom_account(tmp, "1688800011112222")

            os.makedirs(wx_dir)
            Path(wx_dir, "keys.json").write_text(
                json.dumps({wx_acc.wxid: {"db_key": "aa" * 32, "kdf_rounds": 256000}}),
                encoding="utf-8",
            )
            os.makedirs(wc_dir)
            Path(wc_dir, "keys.json").write_text(
                json.dumps({wc_acc.vid: {"db_key": "bb" * 16}}),
                encoding="utf-8",
            )

            def fake_wecom_decrypt(acc, dec_dir, rec):
                os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
                Path(dec_dir, "data", "message.db").write_bytes(b"dec")
                return 1, []

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[wx_acc]))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder", _DummyBuilder))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[wc_acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", side_effect=fake_wecom_decrypt))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", _DummyBuilder))
                m_open = stack.enter_context(mock.patch(
                    "wxarchive.hub.subprocess.run",
                    return_value=subprocess.CompletedProcess(["open", hub_path], 0),
                ))
                m_cap_wx = stack.enter_context(mock.patch("wxarchive.cli.keycap.capture"))
                m_cap_wc = stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.capture_all"))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

                rc = cli.main([
                    "sync",
                    "--hub", hub_path,
                    "--wechat-dir", wx_dir,
                    "--wecom-dir", wc_dir,
                    "--alias", "wxid_ok=个人号",
                    "--open",
                ])

            self.assertEqual(rc, 0)
            m_cap_wx.assert_not_called()
            m_cap_wc.assert_not_called()
            m_open.assert_called_once_with(["open", os.path.abspath(hub_path)], check=False)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            self.assertEqual([a["id"] for a in data["accounts"]], ["wxid_ok_1234", "1688800011112222"])
            self.assertEqual(data["accounts"][0]["display_name"], "个人号")

    def test_sync_one_platform_unconfigured_skips_without_creating_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx_unconfigured")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            wc_acc = self._fake_wecom_account(tmp, "1688800099998888")

            os.makedirs(wc_dir)
            Path(wc_dir, "keys.json").write_text(
                json.dumps({wc_acc.vid: {"db_key": "cc" * 16}}),
                encoding="utf-8",
            )

            def fake_wecom_decrypt(acc, dec_dir, rec):
                os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
                Path(dec_dir, "data", "message.db").write_bytes(b"dec")
                return 1, []

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[wc_acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", side_effect=fake_wecom_decrypt))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", _DummyBuilder))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

                rc = cli.main(["sync", "--hub", hub_path, "--wechat-dir", wx_dir, "--wecom-dir", wc_dir])

            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(wx_dir))
            self.assertTrue(os.path.isfile(hub_path))

    def test_sync_configured_platform_failure_still_syncs_other_and_returns_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            wx_acc = self._fake_wx_account(tmp, "wxid_badkey")
            wc_acc = self._fake_wecom_account(tmp, "1688800077776666")

            os.makedirs(wx_dir)
            Path(wx_dir, "keys.json").write_text(
                json.dumps({wx_acc.wxid: {"db_key": "aa" * 32}}),
                encoding="utf-8",
            )
            os.makedirs(wc_dir)
            Path(wc_dir, "keys.json").write_text(
                json.dumps({wc_acc.vid: {"db_key": "dd" * 16}}),
                encoding="utf-8",
            )

            def fake_wecom_decrypt(acc, dec_dir, rec):
                os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
                Path(dec_dir, "data", "message.db").write_bytes(b"dec")
                return 1, []

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[wx_acc]))
                # 个人微信已配密钥但失效
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=False))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[wc_acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", side_effect=fake_wecom_decrypt))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", _DummyBuilder))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

                rc = cli.main(["sync", "--hub", hub_path, "--wechat-dir", wx_dir, "--wecom-dir", wc_dir])

            # 企微照常同步成功且壳页照常刷新，但退出码返回 1
            self.assertEqual(rc, 1)
            self.assertTrue(os.path.isfile(hub_path))
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            self.assertEqual([a["id"] for a in data["accounts"]], ["1688800077776666"])

    def test_sync_no_available_accounts_returns_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[]))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc = cli.main(["sync", "--hub", hub_path, "--wechat-dir", wx_dir, "--wecom-dir", wc_dir])
            self.assertEqual(rc, 1)
            self.assertFalse(os.path.exists(hub_path))

    def test_sync_rejects_cross_account_wxid_mix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            # 已有归档属于 wxid_old
            _make_archive_dir(wx_dir, platform="wechat", wxid="wxid_old_1111")
            wx_new = self._fake_wx_account(tmp, "wxid_new_2222")
            Path(wx_dir, "keys.json").write_text(
                json.dumps({wx_new.wxid: {"db_key": "aa" * 32}}),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[wx_new]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[]))
                m_dec = stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage"))
                stack.enter_context(contextlib.redirect_stdout(buf))
                rc = cli.main(["sync", "--hub", hub_path, "--wechat-dir", wx_dir, "--wecom-dir", wc_dir])

            self.assertEqual(rc, 1)
            m_dec.assert_not_called()
            self.assertIn("拒绝混写", buf.getvalue())

    def test_sync_top_and_sub_wxid_and_rejects_workdir(self) -> None:
        p = cli.build_parser()
        ns_top = p.parse_args(["--wxid", "wxid_top", "sync"])
        self.assertEqual(ns_top.wxid, "wxid_top")
        self.assertIsNone(ns_top.sync_wxid)
        ns_sub = p.parse_args(["sync", "--wxid", "wxid_sub"])
        self.assertEqual(ns_sub.sync_wxid, "wxid_sub")

        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["-w", tmp, "sync"])
            self.assertEqual(rc, 1)
            self.assertIn("--wechat-dir", buf.getvalue())


class SinglePlatformConditionalHubRefreshTest(unittest.TestCase):
    """验证原有单端 run / export 的条件联动刷新边界。"""

    def test_wx_export_refreshes_only_when_no_workdir_and_default_hub_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx_default")
            wc_dir = os.path.join(tmp, "wc_default")
            hub_path = os.path.join(tmp, "archive_hub.html")
            dec_msg = os.path.join(wx_dir, "decrypted", "message")
            os.makedirs(dec_msg, exist_ok=True)
            Path(dec_msg, "message_0.db").write_bytes(b"dec")

            wx_acc = paths.Account(root=os.path.join(tmp, "xwechat_files", "wxid_exp"), container=tmp, wxid="wxid_exp")
            env_patch = {
                "WXARCHIVE_DIR": wx_dir,
                "WECOM_ARCHIVE_DIR": wc_dir,
                "WXARCHIVE_HUB": hub_path,
            }

            # 1) 默认壳页不存在时，执行 export 不应新建壳页
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env_patch, clear=False))
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=wx_acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder", _DummyBuilder))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc1 = cli.main(["export"])
            self.assertEqual(rc1, 0)
            self.assertFalse(os.path.exists(hub_path))

            # 2) 默认壳页已存在且未传 -w 时，执行 export 自动刷新壳页
            Path(hub_path).write_text("old-hub", encoding="utf-8")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env_patch, clear=False))
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=wx_acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder", _DummyBuilder))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc2 = cli.main(["export"])
            self.assertEqual(rc2, 0)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            self.assertEqual([a["id"] for a in data["accounts"]], ["wxid_exp"])

            # 3) 显式传入 -w 时，即使默认壳页已存在，也不应改写外部壳页
            custom_dir = os.path.join(tmp, "custom_wx")
            os.makedirs(os.path.join(custom_dir, "decrypted", "message"), exist_ok=True)
            Path(custom_dir, "decrypted", "message", "message_0.db").write_bytes(b"dec")
            Path(hub_path).write_text("sentinel-untouched", encoding="utf-8")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env_patch, clear=False))
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=wx_acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder", _DummyBuilder))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc3 = cli.main(["-w", custom_dir, "export"])
            self.assertEqual(rc3, 0)
            self.assertEqual(Path(hub_path).read_text(encoding="utf-8"), "sentinel-untouched")

    def test_wecom_run_conditional_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx_default")
            wc_dir = os.path.join(tmp, "wc_default")
            hub_path = os.path.join(tmp, "archive_hub.html")
            wc_acc = WeComAccount(
                vid="1688800055554444",
                container=tmp,
                data_root=os.path.join(tmp, "wecom_container", "1688800055554444"),
                profile_id="P5555",
            )
            os.makedirs(wc_dir)
            Path(wc_dir, "keys.json").write_text(json.dumps({wc_acc.vid: {"db_key": "ee" * 16}}), encoding="utf-8")
            Path(hub_path).write_text("old-hub", encoding="utf-8")

            def fake_wecom_decrypt(acc, dec_dir, rec):
                os.makedirs(os.path.join(dec_dir, "data"), exist_ok=True)
                Path(dec_dir, "data", "message.db").write_bytes(b"dec")
                return 1, []

            env_patch = {
                "WXARCHIVE_DIR": wx_dir,
                "WECOM_ARCHIVE_DIR": wc_dir,
                "WXARCHIVE_HUB": hub_path,
            }
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env_patch, clear=False))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[wc_acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=wc_acc))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", side_effect=fake_wecom_decrypt))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", _DummyBuilder))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc = cli.main(["-p", "wecom", "run", "--no-capture"])

            self.assertEqual(rc, 0)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            self.assertEqual([a["id"] for a in data["accounts"]], ["1688800055554444"])


class HubCorpNameAndDisambiguationTest(unittest.TestCase):
    """验证企微企业名称四级回退、同名消歧、特殊字符转义、清除别名回退及 CLI 终端展示。"""

    def test_wecom_four_level_fallback_and_unique_corp_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")

            # 1) alias 最高优先（即便同 corp_name 也不参与无 alias 组消歧）
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000001001"),
                platform="wecom",
                wxid="1688800000001001",
                alias="自定义总部",
                corp_name="星辰科技",
                self_contact=("1688800000001001", "张三", "张三"),
                messages=[("g1", "m", 1700000400)],
            )
            # 2) 无 alias + 唯一 corp_name（在无 alias 组中唯一）→ 免尾号直显 corp_name
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000001002"),
                platform="wecom",
                wxid="1688800000001002",
                corp_name="星辰科技",
                self_contact=("1688800000001002", "李四", "李四"),
                messages=[("g1", "m", 1700000300)],
            )
            # 3) 无 alias + 无 corp_name + 有 self_nick → self_nick (…尾号)
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000001003"),
                platform="wecom",
                wxid="1688800000001003",
                self_contact=("1688800000001003", "王五", "王五"),
                messages=[("g1", "m", 1700000200)],
            )
            # 4) 无 alias + 无 corp_name + 无 self_nick → 原始 vid
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000001004"),
                platform="wecom",
                wxid="1688800000001004",
                messages=[("g1", "m", 1700000100)],
            )

            accounts = hub.discover_accounts(wechat_dir=wx_dir, wecom_dir=wc_dir)
            by_id_disc = {a.account_id: a for a in accounts}
            self.assertEqual(by_id_disc["1688800000001001"].display_name, "自定义总部")
            self.assertEqual(by_id_disc["1688800000001002"].display_name, "星辰科技")
            self.assertEqual(by_id_disc["1688800000001002"].corp_name, "星辰科技")
            self.assertEqual(by_id_disc["1688800000001003"].display_name, "王五 (…1003)")
            self.assertEqual(by_id_disc["1688800000001004"].display_name, "1688800000001004")

            # build_hub 直接复用 accounts 时幂等一致
            hub.build_hub(hub_path=hub_path, accounts=accounts)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            by_id_hub = {a["id"]: a for a in data["accounts"]}
            self.assertEqual(by_id_hub["1688800000001001"]["display_name"], "自定义总部")
            self.assertEqual(by_id_hub["1688800000001001"]["corp_name"], "星辰科技")
            self.assertEqual(by_id_hub["1688800000001002"]["display_name"], "星辰科技")
            self.assertEqual(by_id_hub["1688800000001003"]["display_name"], "王五 (…1003)")
            self.assertEqual(by_id_hub["1688800000001004"]["display_name"], "1688800000001004")

    def test_duplicate_corp_name_disambiguation_modes_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")

            # 组 A：同名企业，self_nick 均非空且互不相同 → corp · nick
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000002001"),
                platform="wecom",
                wxid="1688800000002001",
                corp_name="远航集团",
                self_contact=("1688800000002001", "张三", "张三"),
            )
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000002002"),
                platform="wecom",
                wxid="1688800000002002",
                corp_name="远航集团",
                self_contact=("1688800000002002", "李四", "李四"),
            )

            # 组 B：同名企业，self_nick 相同 → corp · nick (…tail)
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000003001"),
                platform="wecom",
                wxid="1688800000003001",
                corp_name="云杉科技",
                self_contact=("1688800000003001", "王明", "王明"),
            )
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000003002"),
                platform="wecom",
                wxid="1688800000003002",
                corp_name="云杉科技",
                self_contact=("1688800000003002", "王明", "王明"),
            )

            # 组 C：同名企业，部分/全部无 self_nick → 有 nick 带 nick+tail，无 nick 为 corp (…tail)
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000004001"),
                platform="wecom",
                wxid="1688800000004001",
                corp_name="松果工作室",
                self_contact=("1688800000004001", "赵六", "赵六"),
            )
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000004002"),
                platform="wecom",
                wxid="1688800000004002",
                corp_name="松果工作室",
            )

            expected = {
                "1688800000002001": "远航集团 · 张三",
                "1688800000002002": "远航集团 · 李四",
                "1688800000003001": "云杉科技 · 王明 (…3001)",
                "1688800000003002": "云杉科技 · 王明 (…3002)",
                "1688800000004001": "松果工作室 · 赵六 (…4001)",
                "1688800000004002": "松果工作室 (…4002)",
            }

            accounts = hub.discover_accounts(wechat_dir=os.path.join(tmp, "no_wx"), wecom_dir=wc_dir)
            self.assertEqual({a.account_id: a.display_name for a in accounts}, expected)

            # 模拟直接构造未消歧的 HubAccount 传入 build_hub，结果须与 discover_accounts 完全一致
            raw_accounts = [
                hub.HubAccount(
                    platform=a.platform,
                    account_id=a.account_id,
                    profile_id=a.profile_id,
                    alias=a.alias,
                    self_nick=a.self_nick,
                    display_name=a.corp_name,
                    built_at=a.built_at,
                    msg_count=a.msg_count,
                    session_count=a.session_count,
                    last_ts=a.last_ts,
                    archive_dir=a.archive_dir,
                    archive_db=a.archive_db,
                    index_html=a.index_html,
                    corp_name=a.corp_name,
                )
                for a in accounts
            ]
            hub.build_hub(hub_path=hub_path, accounts=raw_accounts)
            data = _extract_hub_json(Path(hub_path).read_text(encoding="utf-8"))
            self.assertEqual({a["id"]: a["display_name"] for a in data["accounts"]}, expected)

    def test_corp_name_escaping_and_alias_clear_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "no_wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")

            _make_archive_dir(
                os.path.join(wc_dir, "1688800000005001"),
                platform="wecom",
                wxid="1688800000005001",
                corp_name="\x1b[31m极光</script>\n科技",
                self_contact=("1688800000005001", "陈七", "陈七"),
            )

            # 1) 设置自定义 alias 覆盖 corp_name
            with contextlib.redirect_stdout(io.StringIO()):
                rc1 = cli.main([
                    "hub",
                    "--hub", hub_path,
                    "--wechat-dir", wx_dir,
                    "--wecom-dir", wc_dir,
                    "--alias", "5001=临时名称",
                ])
            self.assertEqual(rc1, 0)
            html_1 = Path(hub_path).read_text(encoding="utf-8")
            self.assertNotIn("极光</script>", html_1)
            self.assertIn(r"\u003c/script>", html_1)
            data_1 = _extract_hub_json(html_1)
            self.assertEqual(data_1["accounts"][0]["display_name"], "临时名称")
            self.assertEqual(data_1["accounts"][0]["corp_name"], "极光</script>科技")

            # 2) --alias ID= 清除后自动回退到净化后的 corp_name
            with contextlib.redirect_stdout(io.StringIO()):
                rc2 = cli.main([
                    "hub",
                    "--hub", hub_path,
                    "--wechat-dir", wx_dir,
                    "--wecom-dir", wc_dir,
                    "--alias", "5001=",
                ])
            self.assertEqual(rc2, 0)
            html_2 = Path(hub_path).read_text(encoding="utf-8")
            self.assertNotIn("极光</script>", html_2)
            self.assertIn(r"\u003c/script>", html_2)
            data_2 = _extract_hub_json(html_2)
            self.assertEqual(data_2["accounts"][0]["display_name"], "极光</script>科技")
            self.assertEqual(data_2["accounts"][0]["alias"], "")

            # 验证前端提示与 #curMeta 拼接逻辑存在企业名与成员名补充及去重
            self.assertIn("acc.corp_name", html_2)
            self.assertIn("seenMeta", html_2)

    def test_cli_wecom_outputs_corp_name_and_tolerates_stub_without_method(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wc_root = os.path.join(tmp, "wecom_root")
            os.makedirs(wc_root, exist_ok=True)
            Path(wc_root, "keys.json").write_text(
                json.dumps({"1688800000006001": {"db_key": "aa" * 16}}),
                encoding="utf-8",
            )

            class _StubWithCorp:
                vid = "1688800000006001"
                profile_id = "P6001"
                message_db = os.path.join(tmp, "m1.db")
                profile_info_db = ""

                def corp_name(self) -> str:
                    return "\x1b[32m星海\n数科"

                def has_active_wal(self) -> bool:
                    return False

                def latest_mtime(self) -> float:
                    return 0.0

                def conv_name_hints(self) -> dict:
                    return {}

                def msg_storage_size(self) -> int:
                    return 0

            class _StubNoCorp:
                vid = "1688800000006002"
                profile_id = ""
                message_db = os.path.join(tmp, "m2.db")
                profile_info_db = ""

                def has_active_wal(self) -> bool:
                    return False

                def latest_mtime(self) -> float:
                    return 0.0

                def conv_name_hints(self) -> dict:
                    return {}

                def msg_storage_size(self) -> int:
                    return 0

            acc_with = _StubWithCorp()
            acc_no = _StubNoCorp()

            # 1) _wecom_doctor
            buf_doc = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.wecom_pid", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="enabled"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc_with, acc_no]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc_with))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.match_key_for_db", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_doc))
                rc_doc = cli._wecom_doctor(SimpleNamespace(workdir=wc_root, wxid=None))
            self.assertEqual(rc_doc, 0)
            out_doc = buf_doc.getvalue()
            self.assertIn("vid=1688800000006001（星海 数科）", out_doc)
            self.assertNotIn("\x1b[32m", out_doc)
            self.assertIn("vid=1688800000006002", out_doc)

            # 2) _wecom_export
            os.makedirs(os.path.join(wc_root, acc_with.vid, "decrypted"), exist_ok=True)
            buf_exp = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc_with))
                stack.enter_context(mock.patch("wxarchive.cli._wecom_export_one", return_value=0))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_exp))
                rc_exp = cli._wecom_export(
                    SimpleNamespace(workdir=wc_root, wxid=None, all=False, max_media_mb=50, viewer_limit=0)
                )
            self.assertEqual(rc_exp, 0)
            self.assertIn("== 归档导出企业账号 1688800000006001（星海 数科） ==", buf_exp.getvalue())

            # 3) _sync_wecom
            buf_sync = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc_with, acc_no]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [])))
                stack.enter_context(mock.patch("wxarchive.cli._wecom_export_one", return_value=0))
                stack.enter_context(contextlib.redirect_stdout(buf_sync))
                ok_cnt, had_fail, _summary = cli._sync_wecom(wc_root, max_media_mb=50, viewer_limit=0)
            self.assertEqual(ok_cnt, 1)
            self.assertFalse(had_fail)
            out_sync = buf_sync.getvalue()
            self.assertIn("同步企业账号 1688800000006001（星海 数科）…", out_sync)
            self.assertIn("账号 1688800000006002 未在 keys.json 中记录（未解锁），已跳过。", out_sync)

            # 4) _sync_wecom 检测到 Profile 核心库缺密钥时输出中文提示且不改变退出码
            buf_sync_hint = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc_with]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [])))
                stack.enter_context(mock.patch("wxarchive.cli._wecom_export_one", return_value=0))
                stack.enter_context(mock.patch(
                    "wxarchive.cli.wecom_crypto.missing_profile_db_labels",
                    return_value=["VOICE_RECORDS/voice_records.db"],
                ))
                stack.enter_context(contextlib.redirect_stdout(buf_sync_hint))
                ok_cnt2, had_fail2, _summary2 = cli._sync_wecom(wc_root, max_media_mb=50, viewer_limit=0)
            self.assertEqual(ok_cnt2, 1)
            self.assertFalse(had_fail2)
            out_hint = buf_sync_hint.getvalue()
            self.assertIn("VOICE_RECORDS/voice_records.db", out_hint)
            self.assertIn("wxarchive -p wecom key", out_hint)


class HubAndSyncSkipNoopTest(unittest.TestCase):
    """验证 build_hub 与 sync 在无数据变更时跳过重写，在缺失文件/参数/别名变化时立即重生成。"""

    def test_build_hub_skips_when_only_generated_changes_and_rebuilds_on_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wxarchive_data")
            wc_dir = os.path.join(tmp, "wecom_data")
            hub_path = os.path.join(tmp, "archive_hub.html")
            _make_archive_dir(
                wx_dir,
                platform="wechat",
                wxid="wxid_hub_noop",
                built_at="2026-12-25T10:00:00",
                messages=[("t1", "hi", 1767225600)],
                sessions=[("t1", "Peer", 1, 1767225600, 1767225600)],
            )

            out1 = hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertEqual(out1, hub_path)
            ino1 = os.lstat(hub_path).st_ino

            # 人为修改 HTML 里的 generated 时间戳（模拟跨分钟次轮运行），仍应跳过重写
            raw = Path(hub_path).read_text(encoding="utf-8")
            updated_raw = re.sub(r'"generated":\s*"[^"]*"', '"generated": "2020-01-01 00:00"', raw, count=1)
            self.assertNotEqual(raw, updated_raw)
            Path(hub_path).write_text(updated_raw, encoding="utf-8")
            ino_modified = os.lstat(hub_path).st_ino
            out2 = hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertEqual(out2, hub_path)
            self.assertEqual(os.lstat(hub_path).st_ino, ino_modified)

            # 修改别名（显示名变化）必须触发重写
            adb = os.path.join(wx_dir, "archive.db")
            con = sqlite3.connect(adb)
            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('alias', '我的主号')")
            con.commit()
            con.close()
            hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertNotEqual(os.lstat(hub_path).st_ino, ino_modified)
            self.assertIn("我的主号", Path(hub_path).read_text(encoding="utf-8"))

            # 损坏 hub 文件必须触发重写
            ino_aliased = os.lstat(hub_path).st_ino
            Path(hub_path).write_text("<html>broken</html>", encoding="utf-8")
            hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            self.assertNotEqual(os.lstat(hub_path).st_ino, ino_aliased)
            self.assertIn("我的主号", Path(hub_path).read_text(encoding="utf-8"))
            self.assertNotEqual(os.lstat(hub_path).st_ino, ino1)

    def test_cmd_sync_noop_preserves_all_output_inodes_and_alias_rebuilds_hub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wxarchive_data")
            wc_dir = os.path.join(tmp, "wecom_data")
            hub_path = os.path.join(tmp, "archive_hub.html")

            # 合成个人微信账号与解密库
            wx_acc = paths.Account(wxid="wxid_sync_noop", root=os.path.join(tmp, "wx_acc"), container=tmp)
            dec = Path(wx_dir) / "decrypted"
            (dec / "contact").mkdir(parents=True, exist_ok=True)
            (dec / "session").mkdir(parents=True, exist_ok=True)
            (dec / "message").mkdir(parents=True, exist_ok=True)
            ccon = sqlite3.connect(str(dec / "contact" / "contact.db"))
            ccon.execute("CREATE TABLE contact(username TEXT, remark TEXT, nick_name TEXT)")
            ccon.execute("INSERT INTO contact VALUES(?,?,?)", (wx_acc.wxid, "", "Me"))
            ccon.execute("INSERT INTO contact VALUES(?,?,?)", ("wxid_p", "Peer", "Peer"))
            ccon.commit()
            ccon.close()
            scon = sqlite3.connect(str(dec / "session" / "session.db"))
            scon.execute("CREATE TABLE SessionTable(username TEXT)")
            scon.execute("INSERT INTO SessionTable VALUES('wxid_p')")
            scon.commit()
            scon.close()
            tbl = "Msg_" + wx_acc.md5("wxid_p")
            mcon = sqlite3.connect(str(dec / "message" / "message_0.db"))
            mcon.execute("CREATE TABLE Name2Id(user_name TEXT)")
            mcon.execute("INSERT INTO Name2Id(rowid, user_name) VALUES(1, ?)", (wx_acc.wxid,))
            mcon.execute("INSERT INTO Name2Id(rowid, user_name) VALUES(2, 'wxid_p')")
            mcon.execute(
                f"CREATE TABLE [{tbl}]("
                "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
                "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
                "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
            )
            mcon.execute(f"INSERT INTO [{tbl}] VALUES(1, 1, 1, 1767225600, 'hello', X'', 0, 2)")
            mcon.commit()
            mcon.close()
            cli.save_keys(wx_dir, {wx_acc.wxid: {"db_key": "aa" * 32, "kdf_rounds": 4000}})

            # 合成企业微信账号与解密库
            vid = "1688800000009502"
            wc_acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=os.path.join(tmp, "wc_data"),
                profile_id="",
                profile_dir="",
            )
            wc_dec = Path(wc_dir) / vid / "decrypted" / "data"
            wc_dec.mkdir(parents=True, exist_ok=True)
            wcon = sqlite3.connect(str(wc_dec / "message.db"))
            wcon.execute(
                "CREATE TABLE message_table("
                "message_id INTEGER, server_id TEXT, conversation_id TEXT,"
                "sender_id TEXT, send_time INTEGER, content_type INTEGER, content BLOB, extra_content TEXT)"
            )
            wcon.execute(
                "INSERT INTO message_table VALUES(1, '701', 'R:WC', '2001', 1767225600, 2, ?, '')",
                (b"wecom hi",),
            )
            wcon.commit()
            wcon.close()
            cli.save_keys(wc_dir, {vid: {"db_key": "bb" * 16}})

            tracked = [
                os.path.join(wx_dir, "export.jsonl"),
                os.path.join(wx_dir, "chats.md"),
                os.path.join(wx_dir, "index.html"),
                os.path.join(wc_dir, vid, "export.jsonl"),
                os.path.join(wc_dir, vid, "chats.md"),
                os.path.join(wc_dir, vid, "index.html"),
                hub_path,
            ]

            def _run_sync(viewer_limit: int = 0, alias: list[str] | None = None) -> int:
                args = SimpleNamespace(
                    workdir=None, wxid=None, sync_wxid=None,
                    wechat_dir=wx_dir, wecom_dir=wc_dir, hub=hub_path,
                    alias=alias or [], open_browser=False,
                    max_media_mb=50, viewer_limit=viewer_limit,
                )
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[wx_acc]))
                    stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                    stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])))
                    stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                    stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[wc_acc]))
                    stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.account_has_valid_key", return_value=True))
                    stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [])))
                    stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.missing_profile_db_labels", return_value=[]))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    return cli.cmd_sync(args)

            # 1) 首轮 sync：全部产物生成
            self.assertEqual(_run_sync(viewer_limit=0), 0)
            inos_1 = {p: os.lstat(p).st_ino for p in tracked}

            # 2) 无变更次轮 sync：所有 7 个产物 st_ino 全部保持不变
            self.assertEqual(_run_sync(viewer_limit=0), 0)
            self.assertEqual({p: os.lstat(p).st_ino for p in tracked}, inos_1)

            # 3) 修改 --alias：仅 archive_hub.html 重生成，双端导出文件保持不变
            self.assertEqual(_run_sync(viewer_limit=0, alias=[f"{vid}=研发企业"]), 0)
            inos_alias = {p: os.lstat(p).st_ino for p in tracked}
            self.assertNotEqual(inos_alias[hub_path], inos_1[hub_path])
            self.assertIn("研发企业", Path(hub_path).read_text(encoding="utf-8"))
            for p in tracked[:-1]:
                self.assertEqual(inos_alias[p], inos_1[p])

            # 4) 调整 --viewer-limit：双端导出文件重新生成
            self.assertEqual(_run_sync(viewer_limit=5), 0)
            inos_lim = {p: os.lstat(p).st_ino for p in tracked}
            self.assertNotEqual(inos_lim[os.path.join(wx_dir, "index.html")], inos_alias[os.path.join(wx_dir, "index.html")])
            self.assertNotEqual(inos_lim[os.path.join(wc_dir, vid, "index.html")], inos_alias[os.path.join(wc_dir, vid, "index.html")])

            # 5) 删除个人微信 chats.md：再次 sync 自动补生成，其他端保持不变
            wx_md = os.path.join(wx_dir, "chats.md")
            os.unlink(wx_md)
            self.assertEqual(_run_sync(viewer_limit=5), 0)
            self.assertTrue(os.path.isfile(wx_md))
            self.assertEqual(os.lstat(os.path.join(wc_dir, vid, "index.html")).st_ino, inos_lim[os.path.join(wc_dir, vid, "index.html")])

    def test_hub_iframe_lazy_create_reuse_and_lru_prune(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not available")

        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            _make_archive_dir(wx_dir, platform="wechat", wxid="wxid_0")
            for i in range(1, 9):
                _make_archive_dir(
                    os.path.join(wc_dir, f"168880000000000{i}"),
                    platform="wecom",
                    wxid=f"168880000000000{i}",
                    messages=[("g1", "hi", 1700000000 + i)],
                )

            hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            html_text = Path(hub_path).read_text(encoding="utf-8")
            self.assertIn('id="hubStage"', html_text)
            self.assertIn("data-hub-shell=\"1\"", html_text)
            self.assertIn("MAX_ALIVE_FRAMES", html_text)
            self.assertNotIn('<iframe id="hubFrame"', html_text)
            self.assertIn("position:absolute", html_text)
            self.assertIn("visibility:hidden", html_text)
            self.assertIn("pointer-events:none", html_text)
            self.assertIn("z-index:0", html_text)
            self.assertIn(".hub-frame.active{visibility:visible;pointer-events:auto;z-index:1}", html_text)
            self.assertNotIn("display:none", html_text)
            self.assertNotIn("display:block", html_text)

            m = re.search(r"<script>(.*)</script>", html_text, re.S)
            self.assertIsNotNone(m)
            assert m is not None

            runner = r"""
const assert = require('assert');
let createCount = 0;
function makeClassList(){
  const s = new Set();
  return {
    add(c){ s.add(c); },
    remove(c){ s.delete(c); },
    contains(c){ return s.has(c); },
    toggle(c, v){ if (v) s.add(c); else s.delete(c); },
  };
}
function makeEl(tag, id){
  const attrs = {};
  const el = {
    tag, id: id || '', className: '', textContent: '', innerHTML: '', title: '', src: '',
    style: {}, children: [], parentNode: null,
    classList: makeClassList(),
    setAttribute(k, v){ attrs[k] = v; },
    getAttribute(k){ return attrs[k]; },
    removeAttribute(k){ delete attrs[k]; if (k === 'src') this.src = ''; },
    appendChild(ch){ ch.parentNode = this; this.children.push(ch); },
    remove(){ if (this.parentNode){ this.parentNode.children = this.parentNode.children.filter(x => x !== this); this.parentNode = null; } },
    addEventListener(){},
    querySelectorAll(){ return []; },
  };
  return el;
}
const stage = makeEl('main', 'hubStage');
const els = {
  hubStage: stage,
  tabs: makeEl('nav', 'tabs'),
  curMeta: makeEl('span', 'curMeta'),
  openTab: makeEl('a', 'openTab'),
};
const document = {
  title: '',
  getElementById(id){ return els[id] || null; },
  querySelector(sel){ return sel === '.stage' ? stage : null; },
  createElement(tag){ createCount++; return makeEl(tag); },
};
const location = { hash: '' };
const window = { addEventListener(){} };
""" + m.group(1) + r"""
// 1) 初始化仅懒创建 1 个 iframe（第 1 个账号）
assert.strictEqual(ACCOUNTS.length, 9);
assert.strictEqual(stage.children.length, 1);
assert.strictEqual(createCount, 1);
const f0 = frameMap.get(ACCOUNTS[0].key);
assert.strictEqual(f0.name, 'wxarchive-hub-frame');
assert.strictEqual(f0.getAttribute('name'), 'wxarchive-hub-frame');
assert.strictEqual(f0.src, ACCOUNTS[0].src + '#hub=1');
assert.strictEqual(f0.getAttribute('data-loaded-src'), ACCOUNTS[0].src);
assert.strictEqual(els.openTab.href, ACCOUNTS[0].src);
assert.strictEqual(f0.style.visibility, 'visible');
assert.strictEqual(f0.style.pointerEvents, 'auto');
assert.strictEqual(f0.style.zIndex, '1');
assert.strictEqual(f0.getAttribute('aria-hidden'), 'false');
assert(f0.classList.contains('active'));
assert.strictEqual(f0.getAttribute('data-hub-frame'), '1');

// 2) 切换账号 1、2 再切回 0 -> 复用既有 iframe，不重新创建，且用 visibility/pointer-events/z-index/aria-hidden 切换
selectAccount(ACCOUNTS[1], true);
selectAccount(ACCOUNTS[2], true);
assert.strictEqual(stage.children.length, 3);
assert.strictEqual(createCount, 3);
selectAccount(ACCOUNTS[0], true);
assert.strictEqual(stage.children.length, 3);
assert.strictEqual(createCount, 3);
assert.strictEqual(frameMap.get(ACCOUNTS[0].key), f0);
assert.strictEqual(els.openTab.href, ACCOUNTS[0].src);
assert.strictEqual(f0.style.visibility, 'visible');
assert.strictEqual(f0.style.pointerEvents, 'auto');
assert.strictEqual(f0.style.zIndex, '1');
assert.strictEqual(f0.getAttribute('aria-hidden'), 'false');
assert(f0.classList.contains('active'));
const f1 = frameMap.get(ACCOUNTS[1].key);
assert.strictEqual(f1.style.visibility, 'hidden');
assert.strictEqual(f1.style.pointerEvents, 'none');
assert.strictEqual(f1.style.zIndex, '0');
assert.strictEqual(f1.getAttribute('aria-hidden'), 'true');
assert(!f1.classList.contains('active'));

// 3) 继续切换到总共 7 个不同账号 -> 触发 LRU 回收最久未访问的 ACCOUNTS[1]（因 ACCOUNTS[0] 刚被访问过）
selectAccount(ACCOUNTS[3], true);
selectAccount(ACCOUNTS[4], true);
selectAccount(ACCOUNTS[5], true);
selectAccount(ACCOUNTS[6], true);
assert.strictEqual(stage.children.length, MAX_ALIVE_FRAMES);
assert.strictEqual(frameMap.size, MAX_ALIVE_FRAMES);
assert(!frameMap.has(ACCOUNTS[1].key), 'LRU victim should be ACCOUNTS[1]');
assert(frameMap.has(ACCOUNTS[0].key), 'recently visited ACCOUNTS[0] should survive');
assert.strictEqual(frameMap.get(ACCOUNTS[6].key).style.visibility, 'visible');
assert.strictEqual(frameMap.get(ACCOUNTS[6].key).getAttribute('aria-hidden'), 'false');
assert.strictEqual(frameMap.get(ACCOUNTS[0].key).style.visibility, 'hidden');
assert.strictEqual(frameMap.get(ACCOUNTS[0].key).getAttribute('aria-hidden'), 'true');

// 4) 再次访问已回收的 ACCOUNTS[1] -> 重新懒创建并回收 ACCOUNTS[2]
const beforeRe = createCount;
selectAccount(ACCOUNTS[1], true);
assert.strictEqual(createCount, beforeRe + 1);
assert.strictEqual(frameMap.size, MAX_ALIVE_FRAMES);
assert(!frameMap.has(ACCOUNTS[2].key), 'next LRU victim should be ACCOUNTS[2]');
assert(frameMap.has(ACCOUNTS[1].key));
console.log('HUB_LRU_OK');
"""
            proc = subprocess.run([node_bin, "-e", runner], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            self.assertIn("HUB_LRU_OK", proc.stdout)

    def test_hub_theme_toggle_storage_fallback_and_iframe_sync(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not available")

        with tempfile.TemporaryDirectory() as tmp:
            wx_dir = os.path.join(tmp, "wx")
            wc_dir = os.path.join(tmp, "wc")
            hub_path = os.path.join(tmp, "archive_hub.html")
            _make_archive_dir(wx_dir, platform="wechat", wxid="wxid_t0")
            _make_archive_dir(
                os.path.join(wc_dir, "1688800000009001"),
                platform="wecom",
                wxid="1688800000009001",
                messages=[("g1", "hi", 1700000010)],
            )
            hub.build_hub(hub_path=hub_path, wechat_dir=wx_dir, wecom_dir=wc_dir)
            html_text = Path(hub_path).read_text(encoding="utf-8")

            self.assertIn('id="themeToggleBtn"', html_text)
            self.assertIn(':root[data-theme="dark"]', html_text)
            self.assertIn("prefers-color-scheme: dark", html_text)
            self.assertNotIn("display:none", html_text)
            self.assertNotIn("display:block", html_text)

            m = re.search(r"<script>(.*)</script>", html_text, re.S)
            self.assertIsNotNone(m)
            assert m is not None

            runner = r"""
const assert = require('assert');
const posted = [];
function makeClassList(){
  const s = new Set();
  return {
    add(c){ s.add(c); }, remove(c){ s.delete(c); },
    contains(c){ return s.has(c); },
    toggle(c, v){ if (v) s.add(c); else s.delete(c); },
  };
}
function makeEl(tag, id){
  const attrs = {};
  const listeners = {};
  const el = {
    tag, id: id || '', className: '', textContent: '', innerHTML: '', title: '', src: '',
    style: {}, children: [], parentNode: null,
    classList: makeClassList(),
    contentWindow: tag === 'iframe' ? {
      postMessage(msg, target){ posted.push({ key: attrs['data-key'], msg, target }); },
    } : null,
    setAttribute(k, v){ attrs[k] = v; },
    getAttribute(k){ return attrs[k]; },
    removeAttribute(k){ delete attrs[k]; if (k === 'src') this.src = ''; },
    appendChild(ch){ ch.parentNode = this; this.children.push(ch); },
    remove(){ if (this.parentNode){ this.parentNode.children = this.parentNode.children.filter(x => x !== this); this.parentNode = null; } },
    addEventListener(ev, fn){ (listeners[ev] ||= []).push(fn); },
    dispatch(ev){ (listeners[ev] || []).forEach(fn => fn()); },
    querySelectorAll(){ return []; },
  };
  return el;
}
const rootAttrs = {};
const stage = makeEl('main', 'hubStage');
const themeBtn = makeEl('button', 'themeToggleBtn');
const els = {
  hubStage: stage,
  tabs: makeEl('nav', 'tabs'),
  curMeta: makeEl('span', 'curMeta'),
  openTab: makeEl('a', 'openTab'),
  themeToggleBtn: themeBtn,
};
const document = {
  title: '',
  documentElement: {
    setAttribute(k, v){ rootAttrs[k] = v; },
    getAttribute(k){ return rootAttrs[k]; },
    removeAttribute(k){ delete rootAttrs[k]; },
  },
  getElementById(id){ return els[id] || null; },
  querySelector(sel){ return sel === '.stage' ? stage : null; },
  createElement(tag){ return makeEl(tag); },
};
const localStorage = {
  getItem(){ throw new Error('SecurityError'); },
  setItem(){ throw new Error('SecurityError'); },
};
const location = { hash: '' };
const window = {
  matchMedia(){ return { matches: false, addEventListener(){} }; },
  addEventListener(){},
};
""" + m.group(1) + r"""
assert.strictEqual(themePreference, 'system');
assert.strictEqual(themeBtn.textContent, '☾ 深色');

// 懒加载第 2 个账号，切换主题应广播给全部已挂载 iframe
selectAccount(ACCOUNTS[1], true);
posted.length = 0;
themeBtn.dispatch('click');
assert.strictEqual(rootAttrs['data-theme'], 'dark');
assert.strictEqual(themeBtn.textContent, '☀ 浅色');
assert.strictEqual(posted.length, 2);
assert(posted.every(p => p.msg.type === 'wxarchive-theme' && p.msg.theme === 'dark'));

// 触发子 iframe load 事件应同步当前壳页主题
posted.length = 0;
frameMap.get(ACCOUNTS[1].key).dispatch('load');
assert.strictEqual(posted.length, 1);
assert.deepStrictEqual(posted[0].msg, { type: 'wxarchive-theme', theme: 'dark' });
console.log('HUB_THEME_OK');
"""
            proc = subprocess.run([node_bin, "-e", runner], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            self.assertIn("HUB_THEME_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
