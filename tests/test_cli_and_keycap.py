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

            buf = io.StringIO()
            with (
                mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"),
                mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"),
                mock.patch("wxarchive.keycap.sip_disabled", return_value=True),
                mock.patch("wxarchive.keycap.wechat_pid", return_value=12345),
                mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp),
                mock.patch("wxarchive.keycap.subprocess.run",
                           side_effect=subprocess.TimeoutExpired(cmd="lldb", timeout=10)),
                contextlib.redirect_stdout(buf),
            ):
                got = keycap.capture(acc, seconds=5, restart=False)

            self.assertIsNone(got)
            self.assertIn("超时", buf.getvalue())
            self.assertEqual(len(created_dirs), 1)
            self.assertFalse(os.path.exists(created_dirs[0]))

    def test_capture_rescues_valid_key_on_timeout(self) -> None:
        raw_key = bytes.fromhex("a1b2c3d4e5f60718" * 4)
        acc = SimpleNamespace(message_db="/fake/message_0.db")
        with tempfile.TemporaryDirectory() as parent_tmp:
            created_dirs: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wxcap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=parent_tmp)
                created_dirs.append(d)
                return d

            def fake_run_timeout(cmd, capture_output=True, text=True, timeout=None):
                Path(os.path.join(created_dirs[0], "keys.txt")).write_text(
                    raw_key.hex() + "\n", encoding="utf-8"
                )
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout or 10)

            with (
                mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"),
                mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"),
                mock.patch("wxarchive.keycap.sip_disabled", return_value=True),
                mock.patch("wxarchive.keycap.wechat_pid", return_value=12345),
                mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp),
                mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run_timeout),
                mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=256000),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                got = keycap.capture(acc, seconds=5, restart=False)

            self.assertEqual(got, raw_key)
            self.assertEqual(len(created_dirs), 1)
            self.assertFalse(os.path.exists(created_dirs[0]))

    def test_sip_disabled_exact_parsing(self) -> None:
        cases = [
            ("System Integrity Protection status: enabled.", False),
            ("System Integrity Protection status: disabled.", True),
            (
                "System Integrity Protection status: unknown (Custom Configuration).\n"
                "Configuration:\n"
                "\tApple Internal: disabled\n"
                "\tDebugging Restrictions: enabled\n",
                False,
            ),
            (
                "System Integrity Protection status: unknown (Custom Configuration).\n"
                "Configuration:\n"
                "\tApple Internal: disabled\n"
                "\tDebugging Restrictions: disabled\n",
                True,
            ),
            ("unknown", False),
        ]
        for text, expected in cases:
            with mock.patch("wxarchive.keycap.sip_status", return_value=text):
                self.assertEqual(keycap.sip_disabled(), expected, msg=text)

    def test_capture_aborts_on_sip_enabled_without_restarting_wechat(self) -> None:
        acc = SimpleNamespace(message_db="/fake/message_0.db")
        with (
            mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"),
            mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"),
            mock.patch("wxarchive.keycap.sip_disabled", return_value=False),
            mock.patch("wxarchive.keycap._quit_wechat") as m_quit,
            mock.patch("wxarchive.keycap._launch_wechat") as m_launch,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            got = keycap.capture(acc, seconds=5, restart=True)
        self.assertIsNone(got)
        m_quit.assert_not_called()
        m_launch.assert_not_called()

    def test_capture_rejects_invalid_seconds_and_newline_script_path(self) -> None:
        acc = SimpleNamespace(message_db="/fake/message_0.db")
        for bad_sec in (0, -1, -60, False):
            with self.assertRaises(ValueError):
                keycap.capture(acc, seconds=bad_sec)

        with (
            mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"),
            mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"),
            mock.patch("wxarchive.keycap.sip_disabled", return_value=True),
            mock.patch("wxarchive.keycap.wechat_pid", return_value=12345),
            mock.patch("wxarchive.keycap.tempfile.mkdtemp", return_value="/tmp/bad\nline"),
            mock.patch("wxarchive.keycap.os.chmod"),
            mock.patch("wxarchive.keycap.shutil.rmtree"),
        ):
            with self.assertRaises(ValueError):
                keycap.capture(acc, seconds=5, restart=False)

    def test_parse_keys_rejects_odd_length_hex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "keys.txt")
            Path(p).write_text("0" * 63 + "\n" + "a" * 64 + "\n" + "g" * 64 + "\n", encoding="utf-8")
            self.assertEqual(keycap._parse_keys(p), ["a" * 64])

    def test_quit_wechat_handles_osascript_error_and_waits_for_pid_exit(self) -> None:
        kill_calls: list[tuple[int, int]] = []
        state = {"sigterm_sent": False, "post_term_checks": 0}

        def fake_kill(pid: int, sig: int) -> None:
            kill_calls.append((pid, sig))
            if sig == 15:
                state["sigterm_sent"] = True
                return
            if sig == 0:
                if not state["sigterm_sent"]:
                    return
                state["post_term_checks"] += 1
                if state["post_term_checks"] >= 2:
                    raise ProcessLookupError

        with (
            mock.patch("wxarchive.keycap.subprocess.run", side_effect=subprocess.TimeoutExpired("osascript", 30)),
            mock.patch("wxarchive.keycap.wechat_pid", return_value=99999),
            mock.patch("wxarchive.keycap.os.kill", side_effect=fake_kill),
            mock.patch("wxarchive.keycap.time.sleep"),
        ):
            keycap._quit_wechat(99999)

        self.assertIn((99999, 15), kill_calls)
        self.assertEqual(state["post_term_checks"], 2)

    def test_wechat_and_wecom_pid_pass_uid_filter(self) -> None:
        seen_cmds: list[list[str]] = []

        def fake_run(cmd, capture_output=True, text=True, env=None, timeout=None):
            seen_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="bad\n43210\n", stderr="")

        with mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run):
            self.assertEqual(keycap.wechat_pid(), 43210)
        self.assertEqual(seen_cmds[0][:3], ["pgrep", "-u", str(os.getuid())])

        seen_cmds.clear()
        with mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=fake_run):
            self.assertEqual(wecom_keycap.wecom_pid(), 43210)
        self.assertEqual(seen_cmds[0][:3], ["pgrep", "-u", str(os.getuid())])

    def test_lldb_scripts_security_invariants(self) -> None:
        # 个人微信 LLDB 脚本：32 位 rounds（w6 / & 0xFFFFFFFF）、finally detach、0o600 原子写盘
        self.assertIn('FindRegister("w6")', keycap._LLDB_SCRIPT)
        self.assertIn("0xFFFFFFFF", keycap._LLDB_SCRIPT)
        self.assertIn("finally:", keycap._LLDB_SCRIPT)
        self.assertIn("process.Detach()", keycap._LLDB_SCRIPT)
        self.assertIn("0o600", keycap._LLDB_SCRIPT)
        self.assertIn("os.replace(", keycap._LLDB_SCRIPT)

        # 企业微信 LLDB 脚本：finally detach、end <= addr 防死循环、配额截断、0o600
        self.assertIn("finally:", wecom_keycap._LLDB_DUMP_SCRIPT)
        self.assertIn("process.Detach()", wecom_keycap._LLDB_DUMP_SCRIPT)
        self.assertIn("end <= base or end <= addr", wecom_keycap._LLDB_DUMP_SCRIPT)
        self.assertIn("min(size, MAX_BYTES - total)", wecom_keycap._LLDB_DUMP_SCRIPT)
        self.assertIn("0o600", wecom_keycap._LLDB_DUMP_SCRIPT)

    def test_wecom_capture_all_guards_timeout_newline_and_cleanup_warning(self) -> None:
        with self.assertRaises(ValueError):
            wecom_keycap.capture_all(accounts=[], max_mb=-1)

        acc = SimpleNamespace(vid="1688850000000099", message_db="/fake/m.db", profile_info_db=None)
        with (
            mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"),
            mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True),
            mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=23456),
            mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", return_value="/tmp/wecom\ninject"),
            mock.patch("wxarchive.wecom.keycap.os.chmod"),
            mock.patch("wxarchive.wecom.keycap.os.makedirs"),
            mock.patch("wxarchive.wecom.keycap.shutil.rmtree"),
        ):
            with self.assertRaises(ValueError):
                wecom_keycap.capture_all(accounts=[acc], max_mb=16)

        with tempfile.TemporaryDirectory() as parent_tmp:
            created: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wecom-cap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=parent_tmp)
                created.append(d)
                return d

            buf = io.StringIO()
            with (
                mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"),
                mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True),
                mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=23456),
                mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp),
                mock.patch("wxarchive.wecom.keycap.subprocess.run",
                           side_effect=subprocess.TimeoutExpired(cmd="lldb", timeout=300, stderr="lldb timed out")),
                mock.patch("wxarchive.wecom.keycap.shutil.rmtree", side_effect=PermissionError("busy")),
                contextlib.redirect_stdout(buf),
            ):
                got = wecom_keycap.capture_all(accounts=[acc], max_mb=16)

            self.assertEqual(got, {})
            out = buf.getvalue()
            self.assertIn("超时", out)
            self.assertIn("清理临时内存切片目录失败", out)
            self.assertIn(created[0], out)

    def test_wecom_scan_blobs_handles_bad_hex_output_nonzero_rc_and_bad_vid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_db = os.path.join(tmp, "plain.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            con.commit()
            con.close()
            plain_p1 = Path(plain_db).read_bytes()[: wecom_crypto.PAGE_SIZE]

            key = bytes.fromhex("0123456789abcdef1122334455667788")
            data_root = os.path.join(tmp, "WXWork", "Data", "1688850000000088")
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            acc = WeComAccount(
                vid="1688850000000088",
                container=tmp,
                data_root=data_root,
                profile_id="A" * 32,
                profile_dir=os.path.join(tmp, "Profiles", "A" * 32),
            )
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(key, plain_p1, 1))
            blob = os.path.join(tmp, "rw_0.bin")
            Path(blob).write_bytes(b"\x00" * 64)

            bad_acc = WeComAccount(
                vid="1688 85\n99",
                container=tmp,
                data_root=data_root,
                profile_id="A" * 32,
                profile_dir=os.path.join(tmp, "Profiles", "A" * 32),
            )
            with self.assertRaises(ValueError):
                wecom_keycap.build_scan_targets([bad_acc])

            fake_proc = subprocess.CompletedProcess(
                args=["scanner"],
                returncode=1,
                stdout=f"HIT\t{acc.vid}:db\t{'z' * 32}\nHIT\t{acc.vid}:db\t{key.hex()}\n",
                stderr="scan: partial read error\n",
            )
            buf = io.StringIO()
            with (
                mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/wecom_scan"),
                mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_proc) as m_run,
                contextlib.redirect_stdout(buf),
            ):
                found = wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp)

            self.assertEqual(found, {acc.vid: {"db_key": key.hex()}})
            self.assertIn("异常退出（rc=1）", buf.getvalue())
            self.assertIn("partial read error", buf.getvalue())
            # 确认走 --list 清单模式
            self.assertEqual(m_run.call_args[0][0][2], "--list")

    def test_wecom_c_scanner_warnings_malformed_spec_over64_and_manifest(self) -> None:
        if shutil.which("clang") is None:
            self.skipTest("clang 不可用，跳过离线 C 扫描器回归测试")

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "scanner.c")
            binp = os.path.join(tmp, "scanner")
            Path(src).write_text(wecom_keycap._SCANNER_C, encoding="utf-8")

            # 1) -Wall -Wextra -Wsign-conversion 编译 0 警告
            comp = subprocess.run(
                [
                    "clang", "-O2", "-Wall", "-Wextra", "-Wsign-conversion",
                    "-Wno-deprecated-declarations", "-lpthread", "-o", binp, src,
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(comp.returncode, 0, msg=comp.stderr)
            self.assertEqual(comp.stderr, "", msg=f"unexpected compiler warnings:\n{comp.stderr}")

            # 准备合法明文首页与第 65 个真实目标
            plain_db = os.path.join(tmp, "plain.db")
            con = sqlite3.connect(plain_db)
            con.execute("PRAGMA page_size=4096")
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            con.commit()
            con.close()
            plain_p1 = Path(plain_db).read_bytes()[: wecom_crypto.PAGE_SIZE]
            iv1_hex = wecom_crypto.page_iv(1).hex()

            real_key = bytes.fromhex("102030405060708090a0b0c0d0e0f001")
            enc_p1 = wecom_crypto.encrypt_page(real_key, plain_p1, 1)
            real_frag = enc_p1[16:24].hex()
            real_ct0 = (enc_p1[8:16] + enc_p1[24:32]).hex()

            blob = os.path.join(tmp, "blob_hit.bin")
            Path(blob).write_bytes((b"\x11" * 128) + real_key + (b"\x22" * 128))

            # 2) 非法 hex（iv / frag / ct0）必须返回非 0 并在 stderr 报错
            for name, bad_spec in (
                ("bad_iv.txt", f"{'z' * 32}\nacc:db {real_frag} {real_ct0}\n"),
                ("bad_frag.txt", f"{iv1_hex}\nacc:db {'g' * 16} {real_ct0}\n"),
                ("bad_ct0.txt", f"{iv1_hex}\nacc:db {real_frag} {'x' * 32}\n"),
            ):
                sp = os.path.join(tmp, name)
                Path(sp).write_text(bad_spec, encoding="utf-8")
                res = subprocess.run([binp, sp, blob], capture_output=True, text=True, timeout=30)
                self.assertNotEqual(res.returncode, 0, msg=name)
                self.assertTrue(res.stderr.strip(), msg=name)

            # 3) >63B 超长标签后跟合法目标：不致后续错位，仍正常命中
            long_lbl_spec = os.path.join(tmp, "long_lbl.txt")
            Path(long_lbl_spec).write_text(
                f"{iv1_hex}\n{'L' * 80} {'00' * 8} {'11' * 16}\nvalid:db {real_frag} {real_ct0}\n",
                encoding="utf-8",
            )
            res_long = subprocess.run([binp, long_lbl_spec, blob], capture_output=True, text=True, timeout=30)
            self.assertEqual(res_long.returncode, 0, msg=res_long.stderr)
            self.assertIn(f"HIT\tvalid:db\t{real_key.hex()}", res_long.stdout)

            # 4) >64 目标（第 65 个为真实目标）+ --list 多文件清单模式
            over64_lines = [iv1_hex]
            for idx in range(64):
                over64_lines.append(f"dummy_{idx}:db {'00' * 8} {'ff' * 16}")
            over64_lines.append(f"target_65:db {real_frag} {real_ct0}")
            over64_spec = os.path.join(tmp, "over64.txt")
            Path(over64_spec).write_text("\n".join(over64_lines) + "\n", encoding="utf-8")

            manifest_paths = []
            for idx in range(30):
                b = os.path.join(tmp, f"empty_{idx:03d}.bin")
                Path(b).write_bytes(b"\x00" * 64)
                manifest_paths.append(b)
            manifest_paths.append(blob)
            manifest = os.path.join(tmp, "blobs.list")
            Path(manifest).write_text("\n".join(manifest_paths) + "\n", encoding="utf-8")

            res_list = subprocess.run([binp, over64_spec, "--list", manifest], capture_output=True, text=True, timeout=30)
            self.assertEqual(res_list.returncode, 0, msg=res_list.stderr)
            self.assertIn(f"HIT\ttarget_65:db\t{real_key.hex()}", res_list.stdout)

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
