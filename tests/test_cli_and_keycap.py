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

from wxarchive import archive as archive_mod
from wxarchive import cli, keycap, paths, viewer
from wxarchive.archive import SCHEMA
from wxarchive.wecom import builder as wecom_builder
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
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=12345))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run))
                stack.enter_context(mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=256000))
                stack.enter_context(contextlib.redirect_stdout(buf))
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
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=12345))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch(
                    "wxarchive.keycap.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd="lldb", timeout=10),
                ))
                stack.enter_context(contextlib.redirect_stdout(buf))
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

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=12345))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run_timeout))
                stack.enter_context(mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=256000))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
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
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
            stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
            stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=False))
            m_quit = stack.enter_context(mock.patch("wxarchive.keycap._quit_wechat"))
            m_launch = stack.enter_context(mock.patch("wxarchive.keycap._launch_wechat"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            got = keycap.capture(acc, seconds=5, restart=True)
        self.assertIsNone(got)
        m_quit.assert_not_called()
        m_launch.assert_not_called()

    def test_capture_rejects_invalid_seconds_and_newline_script_path(self) -> None:
        acc = SimpleNamespace(message_db="/fake/message_0.db")
        for bad_sec in (0, -1, -60, False):
            with self.assertRaises(ValueError):
                keycap.capture(acc, seconds=bad_sec)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
            stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
            stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
            stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=12345))
            stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", return_value="/tmp/bad\nline"))
            stack.enter_context(mock.patch("wxarchive.keycap.os.chmod"))
            stack.enter_context(mock.patch("wxarchive.keycap.shutil.rmtree"))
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

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=subprocess.TimeoutExpired("osascript", 30)))
            stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=99999))
            stack.enter_context(mock.patch("wxarchive.keycap.os.kill", side_effect=fake_kill))
            stack.enter_context(mock.patch("wxarchive.keycap.time.sleep"))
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
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=23456))
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", return_value="/tmp/wecom\ninject"))
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.os.chmod"))
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.os.makedirs"))
            stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.rmtree"))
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
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=23456))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch(
                    "wxarchive.wecom.keycap.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd="lldb", timeout=300, stderr="lldb timed out"),
                ))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.rmtree", side_effect=PermissionError("busy")))
                stack.enter_context(contextlib.redirect_stdout(buf))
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
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/wecom_scan"))
                m_run = stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_proc))
                stack.enter_context(contextlib.redirect_stdout(buf))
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
            mock_builder.__enter__.return_value = mock_builder
            mock_builder.run.return_value = {"new": 1, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_builder.export_jsonl.return_value = 1
            mock_builder.export_markdown.return_value = 1

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=False))
                m_cap = stack.enter_context(mock.patch("wxarchive.cli.keycap.capture", return_value=b"\x01" * 32))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.best_rounds", return_value=256000))
                m_dec = stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder", return_value=mock_builder))
                m_view = stack.enter_context(mock.patch("wxarchive.cli.viewer.build", return_value=os.path.join(tmpdir, "index.html")))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc = cli.main(["--workdir", tmpdir, "run", "--no-restart", "--viewer-limit", "42"])

            self.assertEqual(rc, 0)
            m_cap.assert_called_once_with(acc, seconds=45, restart=False, verbose=False)
            m_dec.assert_called_once_with(
                acc.db_storage,
                os.path.join(tmpdir, "decrypted"),
                b"\x01" * 32,
                256000,
                only_core=True,
                prune_stale=True,
            )
            m_view.assert_called_once_with(os.path.join(tmpdir, "archive.db"), os.path.join(tmpdir, "index.html"), limit=42)

    def test_wx_decrypt_passes_only_core_and_prune_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            key_hex = "ab" * 32
            cli.save_keys(tmpdir, {"wxid_1": {"db_key": key_hex, "kdf_rounds": 64000}})
            acc = SimpleNamespace(wxid="wxid_1", message_db="/fake/msg.db", db_storage="/fake/db")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                m_dec = stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(4, [])))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc = cli.main(["--workdir", tmpdir, "decrypt"])
            self.assertEqual(rc, 0)
            m_dec.assert_called_once_with(
                acc.db_storage,
                os.path.join(tmpdir, "decrypted"),
                bytes.fromhex(key_hex),
                64000,
                only_core=True,
                prune_stale=True,
            )

    def test_wecom_key_and_export_pass_max_dump_mb_and_viewer_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            acc = SimpleNamespace(vid="v1", message_db="/fake/m.db", profile_info_db=None)
            dec_dir = Path(tmpdir) / "v1" / "decrypted" / "data"
            dec_dir.mkdir(parents=True)
            (dec_dir / "message.db").write_bytes(b"")
            mock_builder = mock.MagicMock()
            mock_builder.__enter__.return_value = mock_builder
            mock_builder.run.return_value = {"new": 0, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_builder.export_jsonl.return_value = 0
            mock_builder.export_markdown.return_value = 0

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                m_cap = stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={"v1": {"db_key": "aa" * 16}}))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc = cli.main(["-p", "wecom", "--workdir", tmpdir, "key", "--max-dump-mb", "0"])
            self.assertEqual(rc, 0)
            m_cap.assert_called_once_with([acc], max_mb=0, verbose=False)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_builder.WeComBuilder", return_value=mock_builder))
                m_view = stack.enter_context(mock.patch("wxarchive.cli.viewer.build", return_value=os.path.join(tmpdir, "v1", "index.html")))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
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
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.platform.machine", return_value="x86_64"))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="System Integrity Protection status: enabled."))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_disabled", return_value=False))
                stack.enter_context(mock.patch("wxarchive.cli.shutil.which", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[]))
                stack.enter_context(contextlib.redirect_stdout(buf))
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
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(contextlib.redirect_stdout(buf_empty))
                rc_empty = cli._wx_export(args_exp)
            self.assertEqual(rc_empty, 1)
            self.assertIn("还没有解密后的库", buf_empty.getvalue())

            # 2) decrypted/message 仅有 message_2.db（无 message_0.db）时，_wx_export 正常放行
            (dec_msg / "message_2.db").write_bytes(b"dec_shard2")
            mock_builder = mock.MagicMock()
            mock_builder.__enter__.return_value = mock_builder
            mock_builder.run.return_value = {"new": 2, "dup": 0, "media_ok": 0, "media_miss": 0, "media_skipped": 0}
            mock_builder.export_jsonl.return_value = 2
            mock_builder.export_markdown.return_value = 1
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder", return_value=mock_builder))
                stack.enter_context(mock.patch("wxarchive.cli.viewer.build", return_value=str(work / "index.html")))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                rc_ok = cli._wx_export(args_exp)
            self.assertEqual(rc_ok, 0)
            mock_builder.run.assert_called_once()

            # 3) _wx_doctor 对仅有 message_2.db 的账号展示分片数量，对无分片账号展示缺失
            acc_empty_root = base / "xwechat_files" / "wxid_empty"
            (acc_empty_root / "db_storage").mkdir(parents=True)
            acc_empty = paths.Account(root=str(acc_empty_root), container=str(base), wxid="wxid_empty")
            buf_doc = io.StringIO()
            args_doc = SimpleNamespace(workdir=str(work), wxid=None)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="disabled"))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[acc, acc_empty]))
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_doc))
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

            # -w 指向根目录且传 --vid：离线优先命中本地 archive.db，不依赖 pick_account
            args_root = SimpleNamespace(platform="wecom", workdir=tmpdir, wxid="168885123456")
            with mock.patch("wxarchive.cli.wecom_paths.pick_account", side_effect=AssertionError("should not call pick_account")):
                self.assertEqual(cli._resolve_archive_base(args_root), os.path.abspath(vid_dir))


class CliHardeningAndAtomicWriteTest(unittest.TestCase):
    """覆盖 Issue #56：NUL 拦截、CLI 容错、数值边界、离线企微路由与原子 0600/0700 写盘。"""

    def _create_sample_archive(self, tmpdir: str, extra_rows=None, extra_sessions=None) -> str:
        adb = os.path.join(tmpdir, "archive.db")
        con = sqlite3.connect(adb)
        con.executescript(SCHEMA)
        sessions = extra_sessions or [
            ("wxid_alice", "Alice", 2, 1700000000, 1700003600),
            ("wxid_bob", "Bob", 1, 1700000100, 1700000100),
        ]
        for row in sessions:
            con.execute(
                "INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES(?,?,?,?,?)",
                row,
            )
        rows = extra_rows or [
            ("u1", "wxid_alice", "Alice", "wxid_alice", "Alice", 0, 1700000000, 1, "text", "foo hello", "", "", ""),
            ("u2", "wxid_bob", "Bob", "wxid_bob", "Bob", 0, 1700000100, 1, "text", "bar world", "", "", ""),
        ]
        for uid, talker, tname, sender, sname, is_self, ts, ltype, kind, text, url, quoted, mpath in rows:
            con.execute(
                "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                " local_type, kind, text, url, quoted, media_path)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, talker, tname, sender, sname, is_self, ts, ltype, kind, text, url, quoted, mpath),
            )
            fts_text = (text or "") + ("\n" + quoted if quoted else "")
            con.execute("INSERT INTO msg_fts(text, talker_name, uid) VALUES(?,?,?)", (fts_text, tname or "", uid))
        con.commit()
        con.close()
        return adb

    def test_nul_byte_rejected_in_search_and_export_segment_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            adb = self._create_sample_archive(tmpdir)
            for bad in ("\x00", "\x00\x00\x00", "\x00hello", "foo\x00NOTEXIST"):
                buf = io.StringIO()
                args = SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None, keyword=bad, limit=30)
                with contextlib.redirect_stdout(buf):
                    rc = cli.cmd_search(args)
                self.assertEqual(rc, 1, msg=repr(bad))
                self.assertIn("NUL", buf.getvalue())

                with self.assertRaises(SystemExit) as ctx_kw:
                    archive_mod.export_segment_markdown(
                        adb, tmpdir, os.path.join(tmpdir, "out_kw.md"), keyword=bad, copy_media=False
                    )
                self.assertIn("NUL", str(ctx_kw.exception))

                with self.assertRaises(SystemExit) as ctx_tk:
                    archive_mod.export_segment_markdown(
                        adb, tmpdir, os.path.join(tmpdir, "out_tk.md"), talker=bad, copy_media=False
                    )
                self.assertIn("NUL", str(ctx_tk.exception))

    def test_load_keys_and_save_keys_security_and_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1) symlink keys.json：load_keys 与 save_keys 均拒绝
            ext_file = os.path.join(tmpdir, "outside.json")
            Path(ext_file).write_text('{"k": 1}', encoding="utf-8")
            work_sym = os.path.join(tmpdir, "w_sym")
            os.makedirs(work_sym)
            os.symlink(ext_file, os.path.join(work_sym, "keys.json"))
            with self.assertRaises(SystemExit):
                cli.load_keys(work_sym)
            with self.assertRaises(SystemExit):
                cli.save_keys(work_sym, {"wxid_1": {"db_key": "aa" * 32}})
            self.assertEqual(Path(ext_file).read_text(encoding="utf-8"), '{"k": 1}')

            # 2) 目录型 keys.json：load_keys 与 save_keys 均拒绝
            work_dir = os.path.join(tmpdir, "w_dir")
            os.makedirs(os.path.join(work_dir, "keys.json"))
            with self.assertRaises(SystemExit):
                cli.load_keys(work_dir)
            with self.assertRaises(SystemExit):
                cli.save_keys(work_dir, {"wxid_1": {"db_key": "aa" * 32}})

            # 3) 损坏 JSON 与非 dict JSON：load_keys 告警并返回 {}；save_keys 覆盖前自动生成 0o600 备份
            work_bad = os.path.join(tmpdir, "w_bad")
            os.makedirs(work_bad)
            kp = Path(work_bad) / "keys.json"
            kp.write_text("{corrupt json", encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.load_keys(work_bad), {})
            self.assertIn("告警", buf.getvalue())

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                cli.save_keys(work_bad, {"wxid_1": {"db_key": "ab" * 32, "kdf_rounds": 256000}})
            baks = [p for p in Path(work_bad).iterdir() if p.name.startswith("keys.json.bak.")]
            self.assertEqual(len(baks), 1)
            self.assertEqual(stat.S_IMODE(baks[0].stat().st_mode), 0o600)
            self.assertEqual(baks[0].read_text(encoding="utf-8"), "{corrupt json")
            self.assertIn("备份", buf2.getvalue())

            # 非 dict 顶层同样容错并备份
            kp.write_text("[1, 2, 3]", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.load_keys(work_bad), {})
                cli.save_keys(work_bad, {"wxid_2": {"db_key": "cd" * 32}})
            baks2 = [p for p in Path(work_bad).iterdir() if p.name.startswith("keys.json.bak.")]
            self.assertEqual(len(baks2), 2)

            # 4) _parse_wx_key_record 对非 dict、非法 db_key、非法 kdf_rounds 容错
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(cli._parse_wx_key_record("not-a-dict"))
                self.assertIsNone(cli._parse_wx_key_record({"db_key": "zz" * 32}))
                self.assertIsNone(cli._parse_wx_key_record({"db_key": "aa" * 16}))
                parsed_bool = cli._parse_wx_key_record({"db_key": "aa" * 32, "kdf_rounds": True})
                parsed_neg = cli._parse_wx_key_record({"db_key": "aa" * 32, "kdf_rounds": -5})
            self.assertIsNotNone(parsed_bool)
            self.assertEqual(parsed_bool[1], 256000)
            self.assertIsNotNone(parsed_neg)
            self.assertEqual(parsed_neg[1], 256000)

    def test_wx_run_aborts_when_decrypt_ok_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cli.save_keys(tmpdir, {"wxid_1": {"db_key": "11" * 32, "kdf_rounds": 256000}})
            acc = SimpleNamespace(wxid="wxid_1", message_db="/fake/msg.db", db_storage="/fake/db")
            buf = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(0, [("msg.db", "bad")])))
                m_builder = stack.enter_context(mock.patch("wxarchive.cli.archive_mod.Builder"))
                stack.enter_context(contextlib.redirect_stdout(buf))
                rc = cli.main(["--workdir", tmpdir, "run", "--no-capture"])
            self.assertEqual(rc, 1)
            m_builder.assert_not_called()
            self.assertIn("解密失败", buf.getvalue())

    def test_cmd_list_and_search_handle_extreme_ms_null_zero_timestamps_and_strip_ansi(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sessions = [
                ("wxid_bad_ts", "\x1b[31m红名\x1b[0m\r\x07\x9b2J", None, 10 ** 18, 1700000000000),
                ("wxid_null_ts", "\x1b]0;title\x07Null名", 2, None, 0),
            ]
            rows = [
                (
                    "u_huge", "wxid_bad_ts", "\x1b[31m群\x1b[0m", "s1", "\x1b]0;hack\x07张三\r",
                    0, 10 ** 18, 1, "text", "测试\x1b[2J正文\x85清理", "", "引用\x1b[32m绿色\x1b[0m", "media/a\x07.png",
                ),
                ("u_ms", "wxid_bad_ts", "毫秒群", "s2", "李四", 0, 1700000000000, 1, "text", "测试毫秒时间戳", "", "", ""),
                ("u_null", "wxid_null_ts", "空时间群", "s3", "王五", 0, None, 1, "text", "测试空时间戳", "", "", ""),
                ("u_zero", "wxid_null_ts", "零时间群", "s4", "赵六", 0, 0, 1, "text", "测试零时间戳", "", "", ""),
            ]
            self._create_sample_archive(tmpdir, extra_rows=rows, extra_sessions=sessions)

            expected_day = archive_mod._safe_fmt_ts(1700000000, "%Y-%m-%d")

            buf_list = io.StringIO()
            with contextlib.redirect_stdout(buf_list):
                rc_list = cli.cmd_list(SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None))
            self.assertEqual(rc_list, 0)
            out_list = buf_list.getvalue()
            self.assertIn("未知", out_list)
            self.assertIn(expected_day, out_list)
            self.assertNotIn("\x1b", out_list)
            self.assertNotIn("\r", out_list)
            self.assertNotIn("\x07", out_list)
            self.assertNotIn("\x9b", out_list)
            self.assertNotIn("2J", out_list)

            buf_search = io.StringIO()
            with contextlib.redirect_stdout(buf_search):
                rc_s = cli.cmd_search(SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None, keyword="测试", limit=30))
            self.assertEqual(rc_s, 0)
            out_s = buf_search.getvalue()
            self.assertIn("共 4 条", out_s)
            self.assertNotIn("[None]", out_s)
            self.assertIn("[未知]", out_s)
            self.assertIn(expected_day, out_s)
            self.assertNotIn("\x1b", out_s)
            self.assertNotIn("\r", out_s)
            self.assertNotIn("\x07", out_s)
            self.assertNotIn("\x85", out_s)

            # 歧义会话提示同样剥离 ANSI
            adb = os.path.join(tmpdir, "archive.db")
            con = sqlite3.connect(adb)
            con.execute("INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES(?,?,?,?,?)",
                        ("dup_1", "\x1b[31m项目群A\x1b[0m", 1, 1700000000, 1700000000))
            con.execute("INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES(?,?,?,?,?)",
                        ("dup_2", "\x1b]0;x\x07项目群B", 1, 1700000000, 1700000000))
            con.commit()
            con.close()
            with self.assertRaises(SystemExit) as ctx_amb:
                archive_mod.export_segment_markdown(adb, tmpdir, os.path.join(tmpdir, "amb.md"), talker="项目群")
            self.assertNotIn("\x1b", str(ctx_amb.exception))
            self.assertIn("项目群A", str(ctx_amb.exception))

    def test_corrupt_archive_db_and_cmd_md_path_conflicts_friendly_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            adb = Path(tmpdir) / "archive.db"
            adb.write_bytes(b"not a sqlite db at all")

            buf_doc = io.StringIO()
            with contextlib.redirect_stdout(buf_doc):
                cli._print_archive_summary(str(adb))
            self.assertIn("无法读取", buf_doc.getvalue())

            for fn, ns in (
                (cli.cmd_list, SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None)),
                (cli.cmd_search, SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None, keyword="a", limit=10)),
                (cli.cmd_md, SimpleNamespace(platform="wechat", workdir=tmpdir, wxid=None, talker=None,
                                             date_from=None, date_to=None, keyword=None, out=None, no_copy_media=False)),
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = fn(ns)
                self.assertEqual(rc, 1)
                self.assertIn("无法读取", buf.getvalue())

            # 重建合法库，测 --out 文件/目录及 <media_sub> 冲突
            adb.unlink()
            self._create_sample_archive(tmpdir)

            # 1) out 不以 .md 结尾但指向普通文件
            existing_file = os.path.join(tmpdir, "already_file")
            Path(existing_file).write_text("hi", encoding="utf-8")
            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1):
                rc1 = cli.cmd_md(SimpleNamespace(
                    platform="wechat", workdir=tmpdir, wxid=None, talker=None,
                    date_from=None, date_to=None, keyword=None, out=existing_file, no_copy_media=False,
                ))
            self.assertEqual(rc1, 1)
            self.assertIn("不是目录", buf1.getvalue())

            # 2) out 以 .md 结尾但指向已有目录
            existing_md_dir = os.path.join(tmpdir, "dir_named.md")
            os.makedirs(existing_md_dir)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli.cmd_md(SimpleNamespace(
                    platform="wechat", workdir=tmpdir, wxid=None, talker=None,
                    date_from=None, date_to=None, keyword=None, out=existing_md_dir, no_copy_media=False,
                ))
            self.assertEqual(rc2, 1)
            self.assertIn("目录", buf2.getvalue())

            # 3) out 为目录但其下 chat.md 已是目录
            dir_with_chat_dir = os.path.join(tmpdir, "bundle_bad_chat")
            os.makedirs(os.path.join(dir_with_chat_dir, "chat.md"))
            buf3 = io.StringIO()
            with contextlib.redirect_stdout(buf3):
                rc3 = cli.cmd_md(SimpleNamespace(
                    platform="wechat", workdir=tmpdir, wxid=None, talker=None,
                    date_from=None, date_to=None, keyword=None, out=dir_with_chat_dir, no_copy_media=False,
                ))
            self.assertEqual(rc3, 1)
            self.assertIn("目录", buf3.getvalue())

            # 4) copy_media=True 时 <media_sub> 已是普通文件
            bundle_bad_media = os.path.join(tmpdir, "bundle_bad_media")
            os.makedirs(bundle_bad_media)
            Path(bundle_bad_media, "media").write_text("file", encoding="utf-8")
            buf4 = io.StringIO()
            with contextlib.redirect_stdout(buf4):
                rc4 = cli.cmd_md(SimpleNamespace(
                    platform="wechat", workdir=tmpdir, wxid=None, talker=None,
                    date_from=None, date_to=None, keyword=None, out=bundle_bad_media, no_copy_media=False,
                ))
            self.assertEqual(rc4, 1)
            self.assertIn("不是目录", buf4.getvalue())

    def test_build_parser_numeric_bounds_and_max_media_mb_zero_unlimited(self) -> None:
        parser = cli.build_parser()
        invalid_argvs = [
            ["search", "hi", "--limit", "0"],
            ["search", "hi", "--limit", "-1"],
            ["key", "--seconds", "0"],
            ["run", "--seconds", "-60"],
            ["export", "--viewer-limit", "-1"],
            ["key", "--max-dump-mb", "-5"],
            ["export", "--max-media-mb", "-1"],
            ["run", "--max-media-mb", "-2"],
        ]
        for argv in invalid_argvs:
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit, msg=repr(argv)) as ctx:
                    parser.parse_args(argv)
            self.assertEqual(ctx.exception.code, 2, msg=repr(argv))

        ns = parser.parse_args(["export", "--max-media-mb", "0", "--viewer-limit", "0"])
        self.assertEqual(ns.max_media_mb, 0)
        self.assertEqual(ns.viewer_limit, 0)

        # 验证双端 Builder 对 max_media_mb < 0 抛 ValueError，对 0 不限体积全拷贝
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            acc_wx = paths.Account(root=str(base / "wx_acc"), container=str(base), wxid="wxid_u")
            with self.assertRaises(ValueError):
                archive_mod.Builder(acc_wx, str(base / "dec"), str(base / "out"), str(base / "out" / "a.db"), max_media_mb=-1)

            # 个人微信 Builder max_media_mb=0 拷贝非空文件不跳过
            file_dir = base / "wx_acc" / "msg" / "file" / "2023-11"
            file_dir.mkdir(parents=True)
            sample_doc = file_dir / "report.pdf"
            sample_doc.write_bytes(b"PDF" * 100)
            with archive_mod.Builder(acc_wx, str(base / "dec"), str(base / "out"),
                                     str(base / "out" / "archive.db"), max_media_mb=0) as b_wx:
                rel, src = b_wx._save_file("Msg_a:1", 1700000000, "report.pdf")
                self.assertTrue(rel)
                self.assertEqual(b_wx.stats["media_skipped"], 0)

            # 企业微信 WeComBuilder max_media_mb < 0 报错，0 不限体积全拷贝
            wc_root = base / "wc_data" / "1688850000000001"
            wc_cache = wc_root / "Caches" / "Files" / "2023-11"
            wc_cache.mkdir(parents=True)
            wc_file = wc_cache / "spec.pdf"
            wc_file.write_bytes(b"WECOM" * 100)
            acc_wc = WeComAccount(
                vid="1688850000000001", container=str(base), data_root=str(wc_root),
                profile_id="", profile_dir="",
            )
            with self.assertRaises(ValueError):
                wecom_builder.WeComBuilder(acc_wc, str(base / "wc_dec"), str(base / "wc_out"),
                                           str(base / "wc_out" / "a.db"), max_media_mb=-1)
            with wecom_builder.WeComBuilder(acc_wc, str(base / "wc_dec"), str(base / "wc_out"),
                                            str(base / "wc_out" / "archive.db"), max_media_mb=0) as b_wc:
                with mock.patch.object(b_wc.media_index, "resolve", return_value=str(wc_file)):
                    rel_wc, _src_wc = b_wc._save_media_meta(
                        "u1", {"name": "spec.pdf", "size": wc_file.stat().st_size, "hashes": [], "kind": "file"}, 1700000000,
                    )
                self.assertTrue(rel_wc)
                self.assertEqual(b_wc.stats["media_skipped"], 0)

    def test_wecom_resolve_archive_base_offline_vid_rejects_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "wecom_root"
            root.mkdir()
            # 1) 拒绝 ../evil 等非法 vid
            for bad_vid in ("../evil", "a/b", "a\\b", "..", ".", "bad\x00vid"):
                with self.assertRaises(SystemExit, msg=repr(bad_vid)):
                    cli._resolve_archive_base(SimpleNamespace(platform="wecom", workdir=str(root), wxid=bad_vid))

            # 2) 外部恶意库与软链目录 / 软链 archive.db 必须被跳过
            outside = Path(tmpdir) / "outside_acc"
            outside.mkdir()
            self._create_sample_archive(str(outside))
            os.symlink(str(outside), str(root / "sym_dir"))

            real_with_sym_db = root / "sym_db_acc"
            real_with_sym_db.mkdir()
            os.symlink(str(outside / "archive.db"), str(real_with_sym_db / "archive.db"))

            # 真实有效账号
            good_acc = root / "168885999999"
            good_acc.mkdir()
            self._create_sample_archive(str(good_acc))

            # 无 --vid 时自动扫描必须跳过 sym_dir 和 sym_db_acc，仅选中 good_acc
            chosen = cli._resolve_archive_base(SimpleNamespace(platform="wecom", workdir=str(root), wxid=None))
            self.assertEqual(chosen, os.path.abspath(str(good_acc)))

            # 指定 --vid 指向软链目录时不直接离线命中，回退 pick_account
            with mock.patch("wxarchive.cli.wecom_paths.pick_account", side_effect=SystemExit("fallback")) as m_pick:
                with self.assertRaises(SystemExit):
                    cli._resolve_archive_base(SimpleNamespace(platform="wecom", workdir=str(root), wxid="sym_dir"))
                m_pick.assert_called_once()

    def test_atomic_0600_writes_symlink_protection_existing_parent_perm_expanduser_and_md_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            out_dir = base / "wx_out"
            out_dir.mkdir(mode=0o755)
            os.chmod(out_dir, 0o755)
            adb = out_dir / "archive.db"
            acc_wx = paths.Account(root=str(base / "wx_acc"), container=str(base), wxid="wxid_p")

            # 1) archive.db 新建为 0o600，且拒绝软链 archive.db
            with archive_mod.Builder(acc_wx, str(base / "dec"), str(out_dir), str(adb)) as b:
                b.cur.execute(
                    "INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES(?,?,?,?,?)",
                    ("wxid_a", "Alice", 1, 1700000000, 1700000000),
                )
                b.cur.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                    " local_type, kind, text, url, quoted, media_path)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("u1", "wxid_a", "Alice", "wxid_a", "Alice", 0, 1700000000, 1, "text", "hello", "", "", ""),
                )
                b.con.commit()
                b.export_jsonl(str(out_dir / "export.jsonl"))
                b.export_markdown(str(out_dir / "chats.md"))
            viewer.build(str(adb), str(out_dir / "index.html"))

            for fpath in (adb, out_dir / "export.jsonl", out_dir / "chats.md", out_dir / "index.html"):
                self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600, msg=str(fpath))

            # 企业微信 chats.md 与 archive.db 同样为 0o600
            wc_out = base / "wc_out"
            wc_adb = wc_out / "archive.db"
            acc_wc = WeComAccount(
                vid="1688850000000002", container=str(base), data_root=str(base / "wc_d"),
                profile_id="", profile_dir="",
            )
            with wecom_builder.WeComBuilder(acc_wc, str(base / "wc_dec"), str(wc_out), str(wc_adb)) as bwc:
                bwc.export_markdown(str(wc_out / "chats.md"))
            self.assertEqual(stat.S_IMODE(wc_adb.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((wc_out / "chats.md").stat().st_mode), 0o600)

            # 2) 防软链覆写：archive.db / index.html / export.jsonl / chats.md / chat.md
            victim = base / "victim.txt"
            victim.write_text("KEEP_ME", encoding="utf-8")
            sym_db = base / "sym_archive.db"
            os.symlink(victim, sym_db)
            with self.assertRaises(OSError):
                archive_mod.Builder(acc_wx, str(base / "dec"), str(out_dir), str(sym_db))
            sym_html = out_dir / "sym.html"
            os.symlink(victim, sym_html)
            with self.assertRaises(OSError):
                viewer.build(str(adb), str(sym_html))
            sym_md = out_dir / "sym.md"
            os.symlink(victim, sym_md)
            with self.assertRaises(SystemExit):
                archive_mod.export_segment_markdown(str(adb), str(out_dir), str(sym_md), copy_media=False)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_ME")

            # 3) md -o <existing_dir>/notes.md 不修改既有父目录权限，且产物为 0o600
            existing_parent = base / "user_desktop"
            existing_parent.mkdir(mode=0o755)
            os.chmod(existing_parent, 0o755)
            notes_md = existing_parent / "notes.md"
            archive_mod.export_segment_markdown(str(adb), str(out_dir), str(notes_md), copy_media=False)
            self.assertEqual(stat.S_IMODE(existing_parent.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(notes_md.stat().st_mode), 0o600)

            # 4) ~ 展开与 cmd_md 默认目录 _safe_name
            fake_home = base / "fake_home"
            fake_home.mkdir()
            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
                wd = cli.workdir("~/my_wx_work")
                self.assertEqual(wd, os.path.abspath(str(fake_home / "my_wx_work")))
                self.assertEqual(stat.S_IMODE(Path(wd).stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((Path(wd) / "decrypted").stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((Path(wd) / "media").stat().st_mode), 0o700)

                shutil.copy2(str(adb), os.path.join(wd, "archive.db"))
                buf_md = io.StringIO()
                with contextlib.redirect_stdout(buf_md):
                    rc_md = cli.cmd_md(SimpleNamespace(
                        platform="wechat", workdir="~/my_wx_work", wxid=None,
                        talker="Alice", date_from=None, date_to=None, keyword=None,
                        out="~/md_tilde_out.md", no_copy_media=True,
                    ))
                self.assertEqual(rc_md, 0)
                tilde_md = fake_home / "md_tilde_out.md"
                self.assertTrue(tilde_md.is_file())
                self.assertEqual(stat.S_IMODE(tilde_md.stat().st_mode), 0o600)

                # 默认目录 tag 使用 _safe_name（不含 .. 或特殊路径分隔）
                con_t = sqlite3.connect(os.path.join(wd, "archive.db"))
                con_t.execute("INSERT INTO sessions(talker, name, msg_count, first_ts, last_ts) VALUES(?,?,?,?,?)",
                              ("t_evil", "../evil:name", 1, 1700000000, 1700000000))
                con_t.execute(
                    "INSERT INTO messages(uid, talker, talker_name, sender, sender_name, is_self, ts,"
                    " local_type, kind, text, url, quoted, media_path)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("u_e", "t_evil", "../evil:name", "t_evil", "E", 0, 1700000000, 1, "text", "hi", "", "", ""),
                )
                con_t.commit()
                con_t.close()
                buf_def = io.StringIO()
                with contextlib.redirect_stdout(buf_def):
                    rc_def = cli.cmd_md(SimpleNamespace(
                        platform="wechat", workdir="~/my_wx_work", wxid=None,
                        talker="../evil:name", date_from=None, date_to=None, keyword=None,
                        out=None, no_copy_media=True,
                    ))
                self.assertEqual(rc_def, 0)
                md_exports = Path(wd) / "md_exports"
                self.assertEqual(stat.S_IMODE(md_exports.stat().st_mode), 0o700)
                sub_dirs = list(md_exports.iterdir())
                self.assertEqual(len(sub_dirs), 1)
                expected_tag = archive_mod._safe_name("../evil:name", limit=24)
                self.assertTrue(sub_dirs[0].name.startswith(expected_tag + "_"))
                self.assertNotIn(":", sub_dirs[0].name)
                self.assertEqual(stat.S_IMODE(sub_dirs[0].stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((sub_dirs[0] / "chat.md").stat().st_mode), 0o600)


class WeComProfileKeycapAndCliHintsTest(unittest.TestCase):
    """Issue #81：企微 Profile 核心加密库（含 voice_records.db）扫描、extra_keys 增量合并与 doctor/run 提示。"""

    @staticmethod
    def _make_plain_page1(tmp: str, name: str = "plain.db") -> bytes:
        p = os.path.join(tmp, name)
        con = sqlite3.connect(p)
        con.execute("PRAGMA page_size=4096")
        con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
        con.commit()
        con.close()
        return Path(p).read_bytes()[: wecom_crypto.PAGE_SIZE]

    def test_scan_blobs_dual_vs_triple_keys_and_merge_extra_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_p1 = self._make_plain_page1(tmp)
            k_db = bytes.fromhex("11" * 16)
            k_prof = bytes.fromhex("22" * 16)
            k_voice = bytes.fromhex("33" * 16)
            k_old_extra = bytes.fromhex("44" * 16)

            vid = "1688850000000081"
            data_root = os.path.join(tmp, "WXWork", "Data", vid)
            profile_dir = os.path.join(tmp, "Documents", "Profiles", "A" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "VOICE_RECORDS"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Contact"), exist_ok=True)

            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=data_root,
                profile_id="A" * 32,
                profile_dir=profile_dir,
            )
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(k_db, plain_p1, 1))
            Path(acc.profile_info_db).write_bytes(wecom_crypto.encrypt_page(k_prof, plain_p1, 1))
            Path(acc.profile_session_db).write_bytes(wecom_crypto.encrypt_page(k_prof, plain_p1, 1))
            Path(acc.profile_contact_db).write_bytes(wecom_crypto.encrypt_page(k_prof, plain_p1, 1))
            blob = os.path.join(tmp, "rw_0.bin")
            Path(blob).write_bytes(b"\x00" * 64)

            # 1) 仅双密钥（voice_records.db 与 Info.db 同密钥）：不生成空 extra_keys
            Path(acc.profile_voice_db).write_bytes(wecom_crypto.encrypt_page(k_prof, plain_p1, 1))
            targets, _spec = wecom_keycap.build_scan_targets([acc])
            labels = [lbl for lbl, _p, _b in targets]
            self.assertIn(f"{vid}:db", labels)
            self.assertIn(f"{vid}:prof", labels)
            self.assertIn(f"{vid}:voice", labels)
            self.assertIn(f"{vid}:psess", labels)
            self.assertIn(f"{vid}:pcont", labels)
            self.assertTrue(all(len(lbl.encode("utf-8")) < 64 for lbl in labels))

            fake_proc_dual = subprocess.CompletedProcess(
                args=["scanner"],
                returncode=0,
                stdout=f"HIT\t{vid}:db\t{k_db.hex()}\nHIT\t{vid}:prof\t{k_prof.hex()}\n",
                stderr="",
            )
            with mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/wecom_scan"), \
                 mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_proc_dual):
                found_dual = wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp)
            self.assertEqual(found_dual, {vid: {"db_key": k_db.hex(), "profile_key": k_prof.hex()}})
            self.assertNotIn("extra_keys", found_dual[vid])

            # 2) 三把不同密钥：voice_records.db 使用独立密钥 k_voice，写入 extra_keys
            Path(acc.profile_voice_db).write_bytes(wecom_crypto.encrypt_page(k_voice, plain_p1, 1))
            fake_proc_triple = subprocess.CompletedProcess(
                args=["scanner"],
                returncode=0,
                stdout=(
                    f"HIT\t{vid}:voice\t{k_voice.hex()}\n"
                    f"HIT\t{vid}:db\t{k_db.hex()}\n"
                    f"HIT\t{vid}:prof\t{k_prof.hex()}\n"
                ),
                stderr="",
            )
            with mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/wecom_scan"), \
                 mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_proc_triple):
                found_triple = wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp)
            self.assertEqual(
                found_triple,
                {
                    vid: {
                        "db_key": k_db.hex(),
                        "profile_key": k_prof.hex(),
                        "extra_keys": [k_voice.hex()],
                    }
                },
            )

            # 3) _wecom_merge_captured_keys 增量保留历史 extra_keys，不丢旧密钥
            wc_root = os.path.join(tmp, "wecom_data")
            cli.save_keys(wc_root, {
                vid: {
                    "db_key": k_db.hex(),
                    "profile_key": k_prof.hex(),
                    "extra_keys": [k_old_extra.hex()],
                }
            })
            merged = cli._wecom_merge_captured_keys(wc_root, found_triple)
            self.assertEqual(merged[vid]["db_key"], k_db.hex())
            self.assertEqual(merged[vid]["profile_key"], k_prof.hex())
            self.assertEqual(merged[vid]["extra_keys"], [k_old_extra.hex(), k_voice.hex()])

            # 4) SimpleNamespace 测试桩（仅含部分属性）兼容 build_scan_targets
            stub = SimpleNamespace(vid=vid, message_db=acc.message_db)
            stub_targets, _ = wecom_keycap.build_scan_targets([stub])
            self.assertEqual([lbl for lbl, _p, _b in stub_targets], [f"{vid}:db"])

    def test_wecom_doctor_and_run_missing_profile_db_hints_and_capture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_p1 = self._make_plain_page1(tmp)
            k_db = bytes.fromhex("aa" * 16)
            k_voice = bytes.fromhex("bb" * 16)
            vid = "1688850000000082"
            data_root = os.path.join(tmp, "WXWork", "Data", vid)
            profile_dir = os.path.join(tmp, "Documents", "Profiles", "B" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "VOICE_RECORDS"), exist_ok=True)
            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=data_root,
                profile_id="B" * 32,
                profile_dir=profile_dir,
            )
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(k_db, plain_p1, 1))
            Path(acc.profile_voice_db).write_bytes(wecom_crypto.encrypt_page(k_voice, plain_p1, 1))

            wc_root = os.path.join(tmp, "wecom_data")
            cli.save_keys(wc_root, {vid: {"db_key": k_db.hex()}})

            # 1) _wecom_doctor 明确提示 VOICE_RECORDS/voice_records.db 缺少密钥并给出补抓指引
            buf_doc = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.wecom_pid", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="enabled"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                stack.enter_context(contextlib.redirect_stdout(buf_doc))
                rc_doc = cli._wecom_doctor(SimpleNamespace(workdir=wc_root, wxid=None))
            self.assertEqual(rc_doc, 0)
            out_doc = buf_doc.getvalue()
            self.assertIn("VOICE_RECORDS/voice_records.db", out_doc)
            self.assertIn("wxarchive -p wecom key", out_doc)

            # 2) _wecom_run 未传 --no-capture 时触发在线补抓；即使未新增命中，主库仍有效则告警后继续完成归档
            buf_run = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                m_cap = stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={}))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [("profile/VOICE_RECORDS/voice_records.db", "badkey")])))
                stack.enter_context(mock.patch("wxarchive.cli._wecom_export_one", return_value=0))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_run))
                rc_run = cli._wecom_run(SimpleNamespace(
                    workdir=wc_root, wxid=None, all=False, no_capture=False,
                    max_dump_mb=1536, max_media_mb=50, viewer_limit=0,
                ))
            self.assertEqual(rc_run, 0)
            m_cap.assert_called_once()
            out_run = buf_run.getvalue()
            self.assertIn("告警", out_run)
            self.assertIn("VOICE_RECORDS/voice_records.db", out_run)

            # 3) _wecom_run 补抓时 capture_all 抛出 SystemExit / RuntimeError / OSError，仍应告警并继续完成主库归档
            for exc in (
                SystemExit("未检测到运行中的企业微信进程"),
                RuntimeError("lldb attach failed"),
                OSError("lldb not found"),
            ):
                buf_err = io.StringIO()
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                    stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                    m_cap_err = stack.enter_context(
                        mock.patch("wxarchive.cli.wecom_keycap.capture_all", side_effect=exc)
                    )
                    m_dec = stack.enter_context(
                        mock.patch(
                            "wxarchive.cli.wecom_crypto.decrypt_account",
                            return_value=(1, [("profile/VOICE_RECORDS/voice_records.db", "badkey")]),
                        )
                    )
                    m_exp = stack.enter_context(mock.patch("wxarchive.cli._wecom_export_one", return_value=0))
                    stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                    stack.enter_context(contextlib.redirect_stdout(buf_err))
                    rc_err = cli._wecom_run(SimpleNamespace(
                        workdir=wc_root, wxid=None, all=False, no_capture=False,
                        max_dump_mb=1536, max_media_mb=50, viewer_limit=0,
                    ))
                self.assertEqual(rc_err, 0)
                m_cap_err.assert_called_once()
                m_dec.assert_called_once()
                m_exp.assert_called_once()
                out_err = buf_err.getvalue()
                self.assertIn("告警", out_err)
                self.assertIn(str(exc), out_err)
                self.assertIn("VOICE_RECORDS/voice_records.db", out_err)


class WeComDiagnosticsLoggingTest(unittest.TestCase):
    """Issue #89：企业微信取钥与自检默认关键告警、-v/--verbose 脱敏诊断与防泄密断言。"""

    @staticmethod
    def _make_plain_page1(tmp: str, name: str = "plain.db", bad_root_byte: bool = False) -> bytes:
        p = os.path.join(tmp, name)
        con = sqlite3.connect(p)
        con.execute("PRAGMA page_size=4096")
        con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
        con.execute("INSERT INTO t(id, body) VALUES(1, 'SUPER_SECRET_CHAT_CONTENT_999')")
        con.commit()
        con.close()
        raw = bytearray(Path(p).read_bytes()[: wecom_crypto.PAGE_SIZE])
        if bad_root_byte:
            # 保持 SQLite header 与 offset 16..24 合法，但将 B-tree 根页类型字节置为非法值 0x7F
            raw[100] = 0x7F
        return bytes(raw)

    def test_build_parser_verbose_flag_for_four_subcommands(self) -> None:
        parser = cli.build_parser()
        for cmd in ("doctor", "key", "decrypt", "run"):
            ns_default = parser.parse_args(["-p", "wecom", cmd])
            self.assertFalse(ns_default.verbose, msg=cmd)
            ns_short = parser.parse_args(["-p", "wecom", cmd, "-v"])
            self.assertTrue(ns_short.verbose, msg=cmd)
            ns_long = parser.parse_args(["-p", "wecom", cmd, "--verbose"])
            self.assertTrue(ns_long.verbose, msg=cmd)

    def test_lldb_script_stats_and_capture_all_truncation_warning_and_verbose(self) -> None:
        rendered = wecom_keycap._LLDB_DUMP_SCRIPT.format(outdir="/tmp/d", max_mb=128)
        compile(rendered, "<wecom_lldb>", "exec")
        for token in (
            "rw_total=",
            "truncated=",
            "skipped_large=",
            "read_fail=",
            "WECOM_READ_ERR first=",
        ):
            self.assertIn(token, rendered)

        with tempfile.TemporaryDirectory() as parent_tmp:
            created: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wecom-cap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=parent_tmp)
                created.append(d)
                return d

            def fake_lldb_run(cmd, capture_output=True, text=True, timeout=None):
                dump_dir = os.path.join(created[-1], "regions")
                Path(os.path.join(dump_dir, "rw_0000_1000.bin")).write_bytes(b"\x00" * 64)
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        "WECOM_READ_ERR first=memory read failed for 0x2000\n"
                        "WECOM_DUMP_DONE regions=12 rw_total=30 mb=1536.0 truncated=1 skipped_large=2 read_fail=3\n"
                    ),
                    stderr="",
                )

            acc = SimpleNamespace(vid="1688850000000089", message_db="/nonexistent/m.db")

            # 默认模式：触顶截断必须输出告警与 --max-dump-mb 0 建议
            buf_def = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=45678))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=fake_lldb_run))
                m_scan = stack.enter_context(mock.patch("wxarchive.wecom.keycap.scan_blobs_for_keys", return_value={}))
                stack.enter_context(contextlib.redirect_stdout(buf_def))
                wecom_keycap.capture_all(accounts=[acc], max_mb=1536, verbose=False)
            out_def = buf_def.getvalue()
            self.assertIn("触顶上限", out_def)
            self.assertIn("--max-dump-mb 0", out_def)
            self.assertNotIn("[诊断] LLDB 导出统计", out_def)
            self.assertEqual(m_scan.call_args.kwargs.get("verbose"), False)

            # -v 模式：额外打印完整 LLDB 导出统计与 ReadMemory 首条错误
            buf_v = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wx_keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.wecom_pid", return_value=45678))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.wecom.keycap.subprocess.run", side_effect=fake_lldb_run))
                m_scan_v = stack.enter_context(mock.patch("wxarchive.wecom.keycap.scan_blobs_for_keys", return_value={}))
                stack.enter_context(contextlib.redirect_stdout(buf_v))
                wecom_keycap.capture_all(accounts=[acc], max_mb=1536, verbose=True)
            out_v = buf_v.getvalue()
            self.assertIn("[诊断] LLDB 导出统计", out_v)
            self.assertIn("可写段总数=30", out_v)
            self.assertIn("跳过超256MB大段=2", out_v)
            self.assertIn("ReadMemory失败=3", out_v)
            self.assertIn("memory read failed for 0x2000", out_v)
            self.assertEqual(m_scan_v.call_args.kwargs.get("verbose"), True)

    def test_scan_blobs_missed_targets_verify_reject_count_and_no_key_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_ok = self._make_plain_page1(tmp, "ok.db", bad_root_byte=False)
            plain_bad_root = self._make_plain_page1(tmp, "bad_root.db", bad_root_byte=True)

            k_db = bytes.fromhex("1234567890abcdef1234567890abcdef")
            k_voice_rej = bytes.fromhex("fedcba0987654321fedcba0987654321")
            k_miss = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")

            vid = "1688850000000089"
            data_root = os.path.join(tmp, "WXWork", "Data", vid)
            profile_dir = os.path.join(tmp, "Documents", "Profiles", "C" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "VOICE_RECORDS"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Contact"), exist_ok=True)

            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=data_root,
                profile_id="C" * 32,
                profile_dir=profile_dir,
            )
            # db 正常命中；prof 用与 db 同密钥测试交叉补验；voice 首块匹配但根页字节非法被 verify_key_bytes 拒收；psess 缺失；pcont 未命中
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(k_db, plain_ok, 1))
            Path(acc.profile_info_db).write_bytes(wecom_crypto.encrypt_page(k_db, plain_ok, 1))
            Path(acc.profile_voice_db).write_bytes(wecom_crypto.encrypt_page(k_voice_rej, plain_bad_root, 1))
            Path(acc.profile_contact_db).write_bytes(wecom_crypto.encrypt_page(k_miss, plain_ok, 1))

            blob = os.path.join(tmp, "rw_0.bin")
            Path(blob).write_bytes(b"\x00" * 64)

            fake_proc = subprocess.CompletedProcess(
                args=["scanner"],
                returncode=0,
                stdout=(
                    f"HIT\t{vid}:db\t{k_db.hex()}\n"
                    f"HIT\t{vid}:voice\t{k_voice_rej.hex()}\n"
                ),
                stderr="",
            )

            # 1) 默认模式：列出未命中目标库标签，绝不输出任何 32 位密钥明文
            buf_def = io.StringIO()
            with mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/scan"), \
                 mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_proc), \
                 contextlib.redirect_stdout(buf_def):
                found_def = wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp, verbose=False)
            self.assertEqual(found_def, {vid: {"db_key": k_db.hex(), "profile_key": k_db.hex()}})
            out_def = buf_def.getvalue()
            self.assertIn("未在进程内存中命中密钥", out_def)
            self.assertIn(f"{vid}:voice", out_def)
            self.assertIn(f"{vid}:pcont", out_def)
            self.assertNotIn(f"{vid}:prof", out_def)  # 交叉补验已命中
            for secret in (k_db.hex(), k_voice_rej.hex(), k_miss.hex()):
                self.assertNotIn(secret, out_def.lower())

            # 2) -v 模式：打印目标进表/跳过原因、verify_key_bytes 拒收计数、交叉补验结果与未命中明细，绝不泄露密钥
            buf_v = io.StringIO()
            with mock.patch("wxarchive.wecom.keycap.compile_scanner", return_value="/fake/scan"), \
                 mock.patch("wxarchive.wecom.keycap.subprocess.run", return_value=fake_proc), \
                 contextlib.redirect_stdout(buf_v):
                found_v = wecom_keycap.scan_blobs_for_keys([acc], [blob], tmp, verbose=True)
            self.assertEqual(found_v, found_def)
            out_v = buf_v.getvalue()
            self.assertIn("已加入扫描表", out_v)
            self.assertIn("跳过（文件不存在）", out_v)
            self.assertIn("verify_key_bytes 拒收 1 次", out_v)
            self.assertIn(f"{vid}:voice x1", out_v)
            self.assertIn(f"交叉补验新增命中 1 个：{vid}:prof", out_v)
            self.assertIn("未命中目标库明细", out_v)
            for secret in (k_db.hex(), k_voice_rej.hex(), k_miss.hex()):
                self.assertNotIn(secret, out_v.lower())
            self.assertNotIn("SUPER_SECRET_CHAT_CONTENT_999", out_v)

    def test_wecom_doctor_key_decrypt_run_verbose_diagnostics_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain_ok = self._make_plain_page1(tmp, "ok.db", bad_root_byte=False)
            plain_bad_root = self._make_plain_page1(tmp, "bad_root.db", bad_root_byte=True)
            k_db = bytes.fromhex("11223344556677889900aabbccddeeff")
            k_other = bytes.fromhex("ffeeddccbbaa00998877665544332211")

            vid = "1688850000000090"
            data_root = os.path.join(tmp, "WXWork", "Data", vid)
            profile_dir = os.path.join(tmp, "Documents", "Profiles", "D" * 32)
            os.makedirs(os.path.join(data_root, "Data"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "Messages1"), exist_ok=True)
            os.makedirs(os.path.join(profile_dir, "VOICE_RECORDS"), exist_ok=True)

            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=data_root,
                profile_id="D" * 32,
                profile_dir=profile_dir,
            )
            Path(acc.message_db).write_bytes(wecom_crypto.encrypt_page(k_db, plain_ok, 1))
            Path(acc.message_db + "-wal").write_bytes(b"\x00" * 128)
            Path(acc.profile_info_db).write_bytes(wecom_crypto.encrypt_page(k_other, plain_ok, 1))
            Path(acc.profile_voice_db).write_bytes(wecom_crypto.encrypt_page(k_db, plain_bad_root, 1))

            wc_root = os.path.join(tmp, "wecom_data")
            cli.save_keys(wc_root, {vid: {"db_key": k_db.hex()}})

            # 1) _wecom_doctor -v：展示逐库诊断、首块不匹配与整页校验拒收，且绝不泄露 32 位密钥明文
            buf_doc = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.wecom_pid", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="enabled"))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                stack.enter_context(contextlib.redirect_stdout(buf_doc))
                rc_doc = cli._wecom_doctor(SimpleNamespace(workdir=wc_root, wxid=None, verbose=True))
            self.assertEqual(rc_doc, 0)
            out_doc = buf_doc.getvalue()
            self.assertIn("[诊断] 核心库逐库检查", out_doc)
            self.assertIn("data/message.db", out_doc)
            self.assertIn("WAL=有(128B)", out_doc)
            self.assertIn("first_block_mismatch", out_doc)
            self.assertIn("full_page_rejected", out_doc)
            for secret in (k_db.hex(), k_other.hex()):
                self.assertNotIn(secret, out_doc.lower())
            self.assertNotIn("SUPER_SECRET_CHAT_CONTENT_999", out_doc)

            # 2) _wecom_key 默认与 -v：默认补齐未命中目标库提示，-v 透传给 capture_all 并输出逐库诊断
            buf_key = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                m_cap = stack.enter_context(
                    mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={vid: {"db_key": k_db.hex()}})
                )
                stack.enter_context(contextlib.redirect_stdout(buf_key))
                rc_key = cli._wecom_key(SimpleNamespace(workdir=wc_root, wxid=None, max_dump_mb=1536, verbose=True))
            self.assertEqual(rc_key, 0)
            m_cap.assert_called_once_with([acc], max_mb=1536, verbose=True)
            out_key = buf_key.getvalue()
            self.assertIn("仍有未命中目标库", out_key)
            self.assertIn("VOICE_RECORDS/voice_records.db", out_key)
            self.assertIn("[诊断] 核心库逐库检查", out_key)
            for secret in (k_db.hex(), k_other.hex()):
                self.assertNotIn(secret, out_key.lower())

            # 3) _wecom_decrypt -v：输出逐库脱敏诊断
            buf_dec = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [("profile/VOICE_RECORDS/voice_records.db", "badkey")])))
                stack.enter_context(contextlib.redirect_stdout(buf_dec))
                rc_dec = cli._wecom_decrypt(SimpleNamespace(workdir=wc_root, wxid=None, all=False, verbose=True))
            self.assertEqual(rc_dec, 0)
            out_dec = buf_dec.getvalue()
            self.assertIn("[诊断] 核心库逐库检查", out_dec)
            self.assertIn("full_page_rejected", out_dec)
            for secret in (k_db.hex(), k_other.hex()):
                self.assertNotIn(secret, out_dec.lower())

            # 4) _wecom_run -v：透传 verbose=True 给 capture_all 并输出逐库诊断
            buf_run = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.find_accounts", return_value=[acc]))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_paths.pick_account", return_value=acc))
                m_cap_run = stack.enter_context(mock.patch("wxarchive.cli.wecom_keycap.capture_all", return_value={}))
                stack.enter_context(mock.patch("wxarchive.cli.wecom_crypto.decrypt_account", return_value=(1, [])))
                stack.enter_context(mock.patch("wxarchive.cli._wecom_export_one", return_value=0))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_run))
                rc_run = cli._wecom_run(SimpleNamespace(
                    workdir=wc_root, wxid=None, all=False, no_capture=False,
                    max_dump_mb=1536, max_media_mb=50, viewer_limit=0, verbose=True,
                ))
            self.assertEqual(rc_run, 0)
            m_cap_run.assert_called_once_with([acc], max_mb=1536, verbose=True)
            out_run = buf_run.getvalue()
            self.assertIn("[诊断] 核心库逐库检查", out_run)
            for secret in (k_db.hex(), k_other.hex()):
                self.assertNotIn(secret, out_run.lower())


class WeChatDiagnosticsAndLoggingTest(unittest.TestCase):
    """验证个人微信取钥、自检与解密的关键报错默认曝光与 -v 脱敏诊断输出（Issue #90）。"""

    @staticmethod
    def _make_encrypted_wx_db(db_path: str, raw_key: bytes, rounds: int = 4000, flip_hmac: bool = False) -> None:
        from Crypto.Cipher import AES
        from Crypto.Hash import SHA512
        from Crypto.Protocol.KDF import PBKDF2
        import hashlib
        import hmac
        import struct
        from wxarchive import sqlcipher as sc

        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        plain_tmp = db_path + ".plain.tmp"
        con = sqlite3.connect(plain_tmp)
        con.execute("PRAGMA page_size=4096")
        con.execute("CREATE TABLE msg(id INTEGER PRIMARY KEY, body TEXT)")
        con.execute("INSERT INTO msg(body) VALUES ('WX_SUPER_SECRET_CHAT_90')")
        con.commit()
        con.close()
        raw = bytearray(Path(plain_tmp).read_bytes())
        os.unlink(plain_tmp)
        raw[20] = sc.RES
        raw[105:107] = (sc.PAGE - sc.RES).to_bytes(2, "big")
        page1 = bytes(raw[: sc.PAGE])

        salt = b"WXDIAGNOSTICSALT"
        enc_key = PBKDF2(raw_key, salt, 32, count=rounds, hmac_hash_module=SHA512)
        mac_salt = bytes(b ^ 0x3A for b in salt)
        mac_key = PBKDF2(enc_key, mac_salt, 32, count=2, hmac_hash_module=SHA512)
        iv = b"\x11" * 16
        ct = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(page1[sc.SALT : sc.PAGE - sc.RES])
        payload_and_iv = ct + iv
        mac = bytearray(hmac.new(mac_key, payload_and_iv + struct.pack("<I", 1), hashlib.sha512).digest())
        if flip_hmac:
            mac[-1] ^= 0xFF
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        Path(db_path).write_bytes(salt + payload_and_iv + bytes(mac))

    def test_lldb_script_contains_skip_counters_and_no_locations_warn(self) -> None:
        script = keycap._LLDB_SCRIPT
        for token in (
            "skip_reg",
            "skip_len",
            "skip_mem",
            "warn=no_locations",
            "proc_event=crashed",
            "proc_event=exited",
            "end=%s",
            "hx[:8]",
        ):
            self.assertIn(token, script)

    def test_capture_surfaces_nonzero_rc_stderr_locs0_and_proc_crash_even_with_wxcap(self) -> None:
        acc = SimpleNamespace(message_db="/nonexistent/message_0.db")
        with tempfile.TemporaryDirectory() as parent_tmp:
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wxcap-") -> str:
                return orig_mkdtemp(prefix=prefix, dir=parent_tmp)

            def fake_run_err(cmd, capture_output=True, text=True, timeout=None):
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    stdout=(
                        "WXCAP breakpoint id=1 locs=0\n"
                        "WXCAP warn=no_locations symbol=CCKeyDerivationPBKDF\n"
                        "WXCAP proc_event=crashed\n"
                        "WXCAP detached hits=0 keys=0 skip_reg=0 skip_len=0 skip_mem=0 end=crashed\n"
                    ),
                    stderr="error: attach failed: process exited during attach\n",
                )

            buf = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=12345))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run_err))
                stack.enter_context(contextlib.redirect_stdout(buf))
                got = keycap.capture(acc, seconds=5, restart=False, verbose=False)

            self.assertIsNone(got)
            out = buf.getvalue()
            # 即使 stdout 含 WXCAP 行，仍必须曝光非零退出码、stderr error:、locs=0 与崩溃告警
            self.assertIn("异常退出（rc=1）", out)
            self.assertIn("error: attach failed: process exited during attach", out)
            self.assertIn("locs=0", out)
            self.assertIn("异常崩溃（crashed）", out)

    def test_capture_verbose_diagnostics_redacted_no_full_key(self) -> None:
        raw_real = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90" * 2)
        raw_wrong = bytes.fromhex("11223344556677889900aabbccddeeff" * 2)
        raw_short = bytes.fromhex("deadbeefcafebabe")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "message_0.db")
            self._make_encrypted_wx_db(db_path, raw_real, rounds=4000, flip_hmac=True)
            Path(db_path + "-wal").write_bytes(b"\x00" * 64)
            acc = SimpleNamespace(message_db=db_path)

            created_dirs: list[str] = []
            orig_mkdtemp = tempfile.mkdtemp

            def fake_mkdtemp(prefix: str = "wxcap-") -> str:
                d = orig_mkdtemp(prefix=prefix, dir=tmp)
                created_dirs.append(d)
                return d

            def fake_run(cmd, capture_output=True, text=True, timeout=None):
                out_file = os.path.join(created_dirs[-1], "keys.txt")
                Path(out_file).write_text(
                    "\n".join([raw_short.hex(), raw_wrong.hex(), raw_real.hex()]) + "\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        "WXCAP breakpoint id=1 locs=2\n"
                        "WXCAP proc_event=exited status=0\n"
                        "WXCAP detached hits=5 keys=3 skip_reg=1 skip_len=2 skip_mem=1 end=exited\n"
                    ),
                    stderr="",
                )

            buf = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.keycap.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.keycap.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.keycap.wechat_pid", return_value=12345))
                stack.enter_context(mock.patch("wxarchive.keycap.tempfile.mkdtemp", side_effect=fake_mkdtemp))
                stack.enter_context(mock.patch("wxarchive.keycap.subprocess.run", side_effect=fake_run))
                stack.enter_context(mock.patch("wxarchive.keycap._DEFAULT_KDF_ROUNDS", (4000,)))
                stack.enter_context(mock.patch("wxarchive.keycap.sqlcipher.best_rounds", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf))
                got = keycap.capture(acc, seconds=5, restart=False, verbose=True)

            self.assertIsNone(got)
            out = buf.getvalue()
            self.assertIn("[诊断] 断点统计", out)
            self.assertIn("寄存器缺失=1", out)
            self.assertIn("长度/指针无效=2", out)
            self.assertIn("读内存失败=1", out)
            self.assertIn("提前退出（exited", out)
            self.assertIn("WAL=有(64B)", out)
            self.assertIn("候选 #1（8 B", out)
            self.assertIn("4000→badkey", out)
            self.assertIn("4000→hmac_fail", out)
            # 严禁泄露任何 64 位完整密钥明文与聊天正文
            self.assertNotIn(raw_real.hex(), out.lower())
            self.assertNotIn(raw_wrong.hex(), out.lower())
            self.assertNotIn("WX_SUPER_SECRET_CHAT_90", out)

    def test_wx_doctor_key_decrypt_run_verbose_and_redaction(self) -> None:
        raw_real = bytes.fromhex("0123456789abcdef0123456789abcdef" * 2)
        raw_wrong = bytes.fromhex("fedcba9876543210fedcba9876543210" * 2)

        with tempfile.TemporaryDirectory() as tmp:
            acc_root = os.path.join(tmp, "wxid_diag")
            db_storage = os.path.join(acc_root, "db_storage")
            msg0 = os.path.join(db_storage, "message", "message_0.db")
            contact = os.path.join(db_storage, "contact", "contact.db")
            session = os.path.join(db_storage, "session", "session.db")

            self._make_encrypted_wx_db(msg0, raw_real, rounds=4000, flip_hmac=True)
            Path(msg0 + "-wal").write_bytes(b"\x00" * 96)
            self._make_encrypted_wx_db(contact, raw_real, rounds=4000, flip_hmac=False)
            os.makedirs(os.path.dirname(session), exist_ok=True)
            Path(session).write_bytes(b"\x42" * 512)  # truncated

            acc = paths.Account(wxid="wxid_diag", root=acc_root, container=tmp)
            work = os.path.join(tmp, "work")
            cli.save_keys(work, {"wxid_diag": {"db_key": raw_real.hex(), "kdf_rounds": 4000}})

            # 1) _wx_doctor -v：展示体量、加密形态、WAL 状态与 hmac_fail / truncated 细分原因，不泄露 64 位密钥
            buf_doc = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_app", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.platform.machine", return_value="arm64"))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_status", return_value="disabled"))
                stack.enter_context(mock.patch("wxarchive.cli.keycap.sip_disabled", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.shutil.which", return_value="/usr/bin/lldb"))
                stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[acc]))
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_doc))
                rc_doc = cli._wx_doctor(SimpleNamespace(workdir=work, wxid=None, verbose=True))
            self.assertEqual(rc_doc, 0)
            out_doc = buf_doc.getvalue()
            self.assertIn("[诊断] 核心库逐库检查", out_doc)
            self.assertIn("message/message_0.db", out_doc)
            self.assertIn("WAL=有(96B)", out_doc)
            self.assertIn("hmac_fail", out_doc)
            self.assertIn("contact/contact.db", out_doc)
            self.assertIn("校验通过（ok）", out_doc)
            self.assertIn("session/session.db", out_doc)
            self.assertIn("truncated", out_doc)
            self.assertNotIn(raw_real.hex(), out_doc.lower())
            self.assertNotIn("WX_SUPER_SECRET_CHAT_90", out_doc)

            # 2) _wx_key -v：透传 verbose=True 给 keycap.capture
            buf_key = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                m_cap = stack.enter_context(mock.patch("wxarchive.cli.keycap.capture", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_key))
                rc_key = cli._wx_key(SimpleNamespace(workdir=work, wxid=None, seconds=10, no_restart=True, verbose=True))
            self.assertEqual(rc_key, 1)
            m_cap.assert_called_once_with(acc, seconds=10, restart=False, verbose=True)
            self.assertIn("[诊断] 核心库逐库检查", buf_key.getvalue())

            # 3) _wx_decrypt -v：缓存密钥失效时输出脱敏诊断且不泄露密钥明文
            cli.save_keys(work, {"wxid_diag": {"db_key": raw_wrong.hex(), "kdf_rounds": 4000}})
            buf_dec = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(contextlib.redirect_stdout(buf_dec))
                rc_dec = cli._wx_decrypt(SimpleNamespace(workdir=work, wxid=None, verbose=True))
            self.assertEqual(rc_dec, 1)
            out_dec = buf_dec.getvalue()
            self.assertIn("[诊断] 核心库逐库检查", out_dec)
            self.assertIn("badkey", out_dec)
            self.assertNotIn(raw_wrong.hex(), out_dec.lower())

            # 4) _wx_run -v：透传 verbose=True 给 keycap.capture
            buf_run = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                m_cap_run = stack.enter_context(mock.patch("wxarchive.cli.keycap.capture", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_run))
                rc_run = cli._wx_run(SimpleNamespace(
                    workdir=work, wxid=None, seconds=12, no_restart=True, no_capture=False,
                    max_media_mb=50, viewer_limit=0, verbose=True,
                ))
            self.assertEqual(rc_run, 1)
            m_cap_run.assert_called_once_with(acc, seconds=12, restart=False, verbose=True)
            self.assertIn("[诊断] 核心库逐库检查", buf_run.getvalue())
            self.assertNotIn(raw_wrong.hex(), buf_run.getvalue().lower())


class SkipNoopExportCliTest(unittest.TestCase):
    """验证 _wx_export / _wx_run / _wecom_export_one 的零变更跳过与重生成触发条件。"""

    def _init_wx_decrypted(self, work_dir: str, acc: paths.Account, talker: str, msg_text: str) -> None:
        dec = Path(work_dir) / "decrypted"
        (dec / "contact").mkdir(parents=True, exist_ok=True)
        (dec / "session").mkdir(parents=True, exist_ok=True)
        (dec / "message").mkdir(parents=True, exist_ok=True)

        ccon = sqlite3.connect(str(dec / "contact" / "contact.db"))
        ccon.execute("CREATE TABLE IF NOT EXISTS contact(username TEXT, remark TEXT, nick_name TEXT)")
        ccon.execute("DELETE FROM contact")
        ccon.execute("INSERT INTO contact VALUES(?,?,?)", (acc.wxid, "", "Me"))
        ccon.execute("INSERT INTO contact VALUES(?,?,?)", (talker, "Alice", "Alice"))
        ccon.commit()
        ccon.close()

        scon = sqlite3.connect(str(dec / "session" / "session.db"))
        scon.execute("CREATE TABLE IF NOT EXISTS SessionTable(username TEXT)")
        scon.execute("DELETE FROM SessionTable")
        scon.execute("INSERT INTO SessionTable VALUES(?)", (talker,))
        scon.commit()
        scon.close()

        tbl = "Msg_" + acc.md5(talker)
        mcon = sqlite3.connect(str(dec / "message" / "message_0.db"))
        mcon.execute("CREATE TABLE IF NOT EXISTS Name2Id(user_name TEXT)")
        mcon.execute("DELETE FROM Name2Id")
        mcon.execute("INSERT INTO Name2Id(rowid, user_name) VALUES(1, ?)", (acc.wxid,))
        mcon.execute("INSERT INTO Name2Id(rowid, user_name) VALUES(2, ?)", (talker,))
        mcon.execute(f"DROP TABLE IF EXISTS [{tbl}]")
        mcon.execute(
            f"CREATE TABLE [{tbl}]("
            "local_id INTEGER, server_id INTEGER, local_type INTEGER,"
            "create_time INTEGER, message_content BLOB, packed_info_data BLOB,"
            "WCDB_CT_message_content INTEGER, real_sender_id INTEGER)"
        )
        mcon.execute(f"INSERT INTO [{tbl}] VALUES(1, 10, 1, 1767225600, ?, ?, 0, 2)", (msg_text, b""))
        mcon.commit()
        mcon.close()

    def test_wx_export_and_run_skip_noop_and_regenerate_on_triggers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = os.path.join(tmp, "wx_work")
            acc = paths.Account(wxid="wxid_skip", root=os.path.join(tmp, "wxid_skip"), container=tmp)
            self._init_wx_decrypted(work, acc, "wxid_peer", "hello")
            cli.save_keys(work, {"wxid_skip": {"db_key": "aa" * 32, "kdf_rounds": 4000}})

            exports = [os.path.join(work, f) for f in ("export.jsonl", "chats.md", "index.html")]
            args = SimpleNamespace(workdir=work, wxid=None, max_media_mb=50, viewer_limit=0)

            # 1) 首轮 _wx_export 生成全部产物并记录 meta['viewer_limit']
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_export(args), 0)

            inos_1 = [os.lstat(p).st_ino for p in exports]
            adb = os.path.join(work, "archive.db")
            self.assertEqual(cli._read_archive_meta_value(adb, "viewer_limit"), "0")

            # 2) 无变更次轮 _wx_export：3 个文件 st_ino 全部保持不变，且输出正常汇总
            buf_skip = io.StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(buf_skip))
                self.assertEqual(cli._wx_export(args), 0)
            self.assertEqual([os.lstat(p).st_ino for p in exports], inos_1)
            self.assertIn("1 条", buf_skip.getvalue())
            self.assertIn("1 个会话", buf_skip.getvalue())

            # 3) 无变更 _wx_run：3 个文件 st_ino 同样保持不变
            run_args = SimpleNamespace(
                workdir=work, wxid=None, max_media_mb=50, viewer_limit=0,
                no_capture=True, no_restart=True, seconds=10, verbose=False,
            )
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_run(run_args), 0)
            self.assertEqual([os.lstat(p).st_ino for p in exports], inos_1)

            # 4) 删除任一导出文件（export.jsonl / chats.md / index.html）立即触发重生成
            for missing_p in exports:
                os.unlink(missing_p)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                    stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                    stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    self.assertEqual(cli._wx_export(args), 0)
                self.assertTrue(os.path.isfile(missing_p))

            # 5) 调整 viewer_limit 立即触发重生成并更新 meta['viewer_limit']
            old_index_ino = os.lstat(exports[2]).st_ino
            args_lim = SimpleNamespace(workdir=work, wxid=None, max_media_mb=50, viewer_limit=10)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_export(args_lim), 0)
            self.assertEqual(cli._read_archive_meta_value(adb, "viewer_limit"), "10")
            new_inos_lim = [os.lstat(p).st_ino for p in exports]
            self.assertNotEqual(new_inos_lim[2], old_index_ino)

            # 再用相同的 viewer_limit=10 无变更跑一次 -> 再次跳过
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_export(args_lim), 0)
            self.assertEqual([os.lstat(p).st_ino for p in exports], new_inos_lim)

            # 6) 替换 index.html 为软链时不得跳过
            os.unlink(exports[2])
            decoy = os.path.join(tmp, "decoy.html")
            Path(decoy).write_text("decoy", encoding="utf-8")
            os.symlink(decoy, exports[2])
            self.assertFalse(cli._should_skip_full_export({"changed": False}, work, adb, 10))

            # 7) 自定义测试桩返回不含 changed 键的 st 时保持向后兼容，照常导出
            self.assertFalse(cli._should_skip_full_export({"new": 0, "dup": 1}, work, adb, 10))

    def test_wecom_export_one_skip_noop_and_regenerate_on_triggers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vid = "1688800000009501"
            adir = os.path.join(tmp, vid)
            dec = os.path.join(adir, "decrypted")
            os.makedirs(os.path.join(dec, "data"), exist_ok=True)
            data_msg = os.path.join(dec, "data", "message.db")
            con = sqlite3.connect(data_msg)
            con.execute(
                "CREATE TABLE message_table("
                "message_id INTEGER, server_id TEXT, conversation_id TEXT,"
                "sender_id TEXT, send_time INTEGER, content_type INTEGER, content BLOB, extra_content TEXT)"
            )
            con.execute(
                "INSERT INTO message_table VALUES(1, '501', 'R:S95', '2001', 1767225600, 2, ?, '')",
                (b"hi wecom",),
            )
            con.commit()
            con.close()

            acc = WeComAccount(
                vid=vid,
                container=tmp,
                data_root=os.path.join(tmp, "data"),
                profile_id="",
                profile_dir="",
            )
            exports = [os.path.join(adir, f) for f in ("export.jsonl", "chats.md", "index.html")]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli._wecom_export_one(acc, adir, max_media_mb=50, viewer_limit=0), 0)
            inos_1 = [os.lstat(p).st_ino for p in exports]
            adb = os.path.join(adir, "archive.db")
            self.assertEqual(cli._read_archive_meta_value(adb, "viewer_limit"), "0")

            # 无变更次轮：st_ino 全部不变
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli._wecom_export_one(acc, adir, max_media_mb=50, viewer_limit=0), 0)
            self.assertEqual([os.lstat(p).st_ino for p in exports], inos_1)
            self.assertIn("1 条", buf.getvalue())
            self.assertIn("1 个会话", buf.getvalue())

            # viewer_limit 变化触发重写并更新 meta
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli._wecom_export_one(acc, adir, max_media_mb=50, viewer_limit=20), 0)
            self.assertEqual(cli._read_archive_meta_value(adb, "viewer_limit"), "20")
            self.assertNotEqual(os.lstat(exports[2]).st_ino, inos_1[2])

    def test_stale_viewer_template_refreshes_only_index_html_all_four_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # --- 个人微信：_wx_export、_wx_run、_sync_wechat ---
            wx_work = os.path.join(tmp, "wx_work")
            wx_acc = paths.Account(wxid="wxid_tpl", root=os.path.join(tmp, "wxid_tpl"), container=tmp)
            self._init_wx_decrypted(wx_work, wx_acc, "wxid_peer", "hello")
            cli.save_keys(wx_work, {"wxid_tpl": {"db_key": "aa" * 32, "kdf_rounds": 4000}})
            wx_adb = os.path.join(wx_work, "archive.db")
            wx_jsonl = os.path.join(wx_work, "export.jsonl")
            wx_md = os.path.join(wx_work, "chats.md")
            wx_html = os.path.join(wx_work, "index.html")
            args = SimpleNamespace(workdir=wx_work, wxid=None, max_media_mb=50, viewer_limit=0)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=wx_acc))
                stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(cli._wx_export(args), 0)

            def _tamper_template(html_p: str) -> None:
                Path(html_p).write_text("<!DOCTYPE html><html><body>old-template</body></html>", encoding="utf-8")

            def _assert_only_html_refreshed(fn, db_p: str, jsonl_p: str, md_p: str, html_p: str) -> None:
                _tamper_template(html_p)
                st_db_before = os.lstat(db_p)
                built_before = cli._read_archive_meta_value(db_p, "built_at")
                ino_jsonl = os.lstat(jsonl_p).st_ino
                ino_md = os.lstat(md_p).st_ino
                ino_html_old = os.lstat(html_p).st_ino
                self.assertFalse(viewer.template_matches_existing(html_p))

                fn()

                st_db_after = os.lstat(db_p)
                self.assertEqual(st_db_after.st_ino, st_db_before.st_ino)
                self.assertEqual(st_db_after.st_mtime_ns, st_db_before.st_mtime_ns)
                self.assertEqual(cli._read_archive_meta_value(db_p, "built_at"), built_before)
                self.assertEqual(os.lstat(jsonl_p).st_ino, ino_jsonl)
                self.assertEqual(os.lstat(md_p).st_ino, ino_md)
                self.assertNotEqual(os.lstat(html_p).st_ino, ino_html_old)
                self.assertTrue(viewer.template_matches_existing(html_p))

                # 再次无变更执行：模板已一致，三份文件均跳过不重写
                ino_html_new = os.lstat(html_p).st_ino
                fn()
                self.assertEqual(os.lstat(jsonl_p).st_ino, ino_jsonl)
                self.assertEqual(os.lstat(md_p).st_ino, ino_md)
                self.assertEqual(os.lstat(html_p).st_ino, ino_html_new)

            # 1) _wx_export
            def _run_wx_export() -> None:
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=wx_acc))
                    stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                    stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    self.assertEqual(cli._wx_export(args), 0)

            _assert_only_html_refreshed(_run_wx_export, wx_adb, wx_jsonl, wx_md, wx_html)

            # 2) _wx_run
            run_args = SimpleNamespace(
                workdir=wx_work, wxid=None, max_media_mb=50, viewer_limit=0,
                no_capture=True, no_restart=True, seconds=10, verbose=False,
            )

            def _run_wx_run() -> None:
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("wxarchive.cli.paths.pick_account", return_value=wx_acc))
                    stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                    stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])))
                    stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                    stack.enter_context(mock.patch("wxarchive.cli.hub_mod.maybe_refresh_default_hub", return_value=None))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    self.assertEqual(cli._wx_run(run_args), 0)

            _assert_only_html_refreshed(_run_wx_run, wx_adb, wx_jsonl, wx_md, wx_html)

            # 3) _sync_wechat
            def _run_sync_wx() -> None:
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch("wxarchive.cli.paths.find_accounts", return_value=[wx_acc]))
                    stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.test_key", return_value=True))
                    stack.enter_context(mock.patch("wxarchive.cli.sqlcipher.decrypt_storage", return_value=(1, [])))
                    stack.enter_context(mock.patch("wxarchive.cli.media_mod.derive_media_key", return_value=None))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    ok_cnt, had_fail, _msg = cli._sync_wechat(wx_work, None, 50, 0)
                    self.assertEqual(ok_cnt, 1)
                    self.assertFalse(had_fail)

            _assert_only_html_refreshed(_run_sync_wx, wx_adb, wx_jsonl, wx_md, wx_html)

            # 4) _wecom_export_one
            vid = "1688800000009509"
            adir = os.path.join(tmp, vid)
            dec = os.path.join(adir, "decrypted")
            os.makedirs(os.path.join(dec, "data"), exist_ok=True)
            con = sqlite3.connect(os.path.join(dec, "data", "message.db"))
            con.execute(
                "CREATE TABLE message_table("
                "message_id INTEGER, server_id TEXT, conversation_id TEXT,"
                "sender_id TEXT, send_time INTEGER, content_type INTEGER, content BLOB, extra_content TEXT)"
            )
            con.execute(
                "INSERT INTO message_table VALUES(1, '509', 'R:S95', '2001', 1767225600, 2, ?, '')",
                (b"hi wecom tpl",),
            )
            con.commit()
            con.close()
            wc_acc = WeComAccount(vid=vid, container=tmp, data_root=os.path.join(tmp, "data"), profile_id="", profile_dir="")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli._wecom_export_one(wc_acc, adir, max_media_mb=50, viewer_limit=0), 0)

            def _run_wc_exp() -> None:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli._wecom_export_one(wc_acc, adir, max_media_mb=50, viewer_limit=0), 0)

            _assert_only_html_refreshed(
                _run_wc_exp,
                os.path.join(adir, "archive.db"),
                os.path.join(adir, "export.jsonl"),
                os.path.join(adir, "chats.md"),
                os.path.join(adir, "index.html"),
            )

            # 5) index.html 为软链时不得跳过，必须走 export_all（由既有原子写盘防线拒绝覆盖）
            decoy = os.path.join(tmp, "decoy_tpl.html")
            Path(decoy).write_text("decoy", encoding="utf-8")
            os.unlink(wx_html)
            os.symlink(decoy, wx_html)
            self.assertFalse(cli._should_skip_full_export({"changed": False}, wx_work, wx_adb, 0))
            self.assertFalse(cli._should_skip_viewer_rebuild(wx_html))
            self.assertEqual(cli._decide_export_action({"changed": False}, wx_work, wx_adb, 0), "export_all")


if __name__ == "__main__":
    unittest.main()
