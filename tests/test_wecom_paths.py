"""企业微信 paths.py 多账号 Profile 绑定、句柄安全与容器路径容错纯离线单测。"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import struct
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

from wxarchive.wecom import paths as wecom_paths


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _pb_varint_field(fno: int, val: int) -> bytes:
    return _encode_varint((fno << 3) | 0) + _encode_varint(val)


def _pb_bytes_field(fno: int, data: bytes) -> bytes:
    return _encode_varint((fno << 3) | 2) + _encode_varint(len(data)) + data


def _build_conv_snapshot(entries: list[tuple[int, int, str]], *, header: bytes = b"HDR", override_plen: int | None = None) -> bytes:
    payload = bytearray()
    for cid, peer, name in entries:
        sub = bytearray()
        if cid:
            sub.extend(_pb_varint_field(1, cid))
        if peer:
            sub.extend(_pb_varint_field(2, peer))
        if name:
            sub.extend(_pb_bytes_field(3, name.encode("utf-8")))
        payload.extend(_pb_bytes_field(1, bytes(sub)))
    plen = len(payload) if override_plen is None else override_plen
    return struct.pack("<I", len(header)) + header + struct.pack("<I", plen) + bytes(payload)


def _make_vid_account_dir(container: Path, vid: str, *, msg_size: int = 128) -> Path:
    data_dir = container / "Library" / "Application Support" / "WXWork" / "Data" / vid / "Data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "message.db").write_bytes(b"\x00" * msg_size)
    return data_dir.parent


def _make_profile_dir(container: Path, pid: str) -> Path:
    pdir = container / "Documents" / "Profiles" / pid
    pdir.mkdir(parents=True, exist_ok=True)
    return pdir


class TestWeComPathsHardening(unittest.TestCase):
    def test_regex_rejects_trailing_newline(self) -> None:
        self.assertIsNotNone(wecom_paths._VID_RE.match("1688851234567890"))
        self.assertIsNone(wecom_paths._VID_RE.match("1688851234567890\n"))
        self.assertIsNone(wecom_paths._VID_RE.match("\n1688851234567890"))

        pid = "A" * 32
        self.assertIsNotNone(wecom_paths._HEX32_RE.match(pid))
        self.assertIsNone(wecom_paths._HEX32_RE.match(pid + "\n"))
        self.assertIsNone(wecom_paths._HEX32_RE.match("\n" + pid))

    def test_multi_account_active_profile_selection_and_zero_cross_bind(self) -> None:
        """vid1 有旧/新双 Profile，vid2 无 Profile：vid1 选活跃 Profile，vid2 零跨号错绑。"""
        vid1 = "1688851000000001"
        vid2 = "1688851000000002"
        old_pid = "0" * 31 + "1"
        active_pid = "F" * 31 + "2"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_vid_account_dir(root, vid1)
            _make_vid_account_dir(root, vid2)

            old_pdir = _make_profile_dir(root, old_pid)
            (old_pdir / "setting.json").write_text(json.dumps({"vid": vid1}), encoding="utf-8")
            old_info = old_pdir / "Messages1" / "Info.db"
            old_info.parent.mkdir(parents=True, exist_ok=True)
            old_info.write_bytes(b"old")
            os.utime(old_info, (1700000000, 1700000000))
            os.utime(old_pdir / "setting.json", (1700000000, 1700000000))

            active_pdir = _make_profile_dir(root, active_pid)
            (active_pdir / "setting.json").write_text(json.dumps({"vid": vid1}), encoding="utf-8")
            active_info = active_pdir / "Messages1" / "Info.db"
            active_info.parent.mkdir(parents=True, exist_ok=True)
            active_info.write_bytes(b"active")
            os.utime(active_info, (1700009999, 1700009999))
            os.utime(active_pdir / "setting.json", (1700009999, 1700009999))

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                accts = {a.vid: a for a in wecom_paths.find_accounts(str(root))}

            self.assertEqual([w for w in caught if issubclass(w.category, ResourceWarning)], [])
            self.assertEqual(accts[vid1].profile_id, active_pid)
            self.assertEqual(accts[vid2].profile_id, "")
            self.assertEqual(accts[vid2].profile_dir, "")

    def test_profile_activity_tiebreakers(self) -> None:
        """验证同 vid 多 Profile 按 (has_info_db, has_active_wal, latest_mtime, info_size, pid) 择优。"""
        vid = "1688852000000001"
        pid_no_info = "A" * 32
        pid_with_info = "B" * 32
        pid_with_wal = "C" * 32

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_vid_account_dir(root, vid)

            p1 = _make_profile_dir(root, pid_no_info)
            (p1 / "setting.json").write_text(json.dumps({"vid": vid}), encoding="utf-8")
            os.utime(p1 / "setting.json", (1800000000, 1800000000))

            p2 = _make_profile_dir(root, pid_with_info)
            (p2 / "setting.json").write_text(json.dumps({"vid": vid}), encoding="utf-8")
            (p2 / "Messages1").mkdir()
            (p2 / "Messages1" / "Info.db").write_bytes(b"x" * 100)
            os.utime(p2 / "Messages1" / "Info.db", (1700000000, 1700000000))

            accts = wecom_paths.find_accounts(str(root))
            self.assertEqual(accts[0].profile_id, pid_with_info)

            p3 = _make_profile_dir(root, pid_with_wal)
            (p3 / "setting.json").write_text(json.dumps({"vid": vid}), encoding="utf-8")
            (p3 / "Messages1").mkdir()
            (p3 / "Messages1" / "Info.db").write_bytes(b"x" * 10)
            (p3 / "Messages1" / "Info.db-wal").write_bytes(b"w" * 64)
            os.utime(p3 / "Messages1" / "Info.db", (1600000000, 1600000000))
            os.utime(p3 / "Messages1" / "Info.db-wal", (1600000000, 1600000000))

            accts = wecom_paths.find_accounts(str(root))
            self.assertEqual(accts[0].profile_id, pid_with_wal)

    def test_bind_profiles_rejects_false_positives_and_blind_bind(self) -> None:
        """拒绝裸子串、前缀包含、双文件冲突、损坏 JSON、conv_snapshot 兜底与单账号零证据盲绑。"""
        vid_short = "168885123456"
        vid_long = "1688851234567890"
        vid_other = "1688859999999999"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profs = root / "Documents" / "Profiles"

            # 1) 单账号单 Profile 但无 JSON 证据：零盲绑
            p_empty = _make_profile_dir(root, "1" * 32)
            self.assertEqual(wecom_paths._bind_profiles([vid_short], str(profs)), {})

            # 2) conv_snapshot 含聊天对象 vid（varint 与 ASCII）：绝不绑定
            (p_empty / "conv_snapshot").write_bytes(
                _encode_varint(int(vid_short)) + vid_short.encode("ascii")
            )
            self.assertEqual(wecom_paths._bind_profiles([vid_short], str(profs)), {})

            # 3) 裸子串（路径含数字串）与长短 vid 前缀包含：不命中 vid_short
            p_sub = _make_profile_dir(root, "2" * 32)
            (p_sub / "setting.json").write_text(
                json.dumps({
                    "cache_path": f"/Users/demo/{vid_short}/cache",
                    "longer_id": vid_long,
                    "flag": True,
                }),
                encoding="utf-8",
            )
            self.assertEqual(wecom_paths._bind_profiles([vid_short], str(profs)), {})

            # 4) setting.json 与 io_data.json 指向不同 vid：歧义拒绝
            p_conflict = _make_profile_dir(root, "3" * 32)
            (p_conflict / "setting.json").write_text(json.dumps({"vid": vid_long}), encoding="utf-8")
            (p_conflict / "io_data.json").write_text(json.dumps({"vid": vid_other}), encoding="utf-8")
            self.assertEqual(
                wecom_paths._bind_profiles([vid_long, vid_other], str(profs)).get(vid_other),
                None,
            )
            # p_sub 命中了 vid_long（作为合法精确字符串），验证 p_conflict 不被绑定给 vid_other
            self.assertNotIn(vid_other, wecom_paths._bind_profiles([vid_long, vid_other], str(profs)))

            # 5) 损坏 JSON 与非 UTF-8 字节：安全跳过，绝不回退裸子串搜索
            p_bad = _make_profile_dir(root, "4" * 32)
            (p_bad / "setting.json").write_bytes(b'{"vid": "' + vid_other.encode() + b'", broken')
            (p_bad / "io_data.json").write_bytes(b"\xff\xfe" + vid_other.encode())
            self.assertNotIn(
                vid_other,
                wecom_paths._bind_profiles([vid_long, vid_other], str(profs)),
            )

            # 独立目录验证损坏 JSON 与非 UTF-8 字节单独存在时同样不绑定
            profs_bad = root / "bad_only_profiles"
            p_bad_only = profs_bad / ("5" * 32)
            p_bad_only.mkdir(parents=True, exist_ok=True)
            (p_bad_only / "setting.json").write_bytes(b'{"vid": "' + vid_other.encode() + b'", broken')
            (p_bad_only / "io_data.json").write_bytes(b"\xff\xfe" + vid_other.encode())
            self.assertEqual(wecom_paths._bind_profiles([vid_other], str(profs_bad)), {})

    def test_bind_profiles_accepts_io_data_int_vid_dict_key_and_bom(self) -> None:
        """合法 io_data.json、整数 vid、字典键 vid 与 utf-8-sig BOM JSON 可准确绑定。"""
        vid1 = "1688853000000001"
        vid2 = "1688853000000002"
        vid3 = "1688853000000003"
        pid1 = "A" * 31 + "1"
        pid2 = "B" * 31 + "2"
        pid3 = "C" * 31 + "3"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profs = root / "Documents" / "Profiles"

            # io_data.json 整数 vid + 10 位时间戳不干扰
            p1 = _make_profile_dir(root, pid1)
            (p1 / "io_data.json").write_text(
                json.dumps({"account": {"vid": int(vid1), "ts": 1700000000, "active": True}}),
                encoding="utf-8",
            )

            # utf-8-sig BOM JSON
            p2 = _make_profile_dir(root, pid2)
            (p2 / "setting.json").write_bytes(
                json.dumps({"current_vid": vid2}).encode("utf-8-sig")
            )

            # 字典键作为 vid
            p3 = _make_profile_dir(root, pid3)
            (p3 / "setting.json").write_text(
                json.dumps({"users": {vid3: {"nick": "Alice"}}}),
                encoding="utf-8",
            )

            mapping = wecom_paths._bind_profiles([vid1, vid2, vid3], str(profs))
            self.assertEqual(mapping, {vid1: pid1, vid2: pid2, vid3: pid3})

    def test_extract_json_vids_node_limit(self) -> None:
        big = [{"k": "1688851234567890"} for _ in range(50)]
        self.assertIsNone(wecom_paths._extract_json_vids(big, max_nodes=10))

    def test_permission_errors_symlinks_wal_dir_and_empty_container(self) -> None:
        """无权限目录、悬空软链、软链目录/文件、-wal 为目录、container='' 均安全容错。"""
        vid = "1688854000000001"
        pid = "D" * 32

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside"
            outside.mkdir()
            (outside / "secret.db").write_bytes(b"secret")
            (outside / "secret.json").write_text(json.dumps({"vid": vid}), encoding="utf-8")

            # 1) container="" / data_root="" 不泄露相对路径 Downloads
            cwd_orig = os.getcwd()
            (root / "Downloads").mkdir()
            try:
                os.chdir(root)
                empty_acc = wecom_paths.WeComAccount(vid=vid, container="", data_root="")
                self.assertEqual(empty_acc.data_dir, "")
                self.assertEqual(empty_acc.cache_dir, "")
                self.assertEqual(empty_acc.emotion_dir, "")
                self.assertEqual(empty_acc.cache_mapping_dir, "")
                self.assertEqual(empty_acc.message_db, "")
                self.assertEqual(empty_acc.media_roots(), [])
            finally:
                os.chdir(cwd_orig)

            # 2) 构建容器含软链与 -wal 目录
            cont = root / "container"
            data_root = _make_vid_account_dir(cont, vid)
            data_dir = data_root / "Data"
            os.symlink(outside / "secret.db", data_dir / "link.db")
            os.symlink(outside / "missing.db", data_dir / "dangling.db")
            # message.db-wal 伪装为目录（macOS 目录 st_size=64 > 32）
            (data_dir / "message.db-wal").mkdir()

            cm_dir = data_root / "CacheMapping"
            cm_dir.mkdir()
            (cm_dir / "ok.db").write_bytes(b"ok")
            os.symlink(outside / "secret.db", cm_dir / "link.db")

            # 软链 Downloads / Cache / Emotion 应被 media_roots 拒绝
            os.symlink(outside, cont / "Downloads")
            os.symlink(outside, data_root / "Cache")
            os.symlink(outside, data_root / "Emotion")

            pdir = _make_profile_dir(cont, pid)
            os.symlink(outside / "secret.json", pdir / "setting.json")
            # 软链 Profile 目录应被 _bind_profiles 跳过
            os.symlink(outside, cont / "Documents" / "Profiles" / ("E" * 32))

            accts = wecom_paths.find_accounts(str(cont))
            self.assertEqual(len(accts), 1)
            acc = accts[0]
            # setting.json 是软链，应被拒绝绑定
            self.assertEqual(acc.profile_id, "")
            self.assertEqual(acc.data_db_files(), [str(data_dir / "message.db")])
            self.assertEqual(acc.cache_mapping_dbs(), [str(cm_dir / "ok.db")])
            self.assertEqual(acc.media_roots(), [])
            self.assertFalse(acc.has_active_wal())

            # 3) Profile 软链 Info.db 被 profile_core_db_files 拒绝
            acc_with_p = wecom_paths.WeComAccount(
                vid=vid,
                container=str(cont),
                data_root=str(data_root),
                profile_id=pid,
                profile_dir=str(pdir),
            )
            (pdir / "Messages1").mkdir()
            os.symlink(outside / "secret.db", pdir / "Messages1" / "Info.db")
            (pdir / "Messages1" / "Session.db").write_bytes(b"ok")
            self.assertEqual(acc_with_p.profile_core_db_files(), [str(pdir / "Messages1" / "Session.db")])

            # 4) 无权限目录 0o000 安全返回空集合（finally 恢复权限）
            if os.geteuid() != 0:
                os.chmod(data_dir, 0o000)
                os.chmod(cm_dir, 0o000)
                profs_dir = cont / "Documents" / "Profiles"
                os.chmod(profs_dir, 0o000)
                try:
                    self.assertEqual(acc.data_db_files(), [])
                    self.assertEqual(acc.cache_mapping_dbs(), [])
                    self.assertEqual(wecom_paths._bind_profiles([vid], str(profs_dir)), {})
                finally:
                    os.chmod(data_dir, 0o755)
                    os.chmod(cm_dir, 0o755)
                    os.chmod(profs_dir, 0o755)

                wxdata = cont / "Library" / "Application Support" / "WXWork" / "Data"
                os.chmod(wxdata, 0o000)
                try:
                    self.assertEqual(wecom_paths.find_accounts(str(cont)), [])
                finally:
                    os.chmod(wxdata, 0o755)

    def test_parse_conv_snapshot_hints_edge_cases(self) -> None:
        """覆盖正常解析、多值冲突剔除、plen 截断/零长拒绝、软链拒绝与超限拒绝。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 正常解析 + 多值冲突剔除（peer 200 对应两个不同名字应被剔除）
            snap_ok = root / "conv_snapshot"
            snap_ok.write_bytes(_build_conv_snapshot([
                (1001, 2001, "研发群"),
                (1002, 2002, "产品A"),
                (1003, 2002, "产品B"),
            ]))
            hints = wecom_paths._parse_conv_snapshot_hints(str(snap_ok))
            self.assertEqual(hints.get("1001"), "研发群")
            self.assertEqual(hints.get("2001"), "研发群")
            self.assertEqual(hints.get("1002"), "产品A")
            self.assertEqual(hints.get("1003"), "产品B")
            self.assertNotIn("2002", hints)

            # plen 截断越界拒绝
            snap_trunc = root / "conv_trunc"
            snap_trunc.write_bytes(_build_conv_snapshot([(1001, 2001, "研发群")], override_plen=99999))
            self.assertEqual(wecom_paths._parse_conv_snapshot_hints(str(snap_trunc)), {})

            # plen == 0 拒绝
            snap_zero = root / "conv_zero"
            snap_zero.write_bytes(_build_conv_snapshot([(1001, 2001, "研发群")], override_plen=0))
            self.assertEqual(wecom_paths._parse_conv_snapshot_hints(str(snap_zero)), {})

            # 软链拒绝
            snap_link = root / "conv_link"
            os.symlink(snap_ok, snap_link)
            self.assertEqual(wecom_paths._parse_conv_snapshot_hints(str(snap_link)), {})

            # 超限拒绝
            with mock.patch.object(wecom_paths, "_CONV_SNAPSHOT_MAX_BYTES", 8):
                self.assertEqual(wecom_paths._parse_conv_snapshot_hints(str(snap_ok)), {})

    def test_pick_account_matching_ambiguity_whitespace_and_prefer_keys(self) -> None:
        """覆盖精确匹配、唯一后缀/前缀匹配、多账号歧义报错、纯空白 vid 与 prefer_keys 优选。"""
        vid1 = "1688850000001234"
        vid2 = "1688859999991234"
        pid1 = "ABCD" + "1" * 28
        pid2 = "ABCE" + "2" * 28

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_vid_account_dir(root, vid1, msg_size=1024)
            _make_vid_account_dir(root, vid2, msg_size=4096)

            p1 = _make_profile_dir(root, pid1)
            (p1 / "setting.json").write_text(json.dumps({"vid": vid1}), encoding="utf-8")
            p2 = _make_profile_dir(root, pid2)
            (p2 / "setting.json").write_text(json.dumps({"vid": vid2}), encoding="utf-8")

            # 精确匹配 vid 与 profile_id（大小写不敏感）
            self.assertEqual(wecom_paths.pick_account(vid=vid1, container=str(root)).vid, vid1)
            self.assertEqual(wecom_paths.pick_account(vid=pid2.lower(), container=str(root)).vid, vid2)

            # 唯一后缀/前缀匹配
            self.assertEqual(wecom_paths.pick_account(vid="001234", container=str(root)).vid, vid1)
            self.assertEqual(wecom_paths.pick_account(vid="abce", container=str(root)).vid, vid2)

            # 多账号模糊匹配歧义报错并列出候选
            with self.assertRaises(SystemExit) as cm:
                wecom_paths.pick_account(vid="1234", container=str(root))
            self.assertIn(vid1, str(cm.exception))
            self.assertIn(vid2, str(cm.exception))

            with self.assertRaises(SystemExit) as cm_prof:
                wecom_paths.pick_account(vid="abc", container=str(root))
            self.assertIn(vid1, str(cm_prof.exception))
            self.assertIn(vid2, str(cm_prof.exception))

            # 纯空白 vid 不触发 endswith("") 误匹配，走默认最大存储优选 (vid2)
            self.assertEqual(wecom_paths.pick_account(vid="   ", container=str(root)).vid, vid2)

            # prefer_keys 优选已解锁账号 (vid1)
            with mock.patch(
                "wxarchive.wecom.crypto.account_has_valid_key",
                side_effect=lambda acc, key: acc.vid == vid1 and key == "k1",
            ):
                picked = wecom_paths.pick_account(
                    vid="  ",
                    container=str(root),
                    prefer_keys={vid1: "k1"},
                )
            self.assertEqual(picked.vid, vid1)

    def test_bind_profiles_multi_signal_recovery_and_media_roots_expansion(self) -> None:
        """Issue #70 验收 1：CacheMapping 反推、MD5(vid)、复合键定界令牌、单剩余真实 Profile 兜底与零错绑；扩展 media_roots。"""
        vid_cm = "1688856000000001"
        vid_md5 = "1688856000000002"
        vid_tok = "1688856000000003"
        vid_fb = "1688856000000004"

        pid_cm = "1" * 31 + "A"
        pid_md5 = hashlib.md5(vid_md5.encode("utf-8")).hexdigest().upper()
        pid_tok = "3" * 31 + "C"
        pid_fb = "4" * 31 + "D"
        pid_empty = "5" * 31 + "E"
        pid_snap_only = "6" * 31 + "F"
        pid_corrupt = "7" * 31 + "0"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wxdata = root / "Library" / "Application Support" / "WXWork" / "Data"
            profs = root / "Documents" / "Profiles"

            for v in (vid_cm, vid_md5, vid_tok, vid_fb):
                _make_vid_account_dir(root, v)

            # 1) CacheMapping 路径反推绑定 pid_cm（同时放一个软链 .db 指向外部，确保被安全跳过）
            p_cm = _make_profile_dir(root, pid_cm)
            (p_cm / "Caches").mkdir(parents=True, exist_ok=True)
            cm_dir = wxdata / vid_cm / "CacheMapping"
            cm_dir.mkdir(parents=True, exist_ok=True)
            con = sqlite3.connect(str(cm_dir / "map.db"))
            con.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            con.execute(
                "INSERT INTO mapping VALUES(?, ?, ?)",
                ("k1", f"/Users/demo/Documents/Profiles/{pid_cm.lower()}/Caches/Images/a.jpg", "a" * 32),
            )
            con.commit()
            con.close()

            # 软链 .db 试图污染 pid_empty，应被拒绝
            ext_db = root / "ext_cm.db"
            econ = sqlite3.connect(str(ext_db))
            econ.execute("CREATE TABLE mapping(key TEXT, file_name TEXT, file_md5 TEXT)")
            econ.execute(
                "INSERT INTO mapping VALUES(?, ?, ?)",
                ("k2", f"/Users/demo/Documents/Profiles/{pid_empty}/Caches/Images/b.jpg", "b" * 32),
            )
            econ.commit()
            econ.close()
            (wxdata / vid_fb / "CacheMapping").mkdir(parents=True, exist_ok=True)
            os.symlink(ext_db, wxdata / vid_fb / "CacheMapping" / "sym.db")

            # 2) MD5(vid) 目录名确定性绑定 pid_md5
            _make_profile_dir(root, pid_md5)

            # 3) 复合键定界数字令牌绑定 pid_tok
            p_tok = _make_profile_dir(root, pid_tok)
            (p_tok / "setting.json").write_text(
                json.dumps({"session_key": f"prefix_{vid_tok}_suffix", "ts": 1700000000}),
                encoding="utf-8",
            )

            # 4) 单剩余真实非空 Profile（含 Messages1/Info.db）兜底绑定 pid_fb
            p_fb = _make_profile_dir(root, pid_fb)
            (p_fb / "Messages1").mkdir(parents=True, exist_ok=True)
            (p_fb / "Messages1" / "Info.db").write_bytes(b"info")

            # 5) 空目录、纯 conv_snapshot、损坏 JSON 不干扰且绝不盲绑
            _make_profile_dir(root, pid_empty)
            p_snap = _make_profile_dir(root, pid_snap_only)
            (p_snap / "conv_snapshot").write_bytes(b"snap")
            p_bad = _make_profile_dir(root, pid_corrupt)
            (p_bad / "Caches").mkdir(parents=True, exist_ok=True)
            (p_bad / "setting.json").write_bytes(b'{"broken": ')

            accts = {a.vid: a for a in wecom_paths.find_accounts(str(root))}
            self.assertEqual(accts[vid_cm].profile_id, pid_cm)
            self.assertEqual(accts[vid_md5].profile_id, pid_md5)
            self.assertEqual(accts[vid_tok].profile_id, pid_tok)
            self.assertEqual(accts[vid_fb].profile_id, pid_fb)

            # 单独验证：仅含 Caches/ 的单剩余真实 Profile 也可兜底绑定
            profs_caches_only = root / "profs_caches_only"
            pc = profs_caches_only / ("9" * 32)
            (pc / "Caches").mkdir(parents=True, exist_ok=True)
            self.assertEqual(
                wecom_paths._bind_profiles([vid_fb], str(profs_caches_only)),
                {vid_fb: "9" * 32},
            )

            # 单独验证：长短 vid 前缀包含（无外部长 vid 结构化字段时）仍严格拒绝
            vid_short = "168885123456"
            vid_long = "1688851234567890"
            profs_prefix = root / "profs_prefix"
            pp = profs_prefix / ("8" * 32)
            pp.mkdir(parents=True, exist_ok=True)
            (pp / "setting.json").write_text(
                json.dumps({"compound": f"user_{vid_long}_tag"}),
                encoding="utf-8",
            )
            self.assertEqual(wecom_paths._bind_profiles([vid_short], str(profs_prefix)), {})

            # 单独验证：MD5(vid) 目录若 JSON 明确指向另一 vid 则拒绝错绑
            profs_md5_conflict = root / "profs_md5_conflict"
            pmc = profs_md5_conflict / pid_md5
            pmc.mkdir(parents=True, exist_ok=True)
            (pmc / "setting.json").write_text(
                json.dumps({"vid": vid_cm}),
                encoding="utf-8",
            )
            self.assertEqual(wecom_paths._bind_profiles([vid_md5], str(profs_md5_conflict)), {})

            # 验证 WeComAccount.media_roots() 覆盖 Caches 整树与 WXWork/Data/<vid> 常规附件目录，排除 Data/Backup/CacheMapping
            data_root = wxdata / vid_cm
            for d in ("Cache", "Video", "Files", "Voice", "Attachment", "Temp", "Backup"):
                (data_root / d).mkdir(parents=True, exist_ok=True)
            roots_map = dict(accts[vid_cm].media_roots())
            self.assertIn(str(p_cm / "Caches"), roots_map)
            self.assertIn(str(data_root / "Cache"), roots_map)
            self.assertEqual(roots_map[str(data_root / "Cache")], "file")
            self.assertEqual(roots_map[str(data_root / "Video")], "video")
            self.assertEqual(roots_map[str(data_root / "Files")], "file")
            self.assertEqual(roots_map[str(data_root / "Voice")], "voice")
            self.assertEqual(roots_map[str(data_root / "Attachment")], "file")
            self.assertEqual(roots_map[str(data_root / "Temp")], "file")
            self.assertNotIn(str(data_root / "Data"), roots_map)
            self.assertNotIn(str(data_root / "Backup"), roots_map)
            self.assertNotIn(str(data_root / "CacheMapping"), roots_map)

    def test_i74_multi_account_binding_noise_isolation_large_io_data_and_conv_snapshot(self) -> None:
        """Issue #74：corpid/时间戳不毒化、大 io_data.json 独立容错、复合键与合法 32 位 HEX 头 conv_snapshot 一对一绑定。"""
        vid1 = "1688857000000001"
        vid2 = "1688857000000002"
        vid3 = "1688857000000003"
        pid1 = "1" * 31 + "A"
        pid2 = "2" * 31 + "B"
        pid3 = "3" * 31 + "C"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profs = root / "Documents" / "Profiles"
            for v in (vid1, vid2, vid3):
                _make_vid_account_dir(root, v)

            # 1) pid1：setting.json 含复合键 + 16 位 corpid + 毫秒/微秒时间戳 + 外部会话号；
            #    io_data.json 超过旧 4MB 上限（约 4.5MB），不触发冲突也不标为损坏
            p1 = _make_profile_dir(root, pid1)
            (p1 / "Caches").mkdir(parents=True, exist_ok=True)
            (p1 / "setting.json").write_text(
                json.dumps({
                    "acct_key": f"wecom_{vid1}_main",
                    "corpid": 1970324900000001,
                    "ts_ms": 1712345678901,
                    "ts_us": 1712345678901234,
                    "ext_conv": "7881300000000001",
                    "other_conv": 1089300000000001,
                }),
                encoding="utf-8",
            )
            big_pad = "x" * (4_500_000)
            (p1 / "io_data.json").write_text(
                json.dumps({"pad": big_pad, "corpid": "1970324900000001"}),
                encoding="utf-8",
            )

            # 2) pid2：真实非空 Profile，仅靠合法 32 位 HEX 头 conv_snapshot 的定界 ASCII 归属 vid 绑定
            #    聊天对端 vid1 以 varint 编码出现，不应触发冲突
            p2 = _make_profile_dir(root, pid2)
            (p2 / "Caches").mkdir(parents=True, exist_ok=True)
            snap_payload = (
                _pb_bytes_field(1, _pb_varint_field(1, 9001) + _pb_varint_field(2, int(vid1)) + _pb_bytes_field(3, "研发群".encode("utf-8")))
                + _pb_bytes_field(2, f"owner:{vid2}:snapshot".encode("ascii"))
            )
            hdr32 = ("AB" * 16).encode("ascii")
            (p2 / "conv_snapshot").write_bytes(
                struct.pack("<I", 32) + hdr32 + struct.pack("<I", len(snap_payload)) + snap_payload
            )

            # 3) pid3：setting.json 精确匹配 vid3，io_data.json 含 >100,000 节点（测试放宽上限且不毒化）
            p3 = _make_profile_dir(root, pid3)
            (p3 / "Messages1").mkdir(parents=True, exist_ok=True)
            (p3 / "Messages1" / "Info.db").write_bytes(b"info")
            (p3 / "setting.json").write_text(
                json.dumps({"corpid": 1970324900000003, "entry": f"k_{vid3}_v"}),
                encoding="utf-8",
            )
            (p3 / "io_data.json").write_text(
                json.dumps({"items": list(range(105_000))}),
                encoding="utf-8",
            )

            accts = {a.vid: a for a in wecom_paths.find_accounts(str(root))}
            self.assertEqual(accts[vid1].profile_id, pid1)
            self.assertEqual(accts[vid2].profile_id, pid2)
            self.assertEqual(accts[vid3].profile_id, pid3)

            # 验证 io_data.json 超体积或超节点上限时仅跳过自身，绝不污染 setting.json 或将 Profile 标为损坏
            with mock.patch.object(wecom_paths, "_PROFILE_JSON_MAX_BYTES", 1024):
                sig_large = wecom_paths._analyze_profile_json(
                    str(p1), {vid1}, wecom_paths.re.compile(r"(?<!\d)" + vid1 + r"(?!\d)"), len(vid1)
                )
            self.assertFalse(sig_large.has_corrupt_json)
            self.assertEqual(sig_large.token_hits, {vid1})

            with mock.patch.object(wecom_paths, "_JSON_MAX_NODES", 100):
                sig_nodes = wecom_paths._analyze_profile_json(
                    str(p3), {vid3}, wecom_paths.re.compile(r"(?<!\d)" + vid3 + r"(?!\d)"), len(vid3)
                )
            self.assertFalse(sig_nodes.has_corrupt_json)
            self.assertEqual(sig_nodes.token_hits, {vid3})

            # 验证伪造/异常 conv_snapshot 一律拒绝绑定
            bad_profs = root / "bad_snap_profs"
            # a) 非 32 位 HEX 头
            pa = bad_profs / ("A" * 32)
            (pa / "Caches").mkdir(parents=True, exist_ok=True)
            (pa / "conv_snapshot").write_bytes(
                struct.pack("<I", 3) + b"HDR" + struct.pack("<I", len(snap_payload)) + snap_payload
            )
            # b) plen 与总长度不一致（尾部多 1 字节）
            pb_dir = bad_profs / ("B" * 32)
            (pb_dir / "Caches").mkdir(parents=True, exist_ok=True)
            (pb_dir / "conv_snapshot").write_bytes(
                struct.pack("<I", 32) + hdr32 + struct.pack("<I", len(snap_payload)) + snap_payload + b"\x00"
            )
            # c) 合法头但命中多个不同 vid -> 冲突拒绝
            pc = bad_profs / ("C" * 32)
            (pc / "Caches").mkdir(parents=True, exist_ok=True)
            multi_payload = _pb_bytes_field(2, f"a:{vid1}:b:{vid2}".encode("ascii"))
            (pc / "conv_snapshot").write_bytes(
                struct.pack("<I", 32) + hdr32 + struct.pack("<I", len(multi_payload)) + multi_payload
            )
            # d) 空目录（不满足 _is_real_profile_dir）即使头合法也不绑定
            pd_dir = bad_profs / ("D" * 32)
            pd_dir.mkdir(parents=True, exist_ok=True)
            (pd_dir / "conv_snapshot").write_bytes(
                struct.pack("<I", 32) + hdr32 + struct.pack("<I", len(snap_payload)) + snap_payload
            )
            # e) 含损坏 setting.json 的真实 Profile 即使 conv_snapshot 合法也拒绝
            pe = bad_profs / ("E" * 32)
            (pe / "Caches").mkdir(parents=True, exist_ok=True)
            (pe / "setting.json").write_bytes(b'{"broken":')
            (pe / "conv_snapshot").write_bytes(
                struct.pack("<I", 32) + hdr32 + struct.pack("<I", len(snap_payload)) + snap_payload
            )
            self.assertEqual(wecom_paths._bind_profiles([vid1, vid2], str(bad_profs)), {})

    def test_i74_corp_name_extraction_and_fault_tolerance(self) -> None:
        """Issue #74：WeComAccount.corp_name() 从 io_data.json['corp_info'] 提取企业名称与软链/大文件/损坏容错。"""
        vid = "1688858000000001"
        pid = "F" * 32

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_root = _make_vid_account_dir(root, vid)
            pdir = _make_profile_dir(root, pid)
            acc = wecom_paths.WeComAccount(
                vid=vid,
                container=str(root),
                data_root=str(data_root),
                profile_id=pid,
                profile_dir=str(pdir),
            )

            # 1) 正常 f1 提取并剥离控制字符与首尾空白
            pb_f1 = _pb_bytes_field(1, "\x01\t 星辰科技有限公司 \r\n".encode("utf-8"))
            b64_f1 = base64.b64encode(pb_f1).decode("ascii")
            (pdir / "io_data.json").write_text(
                json.dumps({"corp_info": b64_f1}),
                encoding="utf-8",
            )
            self.assertEqual(acc.corp_name(), "星辰科技有限公司")

            # 2) f1 为空时回退 f2/f3 非噪声可读字符串（跳过纯数字与 URL 噪声），兼容 URL-safe Base64 无 padding
            pb_fb = (
                _pb_bytes_field(2, b"1970324900000001")
                + _pb_bytes_field(2, b"https://example.com/logo.png")
                + _pb_bytes_field(3, "云帆网络".encode("utf-8"))
            )
            b64_fb = base64.urlsafe_b64encode(pb_fb).decode("ascii").rstrip("=")
            (pdir / "io_data.json").write_text(
                json.dumps({"corp_info": b64_fb}),
                encoding="utf-8",
            )
            self.assertEqual(acc.corp_name(), "云帆网络")

            # 3) 大体积 io_data.json 跨块流式定界提取
            big_json = '{"noise":"' + ("A" * 10000) + '", "corp_info": "' + b64_f1 + '"}'
            (pdir / "io_data.json").write_text(big_json, encoding="utf-8")
            with mock.patch.object(wecom_paths, "_CORP_INFO_CHUNK_BYTES", 2048), mock.patch.object(
                wecom_paths, "_CORP_INFO_OVERLAP_BYTES", 512
            ):
                self.assertEqual(acc.corp_name(), "星辰科技有限公司")

            # 4) 损坏 Base64 / 非法 Protobuf 静默返回 ""
            (pdir / "io_data.json").write_text('{"corp_info": "!!!not_base64!!!"}', encoding="utf-8")
            self.assertEqual(acc.corp_name(), "")

            # 5) 软链 io_data.json 严格拒绝并返回 ""
            outside = root / "outside_io.json"
            outside.write_text(json.dumps({"corp_info": b64_f1}), encoding="utf-8")
            (pdir / "io_data.json").unlink()
            os.symlink(outside, pdir / "io_data.json")
            self.assertEqual(acc.corp_name(), "")

            # 6) 无 profile_dir 或缺失文件静默返回 ""
            acc_no_prof = wecom_paths.WeComAccount(vid=vid, container=str(root), data_root=str(data_root))
            self.assertEqual(acc_no_prof.corp_name(), "")

    def test_i80_long_corp_info_streaming_escaped_slash_and_truncated_pb_prefix(self) -> None:
        """Issue #80：超长 corp_info（64KB~256KB）、跨分块边界、\\/ 转义与尾部大字段未闭合前缀容错提取。"""
        vid = "1688858000000080"
        pid = "E" * 32

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_root = _make_vid_account_dir(root, vid)
            pdir = _make_profile_dir(root, pid)
            acc = wecom_paths.WeComAccount(
                vid=vid,
                container=str(root),
                data_root=str(data_root),
                profile_id=pid,
                profile_dir=str(pdir),
            )

            # 1) 构造 ~64KB Base64（raw > 48KB，远超旧 16384 字节上限），f1 为企业名，f10 为超大尾部字段
            #    故意包含会产生 '/' 的字节，并在 JSON 中转义为 '\/'
            huge_tail_64k = bytes([0xFF, 0xEF, 0xDF, 0xBF]) * 12_500  # 50,000 bytes -> ~66,680 B64 chars
            pb_64k = _pb_bytes_field(1, "纸鸢数字科技".encode("utf-8")) + _pb_bytes_field(10, huge_tail_64k)
            b64_64k = base64.b64encode(pb_64k).decode("ascii")
            self.assertGreaterEqual(len(b64_64k), 60_000)
            self.assertIn("/", b64_64k)
            b64_64k_escaped = b64_64k.replace("/", r"\/")
            (pdir / "io_data.json").write_text(
                '{"pad":"' + ("Z" * 1024) + '","corp_info":"' + b64_64k_escaped + '"}',
                encoding="utf-8",
            )
            self.assertEqual(acc.corp_name(), "纸鸢数字科技")

            # 2) ~256KB Base64 + 极小分块（2048 字节），覆盖键名、\/ 转义与超长值跨多个分块边界
            huge_tail_256k = bytes([0xFF, 0xFE, 0xFD, 0xFC]) * 48_500  # 194,000 bytes -> ~258KB B64
            pb_256k = (
                _pb_bytes_field(1, b"PAPER GS")
                + _pb_bytes_field(2, b"1970324900000080")
                + _pb_bytes_field(15, huge_tail_256k)
            )
            b64_256k_escaped = base64.b64encode(pb_256k).decode("ascii").replace("/", r"\/")
            self.assertGreaterEqual(len(b64_256k_escaped), 250_000)
            # 刻意让 "corp_info" 与第一个 '\/' 跨越 2048 字节分块边界
            slash_idx = b64_256k_escaped.index(r"\/")
            prefix_template = '{"pad":"'
            mid_template = '","corp_info":"'
            # 使 prefix_template + pad + mid_template + b64[:slash_idx+1] 恰好落在 2048 倍数上（\ 在块尾，/ 在下块首）
            base_len = len(prefix_template) + len(mid_template) + slash_idx + 1
            pad_len = (2048 - (base_len % 2048)) % 2048 + 2048
            (pdir / "io_data.json").write_text(
                prefix_template + ("P" * pad_len) + mid_template + b64_256k_escaped + '"}',
                encoding="utf-8",
            )
            with mock.patch.object(wecom_paths, "_CORP_INFO_CHUNK_BYTES", 2048), mock.patch.object(
                wecom_paths, "_CORP_INFO_OVERLAP_BYTES", 256
            ):
                self.assertEqual(acc.corp_name(), "PAPER GS")

            # 3) 仅截取非 4 字节对齐的 Base64 前缀（尾部大字段未闭合），仍能容错解出 f1 及 f1 空回退 f2/f3
            prefix_unaligned = b64_64k_escaped[:1001].encode("ascii")
            self.assertEqual(wecom_paths._decode_corp_info_pb(prefix_unaligned, truncated=True), "纸鸢数字科技")

            pb_fb_long = (
                _pb_bytes_field(2, b"1970324900000099")
                + _pb_bytes_field(2, b"https://corp.example.com/a.png")
                + _pb_bytes_field(3, "青云智造".encode("utf-8"))
                + _pb_bytes_field(12, b"X" * 50_000)
            )
            b64_fb_url = base64.urlsafe_b64encode(pb_fb_long).decode("ascii")
            self.assertGreaterEqual(len(b64_fb_url), 60_000)
            self.assertEqual(
                wecom_paths._decode_corp_info_pb(b64_fb_url[:503].encode("ascii"), truncated=True),
                "青云智造",
            )
            (pdir / "io_data.json").write_text(
                '{"corp_info":"!!!bad!!!","other":1,"corp_info":"' + b64_fb_url + '"}',
                encoding="utf-8",
            )
            with mock.patch.object(wecom_paths, "_CORP_INFO_CHUNK_BYTES", 4096):
                self.assertEqual(acc.corp_name(), "青云智造")


if __name__ == "__main__":
    unittest.main()
