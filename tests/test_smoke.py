"""工程基座离线冒烟测试。"""
from __future__ import annotations

import importlib
import sqlite3
import tempfile
import tomllib
import unittest
from pathlib import Path

import wxarchive
from wxarchive.archive import SCHEMA

REPO_ROOT = Path(__file__).resolve().parent.parent


class SmokeTest(unittest.TestCase):
    """验证包结构、配置元数据与离线建表基础能力。"""

    def test_dual_client_imports(self) -> None:
        modules = [
            "wxarchive",
            "wxarchive.archive",
            "wxarchive.cli",
            "wxarchive.keycap",
            "wxarchive.media",
            "wxarchive.parser",
            "wxarchive.paths",
            "wxarchive.sqlcipher",
            "wxarchive.viewer",
            "wxarchive.wecom",
            "wxarchive.wecom.builder",
            "wxarchive.wecom.crypto",
            "wxarchive.wecom.keycap",
            "wxarchive.wecom.media",
            "wxarchive.wecom.parser",
            "wxarchive.wecom.paths",
            "wxarchive.wecom.pb",
        ]
        for mod_name in modules:
            with self.subTest(module=mod_name):
                mod = importlib.import_module(mod_name)
                self.assertIsNotNone(mod)

    def test_version_matches_pyproject(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = data.get("project", {})
        self.assertEqual(project.get("name"), "wxarchive")
        self.assertEqual(project.get("version"), wxarchive.__version__)
        self.assertEqual(
            project.get("scripts", {}).get("wxarchive"),
            "wxarchive.cli:main",
        )

    def test_ship_queue_toml_valid(self) -> None:
        cfg_path = REPO_ROOT / ".agents" / "ship-queue.toml"
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        verify = data.get("verify", {})
        self.assertEqual(verify.get("optional_symlinks"), [".venv"])
        self.assertEqual(verify.get("retries"), 1)
        self.assertEqual(verify.get("timeout_seconds"), 120)
        commands = verify.get("commands", [])
        self.assertEqual([cmd.get("label") for cmd in commands], ["compileall", "unittest"])

    def test_archive_schema_and_trigram_fts_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "archive.db"
            con = sqlite3.connect(db_path)
            try:
                con.executescript(SCHEMA)
                tables = {
                    row[0]
                    for row in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                self.assertTrue(
                    {"messages", "media", "sessions", "contacts", "meta", "msg_fts"}.issubset(
                        tables
                    )
                )
                con.execute(
                    "INSERT INTO msg_fts(text, talker_name, uid) VALUES (?, ?, ?)",
                    ("测试中文子串检索", "测试会话", "u1"),
                )
                hits = con.execute(
                    "SELECT uid FROM msg_fts WHERE msg_fts MATCH ?",
                    ("文子串",),
                ).fetchall()
                self.assertEqual(hits, [("u1",)])
            finally:
                con.close()


if __name__ == "__main__":
    unittest.main()
