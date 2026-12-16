"""工程基座离线冒烟测试。"""
from __future__ import annotations

import ast
import importlib
import io
import sqlite3
import tempfile
import tokenize
import unittest
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.9/3.10
    tomllib = None

import wxarchive
from wxarchive.archive import SCHEMA

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_simple_toml(text: str) -> dict:
    """Python 3.9/3.10 无 tomllib 时的纯标准库轻量 TOML 解析器。"""
    root: dict = {}
    cur: dict = root
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith("[[") and raw.endswith("]]"):
            keys = [k.strip() for k in raw[2:-2].split(".")]
            target = root
            for k in keys[:-1]:
                target = target.setdefault(k, {})
            arr = target.setdefault(keys[-1], [])
            item: dict = {}
            arr.append(item)
            cur = item
            continue
        if raw.startswith("[") and raw.endswith("]"):
            keys = [k.strip() for k in raw[1:-1].split(".")]
            target = root
            for k in keys:
                target = target.setdefault(k, {})
            cur = target
            continue
        if "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        k = k.strip()
        v = v.strip()
        if v.startswith("["):
            while not v.endswith("]") and idx < len(lines):
                nxt = lines[idx].strip()
                idx += 1
                if nxt and not nxt.startswith("#"):
                    v += " " + nxt
        if v == "true":
            cur[k] = True
        elif v == "false":
            cur[k] = False
        else:
            cur[k] = ast.literal_eval(v)
    return root


def _load_toml(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if tomllib is not None:
        return tomllib.loads(text)
    return _parse_simple_toml(text)


def _node_has_bitor(node: ast.AST | None) -> bool:
    if node is None:
        return False
    return any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr) for n in ast.walk(node))


def _find_parenthesized_multi_with(src: str) -> list[int]:
    """检测 Python 3.10+ 括号多上下文 with (...): 语法行号。"""
    tokens = [
        tok
        for tok in tokenize.generate_tokens(io.StringIO(src).readline)
        if tok.type not in (tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT)
    ]
    bad_lines: list[int] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.type == tokenize.NAME and tok.string == "with" and i + 1 < n:
            nxt = tokens[i + 1]
            if nxt.type == tokenize.OP and nxt.string == "(":
                depth = 0
                has_comma_or_as = False
                j = i + 1
                while j < n:
                    t = tokens[j]
                    if t.type == tokenize.OP and t.string == "(":
                        depth += 1
                    elif t.type == tokenize.OP and t.string == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    elif depth == 1 and (
                        (t.type == tokenize.OP and t.string == ",")
                        or (t.type == tokenize.NAME and t.string == "as")
                    ):
                        has_comma_or_as = True
                    j += 1
                if j + 1 < n and tokens[j + 1].type == tokenize.OP and tokens[j + 1].string == ":" and has_comma_or_as:
                    bad_lines.append(tok.start[0])
    return bad_lines


class SmokeTest(unittest.TestCase):
    """验证包结构、配置元数据与离线建表基础能力。"""

    def test_dual_client_imports(self) -> None:
        modules = [
            "wxarchive",
            "wxarchive.archive",
            "wxarchive.cli",
            "wxarchive.keycap",
            "wxarchive.markdown",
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
        for data in (_load_toml(pyproject_path), _parse_simple_toml(pyproject_path.read_text(encoding="utf-8"))):
            project = data.get("project", {})
            self.assertEqual(project.get("name"), "wxarchive")
            self.assertEqual(project.get("version"), wxarchive.__version__)
            self.assertEqual(
                project.get("scripts", {}).get("wxarchive"),
                "wxarchive.cli:main",
            )

    def test_ship_queue_toml_valid(self) -> None:
        cfg_path = REPO_ROOT / ".agents" / "ship-queue.toml"
        for data in (_load_toml(cfg_path), _parse_simple_toml(cfg_path.read_text(encoding="utf-8"))):
            verify = data.get("verify", {})
            self.assertEqual(verify.get("optional_symlinks"), [".venv"])
            self.assertEqual(verify.get("retries"), 1)
            self.assertEqual(verify.get("timeout_seconds"), 120)
            commands = verify.get("commands", [])
            self.assertEqual([cmd.get("label") for cmd in commands], ["compileall", "unittest"])

    def test_python39_syntax_and_future_annotations_guard(self) -> None:
        py_files = sorted((REPO_ROOT / "wxarchive").rglob("*.py")) + sorted((REPO_ROOT / "tests").rglob("*.py"))
        self.assertTrue(py_files)
        for path in py_files:
            rel = str(path.relative_to(REPO_ROOT))
            src = path.read_text(encoding="utf-8")
            with self.subTest(file=rel):
                tree = ast.parse(src, filename=rel, feature_version=(3, 9))
                bad_with = _find_parenthesized_multi_with(src)
                self.assertEqual(
                    bad_with,
                    [],
                    msg=f"{rel} 存在 Python 3.10+ 括号多上下文 with 语法，行号：{bad_with}",
                )
                has_future = any(
                    isinstance(node, ast.ImportFrom)
                    and node.module == "__future__"
                    and any(alias.name == "annotations" for alias in node.names)
                    for node in tree.body
                )
                pep604_lines: list[int] = []
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if _node_has_bitor(node.returns):
                            pep604_lines.append(node.lineno)
                        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                            if _node_has_bitor(arg.annotation):
                                pep604_lines.append(arg.lineno)
                        if node.args.vararg and _node_has_bitor(node.args.vararg.annotation):
                            pep604_lines.append(node.args.vararg.lineno)
                        if node.args.kwarg and _node_has_bitor(node.args.kwarg.annotation):
                            pep604_lines.append(node.args.kwarg.lineno)
                    elif isinstance(node, ast.AnnAssign) and _node_has_bitor(node.annotation):
                        pep604_lines.append(node.lineno)
                if pep604_lines:
                    self.assertTrue(
                        has_future,
                        msg=f"{rel} 在行 {sorted(set(pep604_lines))} 使用了 PEP 604 联合类型但缺少 from __future__ import annotations",
                    )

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
