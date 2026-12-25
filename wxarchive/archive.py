"""归一化入库：解密库 + 媒体 → 一个可检索的 archive.db。

为什么要多一层库
----------------
微信原始库是「一个会话一张 Msg_<md5> 表 + zstd 压缩 + XML 混杂」的形态，
直接拿去分析或喂给模型都是噪声。这里统一成一张 messages 表：

  * uid 幂等（重复跑不会重复入库，可增量）
  * 文字/链接/图片/视频/文件都有各自的 kind 与 media_path
  * 建 FTS5 trigram 索引，中文可以子串检索

每次跑完额外导出 JSONL —— SQLite 需要工具才能读，JSONL 十年后任何编辑器都能打开。
"""
from __future__ import annotations

import contextlib
import datetime
import filecmp
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import tempfile
from typing import Dict, List, Optional, Set, Tuple
import urllib.parse

import zstandard

from . import media as media_mod
from . import parser, paths
from .markdown import md_inline_code, md_media_line, md_safe_url, md_single_line
from .media import normalize_ts

ZSTD = zstandard.ZstdDecompressor()
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
MAX_UNZSTD_BYTES = 16 * 1024 * 1024
_MAX_RECORD_DEPTH = 16
DIRECT_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp"}
_MSG_TABLE_RE = re.compile(r"^Msg_[0-9a-fA-F]{32}$")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize_terminal_text(s) -> str:
    """剥离终端输出中的 ANSI CSI/OSC/ESC 序列、C1 控制符及危险 C0 控制符（含 \\r / \\x07）。"""
    if s is None:
        return ""
    text = str(s)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub("", text)
    return text


def ensure_dir_0700(path: str, chmod_if_existing: bool = False) -> bool:
    """确保目录存在：仅对本次新创建的目录（及允许收敛的专属目录）设置 0o700，严禁修改既有父目录权限。"""
    abs_p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(abs_p):
        return False
    if os.path.isdir(abs_p):
        if chmod_if_existing:
            try:
                os.chmod(abs_p, 0o700)
            except OSError:
                pass
        return False
    missing: List[str] = []
    cur = abs_p
    while cur and not os.path.lexists(cur):
        missing.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    os.makedirs(abs_p, mode=0o700, exist_ok=True)
    for d in reversed(missing):
        if not os.path.islink(d) and os.path.isdir(d):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
    return True


@contextlib.contextmanager
def atomic_write_file(path: str, mode: int = 0o600, encoding: str = "utf-8"):
    """同目录独占临时文件 + 0o600 + flush/fsync + os.replace 原子写盘，拒绝覆盖软链接与目录。"""
    abs_path = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(abs_path):
        raise OSError("拒绝覆盖软链接文件：%s" % abs_path)
    if os.path.isdir(abs_path):
        raise IsADirectoryError("目标路径已是目录：%s" % abs_path)
    parent = os.path.dirname(abs_path) or "."
    ensure_dir_0700(parent, chmod_if_existing=False)
    fd, tmp_path = tempfile.mkstemp(
        dir=parent,
        prefix=".%s-" % (os.path.basename(abs_path) or "out"),
        suffix=".tmp",
    )
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding=encoding) as f:
            fd = -1
            yield f
            f.flush()
            os.fsync(f.fileno())
        if os.path.islink(abs_path):
            raise OSError("拒绝覆盖软链接文件：%s" % abs_path)
        os.replace(tmp_path, abs_path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _prepare_archive_db_path(archive_db: str) -> str:
    """校验 archive.db 非软链非目录；新建时以 0o600 独占预创建以消除权限窗口。"""
    abs_db = os.path.abspath(os.path.expanduser(archive_db))
    if os.path.islink(abs_db):
        raise OSError("归档数据库路径不能为软链接：%s" % abs_db)
    if os.path.isdir(abs_db):
        raise IsADirectoryError("归档数据库路径不能为目录：%s" % abs_db)
    parent = os.path.dirname(abs_db) or "."
    ensure_dir_0700(parent, chmod_if_existing=False)
    if not os.path.exists(abs_db):
        try:
            fd = os.open(abs_db, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        except FileExistsError:
            if os.path.islink(abs_db):
                raise OSError("归档数据库路径不能为软链接：%s" % abs_db)
        else:
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
    return abs_db


def _quote_ident(ident: str) -> str:
    if not isinstance(ident, str) or not ident or "\x00" in ident:
        raise ValueError("非法 SQL 标识符: %r" % (ident,))
    return '"' + ident.replace('"', '""') + '"'


def _open_ro_sqlite(path: str) -> sqlite3.Connection:
    abs_p = os.path.abspath(path)
    base_uri = "file:" + urllib.parse.quote(abs_p, safe="/")
    con: Optional[sqlite3.Connection] = None
    try:
        con = sqlite3.connect(base_uri + "?mode=ro", uri=True)
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        return con
    except sqlite3.OperationalError:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass
        if os.path.isfile(abs_p):
            return sqlite3.connect(base_uri + "?mode=ro&immutable=1", uri=True)
        raise
    except BaseException:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass
        raise


def _safe_file_size(path: str) -> int:
    if not path:
        return 0
    try:
        return int(os.path.getsize(path))
    except OSError:
        return 0


def _is_direct_image_path(path: str) -> bool:
    return bool(path) and os.path.splitext(path)[1].lower() in DIRECT_IMAGE_EXTS


def _collect_image_hashes(packed: bytes, xml_md5: str = "", xml_hdmd5: str = "") -> List[str]:
    out: List[str] = []
    seen = set()
    for raw in list(media_mod.hex32_in(packed)) + [xml_hdmd5, xml_md5]:
        h = (raw or "").strip().lower()
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _is_safe_archive_media(rel_path: str, base_dir: str) -> bool:
    """校验归档内媒体路径位于 base_dir/media 下且 media 目录本身与子路径均不含软链跳板。"""
    if not isinstance(rel_path, str) or not isinstance(base_dir, str):
        return False
    if not rel_path or not base_dir or "\x00" in rel_path or "\x00" in base_dir:
        return False
    if os.path.isabs(rel_path):
        return False
    norm = rel_path.replace("\\", "/")
    if ".." in norm.split("/"):
        return False
    media_root = os.path.join(base_dir, "media")
    src = os.path.join(base_dir, rel_path)
    return (
        media_mod._is_safe_regular_file(src, media_root)
        and media_mod._is_safe_regular_file(src, base_dir)
    )


def _collect_record_media_paths(rec, _depth: int = 0, _seen: Optional[set] = None) -> List[str]:
    out: List[str] = []
    if _depth > _MAX_RECORD_DEPTH or not isinstance(rec, dict):
        return out
    if _seen is None:
        _seen = set()
    rec_id = id(rec)
    if rec_id in _seen:
        return out
    _seen.add(rec_id)
    try:
        items = rec.get("items")
        if not isinstance(items, list):
            return out
        for it in items:
            if not isinstance(it, dict):
                continue
            mp = it.get("media_path")
            if isinstance(mp, str) and mp:
                out.append(mp)
            if it.get("kind") == "record" and isinstance(it.get("record"), dict):
                if _depth < _MAX_RECORD_DEPTH:
                    out.extend(_collect_record_media_paths(it["record"], _depth + 1, _seen))
    finally:
        _seen.discard(rec_id)
    return out


def _normalize_media_ext(path: str) -> str:
    return os.path.splitext(path or "")[1].lower()


def _sha256_regular_file(path: str) -> Optional[Tuple[int, str]]:
    """流式计算非软链常规文件的 (byte_size, sha256_hex)；不可读或空文件返回 None。"""
    fd = -1
    try:
        fd = media_mod._open_regular_ro(path)
        h = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
        if total <= 0:
            return None
        return total, h.hexdigest()
    except OSError:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _is_dedup_candidate_rel(rel_path: str, out_dir: str) -> bool:
    """判定相对路径是否为单账号 media/ 下可参与内容去重的健康非隐藏非临时常规文件。"""
    if not _is_safe_archive_media(rel_path, out_dir):
        return False
    norm = rel_path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    if any(p.startswith(".") for p in parts):
        return False
    base = parts[-1]
    if ".__tmp" in base:
        return False
    return True


def _replace_record_media_paths(
    rec, remap: Dict[str, str], _depth: int = 0, _seen: Optional[set] = None
) -> bool:
    if _depth > _MAX_RECORD_DEPTH or not isinstance(rec, dict) or not remap:
        return False
    if _seen is None:
        _seen = set()
    rec_id = id(rec)
    if rec_id in _seen:
        return False
    _seen.add(rec_id)
    changed = False
    try:
        items = rec.get("items")
        if not isinstance(items, list):
            return False
        for it in items:
            if not isinstance(it, dict):
                continue
            mp = it.get("media_path")
            if isinstance(mp, str) and mp in remap:
                it["media_path"] = remap[mp]
                changed = True
            if it.get("kind") == "record" and isinstance(it.get("record"), dict):
                if _depth < _MAX_RECORD_DEPTH:
                    if _replace_record_media_paths(it["record"], remap, _depth + 1, _seen):
                        changed = True
    finally:
        _seen.discard(rec_id)
    return changed


def _collect_db_referenced_media(cur: sqlite3.Cursor) -> Set[str]:
    """收集归档库全部表（messages.media_path、record extra 子树、media.out）引用的相对路径。"""
    refs: Set[str] = set()
    for mp, extra in cur.execute(
        "SELECT media_path, extra FROM messages"
        " WHERE (media_path IS NOT NULL AND media_path != '')"
        " OR (kind='record' AND extra IS NOT NULL AND extra != '')"
    ):
        mp_s = str(mp or "").strip()
        if mp_s:
            refs.add(mp_s)
        if extra:
            try:
                rec = json.loads(extra)
            except (TypeError, ValueError, RecursionError):
                rec = None
            if isinstance(rec, dict):
                for rp in _collect_record_media_paths(rec):
                    rp_s = str(rp or "").strip()
                    if rp_s:
                        refs.add(rp_s)
    for (out_p,) in cur.execute("SELECT out FROM media WHERE out IS NOT NULL AND out != ''"):
        op_s = str(out_p or "").strip()
        if op_s:
            refs.add(op_s)
    return refs


def _truncate_stem_utf8(stem: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = stem.encode("utf-8")
    if len(raw) <= max_bytes:
        return stem
    return raw[:max_bytes].decode("utf-8", "ignore")


def _resolve_non_colliding_media_name(
    media_dir: str,
    name: str,
    sha256: str = "",
    avoid_fn=None,
) -> str:
    """若目标文件已存在（或命中 avoid_fn），追加短内容哈希后缀（冲突递增）避免原地覆写。"""
    if not name or "\x00" in name or "/" in name or "\\" in name or name in (".", ".."):
        return name
    base_abs = os.path.join(media_dir, name)
    if not os.path.lexists(base_abs) and (avoid_fn is None or not avoid_fn(base_abs)):
        return name
    base_stem, base_ext = os.path.splitext(name)
    suffix = (sha256 or "new")[:8].lower()
    ext_bytes = len(base_ext.encode("utf-8"))
    idx = 1
    while True:
        tag = ("_%s" % suffix) if idx == 1 else ("_%s_%d" % (suffix, idx))
        max_stem_bytes = max(8, 240 - ext_bytes - len(tag.encode("utf-8")))
        cand = "%s%s%s" % (_truncate_stem_utf8(base_stem, max_stem_bytes), tag, base_ext)
        cand_abs = os.path.join(media_dir, cand)
        if not os.path.lexists(cand_abs) and (avoid_fn is None or not avoid_fn(cand_abs)):
            return cand
        idx += 1


class _AccountMediaDedupIndex:
    """单账号 out_dir/media/ 内基于 (file_size, sha256, normalized_ext) 的惰性内容去重索引。"""

    def __init__(self, out_dir: str):
        self.out_dir = out_dir
        self.media_dir = os.path.join(out_dir, "media")
        self._canonical: Dict[Tuple[int, str, str], str] = {}
        self._canonical_keys_by_rel: Dict[str, Set[Tuple[int, str, str]]] = {}
        self._pending_by_size_ext: Dict[Tuple[int, str], List[str]] = {}
        self._seen_rels: Set[str] = set()
        self._digest_by_rel: Dict[str, Tuple[Tuple[int, int, int, int], Tuple[int, str, str]]] = {}
        self._digest_by_ino: Dict[Tuple[int, int], Tuple[Tuple[int, int], str]] = {}

    def _set_canonical(self, key: Tuple[int, str, str], rel_path: str) -> None:
        old_rel = self._canonical.get(key)
        if old_rel is not None and old_rel != rel_path:
            old_keys = self._canonical_keys_by_rel.get(old_rel)
            if old_keys is not None:
                old_keys.discard(key)
                if not old_keys:
                    self._canonical_keys_by_rel.pop(old_rel, None)
        self._canonical[key] = rel_path
        self._canonical_keys_by_rel.setdefault(rel_path, set()).add(key)

    def _pop_canonical(self, key: Tuple[int, str, str]) -> Optional[str]:
        old_rel = self._canonical.pop(key, None)
        if old_rel is not None:
            old_keys = self._canonical_keys_by_rel.get(old_rel)
            if old_keys is not None:
                old_keys.discard(key)
                if not old_keys:
                    self._canonical_keys_by_rel.pop(old_rel, None)
        return old_rel

    def _evict_rel_from_canonical(
        self, rel_path: str, keep_key: Optional[Tuple[int, str, str]] = None,
    ) -> None:
        keys = self._canonical_keys_by_rel.get(rel_path)
        if not keys:
            return
        for k in list(keys):
            if keep_key is not None and k == keep_key:
                continue
            if self._canonical.get(k) == rel_path:
                self._canonical.pop(k, None)
            keys.discard(k)
        if not keys:
            self._canonical_keys_by_rel.pop(rel_path, None)

    def _is_healthy_rel(self, rel_path: str) -> bool:
        if not _is_dedup_candidate_rel(rel_path, self.out_dir):
            return False
        abs_p = os.path.join(self.out_dir, rel_path)
        try:
            st = os.lstat(abs_p)
            return stat.S_ISREG(st.st_mode) and st.st_size > 0
        except OSError:
            return False

    def _digest_for_rel(self, rel_path: str) -> Optional[Tuple[int, str, str]]:
        if not _is_dedup_candidate_rel(rel_path, self.out_dir):
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        abs_p = os.path.join(self.out_dir, rel_path)
        try:
            st = os.lstat(abs_p)
        except OSError:
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        ext = _normalize_media_ext(rel_path)
        st_meta = (st.st_dev, st.st_ino, int(st.st_size), int(st.st_mtime_ns))
        cached = self._digest_by_rel.get(rel_path)
        if cached is not None and cached[0] == st_meta and cached[1][2] == ext:
            return cached[1]
        ino_key = (st.st_dev, st.st_ino)
        ino_meta = (int(st.st_size), int(st.st_mtime_ns))
        cached_ino = self._digest_by_ino.get(ino_key)
        if cached_ino is not None and cached_ino[0] == ino_meta:
            sig = (cached_ino[0][0], cached_ino[1], ext)
            self._evict_rel_from_canonical(rel_path, keep_key=sig)
            self._digest_by_rel[rel_path] = (st_meta, sig)
            return sig
        dig = _sha256_regular_file(abs_p)
        if dig is None:
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        sz, sha = dig
        sig = (sz, sha, ext)
        self._evict_rel_from_canonical(rel_path, keep_key=sig)
        self._digest_by_rel[rel_path] = (st_meta, sig)
        self._digest_by_ino[ino_key] = (ino_meta, sha)
        return sig

    def register_lazy(self, rel_path: str) -> None:
        if not rel_path or rel_path in self._seen_rels:
            return
        if not _is_dedup_candidate_rel(rel_path, self.out_dir):
            return
        abs_p = os.path.join(self.out_dir, rel_path)
        try:
            st = os.lstat(abs_p)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            return
        self._seen_rels.add(rel_path)
        ext = _normalize_media_ext(rel_path)
        self._pending_by_size_ext.setdefault((int(st.st_size), ext), []).append(rel_path)

    def reset_and_preload(self, referenced_rels: Set[str]) -> None:
        self._canonical.clear()
        self._canonical_keys_by_rel.clear()
        self._pending_by_size_ext.clear()
        self._seen_rels.clear()
        self._digest_by_rel.clear()
        self._digest_by_ino.clear()

        for rel in sorted(referenced_rels):
            self.register_lazy(rel)

        if os.path.isdir(self.media_dir) and not os.path.islink(self.media_dir):
            for base, dirs, files in os.walk(self.media_dir, followlinks=False):
                dirs[:] = sorted(
                    d for d in dirs
                    if not d.startswith(".") and not os.path.islink(os.path.join(base, d))
                )
                for fn in sorted(files):
                    if fn.startswith(".") or ".__tmp" in fn:
                        continue
                    fp = os.path.join(base, fn)
                    rel = os.path.relpath(fp, self.out_dir)
                    self.register_lazy(rel)

    def find_existing(self, size: int, sha256: str, ext: str) -> Optional[str]:
        if size <= 0 or not sha256:
            return None
        norm_ext = (ext or "").lower()
        key = (int(size), sha256, norm_ext)
        canon = self._canonical.get(key)
        if canon is not None:
            if self._digest_for_rel(canon) == key:
                return canon
            self._pop_canonical(key)

        bucket = self._pending_by_size_ext.get((int(size), norm_ext))
        if not bucket:
            return None
        for cand_rel in list(bucket):
            sig = self._digest_for_rel(cand_rel)
            if sig is None:
                continue
            if (sig[0], sig[2]) != (int(size), norm_ext):
                continue
            existing_canon = self._canonical.get(sig)
            if existing_canon is None or (
                existing_canon != cand_rel and self._digest_for_rel(existing_canon) != sig
            ):
                self._set_canonical(sig, cand_rel)
            if sig == key:
                return self._canonical[key]
        return None

    def register(self, rel_path: str, size: int = 0, sha256: str = "") -> Optional[str]:
        if not _is_dedup_candidate_rel(rel_path, self.out_dir):
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        abs_p = os.path.join(self.out_dir, rel_path)
        try:
            st = os.lstat(abs_p)
        except OSError:
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            self._digest_by_rel.pop(rel_path, None)
            self._evict_rel_from_canonical(rel_path)
            return None
        ext = _normalize_media_ext(rel_path)
        if size <= 0 or not sha256 or int(size) != int(st.st_size):
            dig = _sha256_regular_file(abs_p)
            if dig is None:
                self._digest_by_rel.pop(rel_path, None)
                self._evict_rel_from_canonical(rel_path)
                return None
            size, sha256 = dig
        key = (int(size), sha256, ext)
        st_meta = (st.st_dev, st.st_ino, int(st.st_size), int(st.st_mtime_ns))
        ino_meta = (int(st.st_size), int(st.st_mtime_ns))

        # 主动驱逐该 rel_path 在 _canonical 与旧 _pending_by_size_ext 中的过期映射
        self._evict_rel_from_canonical(rel_path, keep_key=key)
        prev = self._digest_by_rel.get(rel_path)
        if prev is not None and prev[1] != key:
            old_bkey = (prev[1][0], prev[1][2])
            new_bkey = (int(size), ext)
            if old_bkey != new_bkey:
                old_bucket = self._pending_by_size_ext.get(old_bkey)
                if old_bucket and rel_path in old_bucket:
                    old_bucket.remove(rel_path)
                    if not old_bucket:
                        self._pending_by_size_ext.pop(old_bkey, None)

        self._digest_by_rel[rel_path] = (st_meta, key)
        self._digest_by_ino[(st.st_dev, st.st_ino)] = (ino_meta, sha256)
        self._seen_rels.add(rel_path)
        bucket = self._pending_by_size_ext.setdefault((int(size), ext), [])
        if rel_path not in bucket:
            bucket.append(rel_path)
        canon = self._canonical.get(key)
        if canon is None or canon == rel_path or self._digest_for_rel(canon) != key:
            self._set_canonical(key, rel_path)
            return rel_path
        return canon

    def compute_canonical_remap(self, referenced_rels: Set[str]) -> Dict[str, str]:
        """按 (file_size, sha256, normalized_ext) 归并存量重复引用至首个规范相对路径。"""
        by_size_ext: Dict[Tuple[int, str], List[str]] = {}
        for rel in sorted(referenced_rels):
            if not _is_dedup_candidate_rel(rel, self.out_dir):
                continue
            abs_p = os.path.join(self.out_dir, rel)
            try:
                st = os.lstat(abs_p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                continue
            by_size_ext.setdefault((int(st.st_size), _normalize_media_ext(rel)), []).append(rel)

        remap: Dict[str, str] = {}
        for (sz, ext), rels in by_size_ext.items():
            if len(rels) < 2:
                continue
            by_hash: Dict[str, List[str]] = {}
            for rel in rels:
                sig = self._digest_for_rel(rel)
                if sig is None or sig[0] != sz or sig[2] != ext:
                    continue
                by_hash.setdefault(sig[1], []).append(rel)
            for sha, group in by_hash.items():
                if len(group) < 2:
                    continue
                canon = sorted(group)[0]
                self._set_canonical((sz, sha, ext), canon)
                for dup_rel in group:
                    if dup_rel != canon:
                        remap[dup_rel] = canon
        return remap


def _dedup_archive_db_media(
    cur: sqlite3.Cursor, out_dir: str, dedup_index: _AccountMediaDedupIndex
) -> List[Tuple[str, Tuple]]:
    """归并存量 archive.db 内重复内容同后缀附件引用，返回被淘汰的 (rel_path, inode_key) 列表。"""
    refs = _collect_db_referenced_media(cur)
    remap = dedup_index.compute_canonical_remap(refs)
    if not remap:
        return []

    retired: List[Tuple[str, Tuple]] = []
    for dup_rel in sorted(remap):
        abs_dup = os.path.join(out_dir, dup_rel)
        try:
            st = os.lstat(abs_dup)
            if stat.S_ISREG(st.st_mode):
                retired.append((dup_rel, ("ino", st.st_dev, st.st_ino)))
        except OSError:
            pass

    for dup_rel, canon_rel in remap.items():
        cur.execute("UPDATE messages SET media_path=? WHERE media_path=?", (canon_rel, dup_rel))
        cur.execute("UPDATE media SET out=? WHERE out=?", (canon_rel, dup_rel))

    rec_rows = cur.execute(
        "SELECT rowid, extra FROM messages"
        " WHERE kind='record' AND extra IS NOT NULL AND extra != ''"
    ).fetchall()
    for rowid, extra in rec_rows:
        try:
            rec = json.loads(extra)
        except (TypeError, ValueError, RecursionError):
            continue
        if isinstance(rec, dict) and _replace_record_media_paths(rec, remap):
            cur.execute(
                "UPDATE messages SET extra=? WHERE rowid=?",
                (json.dumps(rec, ensure_ascii=False), int(rowid)),
            )
    return retired


def _cleanup_orphan_and_unreferenced_media(
    cur: sqlite3.Cursor, out_dir: str, candidates=(),
) -> int:
    """在事务 commit() 成功后，基于全表活跃物理文件 (st_dev, st_ino) 集合清理孤儿及零引用残留。"""
    active_inodes: Set[Tuple[int, int]] = set()
    for rp in _collect_db_referenced_media(cur):
        if not _is_safe_archive_media(rp, out_dir):
            continue
        abs_p = os.path.join(out_dir, rp)
        try:
            st = os.lstat(abs_p)
            if stat.S_ISREG(st.st_mode):
                active_inodes.add((st.st_dev, st.st_ino))
        except OSError:
            continue

    removed = 0
    for item in candidates:
        if isinstance(item, tuple) and len(item) == 2:
            old_rel_path, old_key = item
        else:
            old_rel_path, old_key = item, None
        if not isinstance(old_rel_path, str) or not old_rel_path or "\x00" in old_rel_path:
            continue
        if os.path.isabs(old_rel_path) or not _is_safe_archive_media(old_rel_path, out_dir):
            continue
        abs_old = os.path.join(out_dir, old_rel_path)
        try:
            st = os.lstat(abs_old)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if old_key is not None:
            if not (isinstance(old_key, tuple) and len(old_key) == 3 and old_key[0] == "ino"):
                continue
            if (st.st_dev, st.st_ino) != (old_key[1], old_key[2]):
                continue
        if (st.st_dev, st.st_ino) in active_inodes:
            continue
        try:
            os.unlink(abs_old)
            removed += 1
        except OSError:
            continue

    media_dir = os.path.join(out_dir, "media")
    if os.path.isdir(media_dir) and not os.path.islink(media_dir):
        for base, dirs, files in os.walk(media_dir, followlinks=False):
            dirs[:] = [
                d for d in dirs
                if not d.startswith(".") and not os.path.islink(os.path.join(base, d))
            ]
            for fn in files:
                if fn.startswith("."):
                    continue
                fp = os.path.join(base, fn)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if (st.st_dev, st.st_ino) in active_inodes:
                    continue
                rel_p = os.path.relpath(fp, out_dir)
                if not _is_safe_archive_media(rel_p, out_dir):
                    continue
                try:
                    os.unlink(fp)
                    removed += 1
                except OSError:
                    continue
    return removed

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages(
    uid         TEXT PRIMARY KEY,
    talker      TEXT,
    talker_name TEXT,
    sender      TEXT,
    sender_name TEXT,
    is_self     INTEGER DEFAULT 0,
    ts          INTEGER,
    local_type  INTEGER,
    kind        TEXT,
    text        TEXT,
    url         TEXT,
    quoted      TEXT,
    media_path  TEXT,
    media_kind  TEXT,
    src_table   TEXT,
    extra       TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_msg_ts ON messages(ts);
CREATE INDEX IF NOT EXISTS idx_msg_talker ON messages(talker, ts);

CREATE TABLE IF NOT EXISTS media(
    id     TEXT PRIMARY KEY,
    uid    TEXT,
    kind   TEXT,
    name   TEXT,
    src    TEXT,
    out    TEXT,
    size   INTEGER,
    status TEXT
);

CREATE TABLE IF NOT EXISTS sessions(
    talker    TEXT PRIMARY KEY,
    name      TEXT,
    msg_count INTEGER,
    first_ts  INTEGER,
    last_ts   INTEGER
);

CREATE TABLE IF NOT EXISTS contacts(
    username TEXT PRIMARY KEY,
    name     TEXT,
    remark   TEXT,
    nick     TEXT
);

CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);

CREATE VIRTUAL TABLE IF NOT EXISTS msg_fts USING fts5(
    text, talker_name, uid UNINDEXED, tokenize='trigram'
);
"""


def _is_zstd_magic(head: bytes) -> bool:
    if len(head) < 4:
        return False
    if head == _ZSTD_MAGIC:
        return True
    return head[1:4] == b"\x2a\x4d\x18" and 0x50 <= head[0] <= 0x5F


def unzstd(raw, max_bytes: int = MAX_UNZSTD_BYTES) -> str:
    if raw is None or max_bytes <= 0:
        return ""
    if isinstance(raw, str):
        if len(raw) * 4 <= max_bytes:
            return raw
        return raw.encode("utf-8", "ignore")[:max_bytes].decode("utf-8", "ignore")
    try:
        mv = memoryview(raw)
    except TypeError:
        return ""
    if mv.ndim != 1 or mv.itemsize != 1:
        try:
            mv = mv.cast("B")
        except (TypeError, ValueError):
            return ""
    if len(mv) == 0:
        return ""
    head = bytes(mv[:4])
    if not _is_zstd_magic(head):
        return bytes(mv[:max_bytes]).decode("utf-8", "ignore")
    chunks: List[bytes] = []
    total = 0
    try:
        with ZSTD.stream_reader(io.BytesIO(mv), read_across_frames=True) as reader:
            while total < max_bytes:
                chunk = reader.read1(min(64 * 1024, max_bytes - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
    except Exception:  # noqa: BLE001
        if not chunks:
            return ""
    return b"".join(chunks).decode("utf-8", "ignore")


def _safe_fmt_ts(raw_ts, fmt: str, fallback: str = "") -> str:
    norm = normalize_ts(raw_ts)
    if norm <= 0:
        return fallback
    try:
        return datetime.datetime.fromtimestamp(norm).strftime(fmt)
    except (ValueError, OSError, OverflowError):
        return fallback


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _format_ambiguous_talker_error(talker: str, sessions: List[sqlite3.Row]) -> str:
    safe_talker = sanitize_terminal_text(talker).replace("\n", " ")
    cands = "\n".join(
        "  - %s (%s)" % (
            sanitize_terminal_text(r["talker"]).replace("\n", " "),
            sanitize_terminal_text(r["name"] or r["talker"]).replace("\n", " "),
        )
        for r in sessions
    )
    return "匹配到多个会话（%s），请改用精确 talker ID 指定：\n%s" % (safe_talker, cands)


def _safe_name(s: str, limit: int = 40) -> str:
    s = re.sub(r"[^\w\u4e00-\u9fff.-]+", "_", s or "")[:limit]
    if not s or s in (".", ".."):
        return "x"
    return s


def _safe_ext(ext: str, default: str = "") -> str:
    clean = re.sub(r"[^\w.-]+", "", ext or "")[:16]
    if not clean or clean in (".", "..") or not clean.startswith("."):
        return default
    return clean


def _uid_tag(uid: str) -> str:
    """保留会话前缀、完整 uid 的 12 位 blake2b 短哈希与 local_id，避免跨会话/跨分片撞名。"""
    raw = uid if isinstance(uid, str) else str(uid or "")
    digest = hashlib.blake2b(raw.encode("utf-8", "replace"), digest_size=6).hexdigest()
    if ":" in raw:
        tbl, lid = raw.rsplit(":", 1)
        return "%s_%s_%s" % (_safe_name(tbl, 12), digest, _safe_name(lid, 16))
    return "%s_%s" % (_safe_name(raw, 16), digest)


def _safe_filename(title: str, limit: int = 60) -> str:
    stem, ext = os.path.splitext(title or "")
    ext = re.sub(r"[^\w.-]+", "", ext)[:16]
    stem_limit = max(8, limit - len(ext))
    return _safe_name(stem, stem_limit) + ext


def ensure_fts_aligned(cur: sqlite3.Cursor) -> bool:
    """检测存量 msg_fts 是否与 messages.rowid 失配；若失配则一次性重建对齐。"""
    msg_cnt = cur.execute("select count(*) from messages").fetchone()[0]
    fts_cnt = cur.execute("select count(*) from msg_fts").fetchone()[0]
    if msg_cnt == 0 and fts_cnt == 0:
        return False
    need_rebuild = msg_cnt != fts_cnt
    if not need_rebuild:
        misaligned = cur.execute(
            "select exists("
            "  select 1 from messages m"
            "  left join msg_fts f on f.rowid = m.rowid"
            "  where f.rowid is null or f.uid != m.uid"
            ")"
        ).fetchone()[0]
        need_rebuild = bool(misaligned)
    if not need_rebuild:
        return False
    cur.execute("delete from msg_fts")
    cur.execute(
        "insert into msg_fts(rowid, text, talker_name, uid)"
        " select rowid,"
        "  coalesce(text, '') || case when quoted is not null and quoted != '' then char(10) || quoted else '' end,"
        "  coalesce(talker_name, ''),"
        "  uid"
        " from messages"
    )
    return True


class Builder:
    def __init__(self, account, decrypted_dir: str, out_dir: str,
                 archive_db: str, media_key=None, max_media_mb: int = 50):
        if isinstance(max_media_mb, bool) or not isinstance(max_media_mb, int) or max_media_mb < 0:
            raise ValueError("max_media_mb 必须为 >= 0 的整数，收到：%r" % (max_media_mb,))
        self.account = account
        self.dec = os.path.expanduser(decrypted_dir)
        self.out_dir = os.path.expanduser(out_dir)
        self.media_dir = os.path.join(self.out_dir, "media")
        self.db_path = _prepare_archive_db_path(archive_db)
        self.key = media_key
        self._closed = True
        self.con = sqlite3.connect(self.db_path)
        self._closed = False
        try:
            self.con.executescript(SCHEMA)
            cols = {r[1] for r in self.con.execute("pragma table_info(messages)")}
            if "extra" not in cols:
                self.con.execute("alter table messages add column extra text default ''")
            self.con.commit()
            self.cur = self.con.cursor()
            self.names: Dict[str, str] = {}
            self.name2id: Dict[int, str] = {}
            self.talker_by_md5: Dict[str, str] = {}
            self.rec_index = media_mod.RecIndex(account, decrypted_dir=decrypted_dir)
            self._chat_image_index = media_mod.ChatImageIndex()
            self._video_index = media_mod.MediaDirIndex(account.video_dir)
            self._file_index = media_mod.MediaDirIndex(account.file_dir)
            self._media_dedup = _AccountMediaDedupIndex(self.out_dir)
            self.max_media_bytes = max_media_mb * 1024 * 1024
            self.stats = {"new": 0, "dup": 0, "media_ok": 0, "media_miss": 0,
                          "media_skipped": 0}
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> "Builder":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # ---------------------------------------------------------------- 元数据
    def load_contacts(self) -> bool:
        p = os.path.join(self.dec, "contact", "contact.db")
        if not media_mod._is_safe_regular_file(p, self.dec):
            return False
        existing = {
            u: (n or "", r or "", nk or "")
            for u, n, r, nk in self.cur.execute(
                "select username, name, remark, nick from contacts"
            )
        }
        pending: Dict[str, Tuple[str, str, str]] = {}
        con = _open_ro_sqlite(p)
        try:
            for username, remark, nick in con.execute(
                    "select username, remark, nick_name from contact"):
                name = remark or nick or username
                self.names[username] = name
                pending[username] = (name, remark or "", nick or "")
        finally:
            con.close()
        changed = False
        for username, row_val in pending.items():
            if existing.get(username) != row_val:
                self.cur.execute(
                    "insert or replace into contacts(username,name,remark,nick) values(?,?,?,?)",
                    (username, row_val[0], row_val[1], row_val[2]),
                )
                changed = True
        return changed

    def load_talkers(self) -> None:
        """Msg_<md5> 表名 → 会话 id：把已知 username 全部算一遍 md5 反查。"""
        cands = set(self.names)
        p = os.path.join(self.dec, "session", "session.db")
        if media_mod._is_safe_regular_file(p, self.dec):
            con = _open_ro_sqlite(p)
            try:
                for (u,) in con.execute("select username from SessionTable"):
                    cands.add(u)
            finally:
                con.close()
        for u in cands:
            self.talker_by_md5[self.account.md5(u)] = u

    # ---------------------------------------------------------------- 媒体
    def _is_healthy_media_file(self, rel_path: str) -> bool:
        if not _is_safe_archive_media(rel_path, self.out_dir):
            return False
        abs_p = os.path.join(self.out_dir, rel_path)
        try:
            return os.path.getsize(abs_p) > 0
        except OSError:
            return False

    def _is_healthy_direct_image(self, rel_path: str) -> bool:
        return _is_direct_image_path(rel_path) and self._is_healthy_media_file(rel_path)

    def _image_file_rank(self, rel_path: str) -> int:
        """健康图片落盘等级：0=健康直显图，1=健康 .wxgf，2=健康 .bin/其他非直显，3=缺失/坏文件。"""
        if not self._is_healthy_media_file(rel_path):
            return 3
        ext = os.path.splitext(rel_path)[1].lower()
        if ext in DIRECT_IMAGE_EXTS:
            return 0
        if ext == ".wxgf":
            return 1
        return 2

    def _needs_v2_corrupt_heal(
        self, old_rel_path: str, old_msrc: str, variants: List[str]
    ) -> bool:
        """判定存量直显图是否为旧版 V2 解密截断/损坏产物，需要重解自愈。"""
        if self.key is None or not variants or self._image_file_rank(old_rel_path) != 0:
            return False
        matched_src = ""
        if old_msrc:
            for p in variants:
                if os.path.basename(p) == old_msrc:
                    matched_src = p
                    break
        if not matched_src:
            matched_src = variants[0]
        expected = media_mod.inspect_v2_expected_image(matched_src, self.key)
        if expected is None:
            return False
        src_ext, expected_size = expected
        if src_ext not in ("jpg", "png", "gif", "webp"):
            return False
        abs_old = os.path.join(self.out_dir, old_rel_path)
        old_size = _safe_file_size(abs_old)
        if old_size != expected_size or not media_mod.has_valid_image_structure(abs_old):
            return True
        return False

    def _media_ref_key_abs(self, abs_p: str) -> Tuple:
        if abs_p and "\x00" not in abs_p:
            try:
                st = os.lstat(abs_p)
                if stat.S_ISREG(st.st_mode):
                    return ("ino", st.st_dev, st.st_ino)
            except OSError:
                pass
        return ("path", os.path.normpath(abs_p or ""))

    def _media_ref_key(self, rel_path: str) -> Tuple:
        """物理文件身份归一化键：常规文件用 (dev, ino) 兼容 APFS 大小写与等价路径，否则回退 normpath。"""
        if rel_path and "\x00" not in rel_path and not os.path.isabs(rel_path):
            return self._media_ref_key_abs(os.path.join(self.out_dir, rel_path))
        return ("path", os.path.normpath(rel_path or ""))

    def _safe_remove_orphan_media(self, rel_path: str) -> None:
        if not _is_safe_archive_media(rel_path, self.out_dir):
            return
        abs_old = os.path.join(self.out_dir, rel_path)
        try:
            os.remove(abs_old)
        except OSError:
            pass

    def _find_image_candidates(self, talker: str, ts: int, packed: bytes,
                               xml_md5: str = "", xml_hdmd5: str = "") -> List[str]:
        hashes = _collect_image_hashes(packed, xml_md5, xml_hdmd5)
        if not hashes:
            return []
        cands = media_mod.find_image_variants(
            self.account, talker, ts, hashes, index=self._chat_image_index
        )
        if not cands or min(media_mod._image_variant_tier(p) for p in cands) >= 2:
            hl_cands = self.rec_index.find_hardlink_images(hashes)
            if hl_cands:
                ranked: Dict[str, Tuple[int, int, int]] = {}
                for idx, p in enumerate(cands):
                    ranked[p] = (media_mod._image_variant_tier(p), 0, idx)
                for idx, p in enumerate(hl_cands):
                    key = (media_mod._image_variant_tier(p), 1, idx)
                    if p not in ranked or key < ranked[p]:
                        ranked[p] = key
                cands = [p for p, _ in sorted(ranked.items(), key=lambda kv: kv[1])]
        return cands

    def _save_image_from_variants(
        self,
        variants: List[str],
        stem_fn,
        allow_degraded: bool = True,
        min_bytes: int = 0,
        max_degraded_rank: int = 2,
        avoid_overwrite_fn=None,
    ) -> Tuple[Optional[str], str]:
        """按直显优先策略遍历候选源：优先采用直显图片，必要时暂存最优降级产物（.wxgf > .bin）。"""
        staged: Optional[Tuple[int, str, str, str]] = None

        def _rm(p: str) -> None:
            if p and os.path.lexists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

        def _resolve_non_colliding_dst(final_out: str, sha256: str) -> str:
            new_name = _resolve_non_colliding_media_name(
                self.media_dir,
                os.path.basename(final_out),
                sha256=sha256,
                avoid_fn=avoid_overwrite_fn,
            )
            return os.path.join(self.media_dir, new_name)

        def _publish_or_reuse(tmp_out: str, final_out: str, ext: str) -> Optional[str]:
            dig = _sha256_regular_file(tmp_out)
            if dig is not None:
                sz, sha = dig
                reused = self._media_dedup.find_existing(sz, sha, ext)
                if reused:
                    _rm(tmp_out)
                    return reused
                target = _resolve_non_colliding_dst(final_out, sha)
                try:
                    os.replace(tmp_out, target)
                except (OSError, ValueError):
                    _rm(tmp_out)
                    return None
                final_rel = os.path.relpath(target, self.out_dir)
                self._media_dedup.register(final_rel, size=sz, sha256=sha)
                return final_rel
            target = _resolve_non_colliding_dst(final_out, "new")
            try:
                os.replace(tmp_out, target)
            except (OSError, ValueError):
                _rm(tmp_out)
                return None
            final_rel = os.path.relpath(target, self.out_dir)
            self._media_dedup.register(final_rel)
            return final_rel

        for idx, src in enumerate(variants):
            stem = stem_fn(src)
            tmp_name = "%s.__tmp%d" % (stem, idx)
            try:
                tmp_out = media_mod.save_image(src, self.media_dir, self.key, name=tmp_name)
            except (OSError, ValueError):
                continue
            if not tmp_out or not os.path.isfile(tmp_out):
                continue
            try:
                size = os.path.getsize(tmp_out)
            except OSError:
                _rm(tmp_out)
                continue
            ext = os.path.splitext(tmp_out)[1].lower()
            if ext in DIRECT_IMAGE_EXTS and size > 0 and (min_bytes <= 0 or size > min_bytes):
                final_out = os.path.join(self.media_dir, stem + ext)
                rel_p = _publish_or_reuse(tmp_out, final_out, ext)
                if rel_p is None:
                    continue
                if staged is not None:
                    _rm(staged[1])
                return rel_p, os.path.basename(src)

            if allow_degraded and size > 0 and ext not in DIRECT_IMAGE_EXTS:
                rank = 0 if ext == ".wxgf" else (1 if ext == ".bin" else 2)
                if rank <= max_degraded_rank and (staged is None or rank < staged[0]):
                    if staged is not None:
                        _rm(staged[1])
                    staged = (rank, tmp_out, os.path.join(self.media_dir, stem + ext), os.path.basename(src))
                else:
                    _rm(tmp_out)
            else:
                _rm(tmp_out)

        if staged is not None:
            _, tmp_out, final_out, src_name = staged
            rel_p = _publish_or_reuse(tmp_out, final_out, _normalize_media_ext(final_out))
            if rel_p is None:
                return None, ""
            return rel_p, src_name
        return None, ""

    def _save_image(
        self,
        uid: str,
        talker: str,
        ts: int,
        packed: bytes,
        xml_md5: str,
        xml_hdmd5: str = "",
        variants: Optional[List[str]] = None,
        allow_degraded: bool = True,
        min_bytes: int = 0,
        max_degraded_rank: int = 2,
        avoid_overwrite_fn=None,
    ) -> Tuple[Optional[str], str]:
        if variants is None:
            variants = self._find_image_candidates(talker, ts, packed, xml_md5, xml_hdmd5)
        if not variants:
            return None, ""
        tag = _uid_tag(uid)
        return self._save_image_from_variants(
            variants,
            lambda src: "%s_%s" % (tag, _safe_name(os.path.basename(src).split(".")[0], 12)),
            allow_degraded=allow_degraded,
            min_bytes=min_bytes,
            max_degraded_rank=max_degraded_rank,
            avoid_overwrite_fn=avoid_overwrite_fn,
        )

    def _copy_or_reuse_media(self, src: str, name: str) -> Optional[str]:
        """先按单账号内容哈希索引查重复用；未命中时防覆写另存并原子克隆/拷贝登记索引。"""
        ext = _normalize_media_ext(name)
        dig = _sha256_regular_file(src)
        sha_hint = ""
        if dig is not None:
            sz, sha = dig
            sha_hint = sha
            reused = self._media_dedup.find_existing(sz, sha, ext)
            if reused:
                return reused
        safe_name = _resolve_non_colliding_media_name(self.media_dir, name, sha256=sha_hint)
        try:
            dst = media_mod.copy_media(src, self.media_dir, safe_name)
        except (OSError, ValueError):
            return None
        rel = os.path.relpath(dst, self.out_dir)
        if dig is not None:
            self._media_dedup.register(rel, size=dig[0], sha256=dig[1])
        else:
            self._media_dedup.register(rel)
        return rel

    def _save_video(self, uid: str, ts: int, md5: str,
                    packed: bytes = b"") -> Tuple[Optional[str], str]:
        names = ([md5] if md5 else []) + media_mod.hex32_in(packed)
        if not names:
            return None, ""
        src, _thumb = media_mod.find_video(self.account, names, ts, index=self._video_index)
        if not src:
            return None, ""
        try:
            src_size = os.path.getsize(src)
        except OSError:
            return None, ""
        if self.max_media_bytes > 0 and src_size > self.max_media_bytes:
            self.stats["media_skipped"] += 1
            return None, src
        stem, ext = os.path.splitext(os.path.basename(src))
        name = "%s_%s%s" % (_uid_tag(uid), _safe_name(stem, 12), _safe_ext(ext, ""))
        rel = self._copy_or_reuse_media(src, name)
        if not rel:
            return None, ""
        return rel, src

    def _save_file(self, uid: str, ts: int, title: str) -> Tuple[Optional[str], str]:
        src = media_mod.find_file(self.account, title, ts, index=self._file_index)
        if not src:
            return None, ""
        try:
            src_size = os.path.getsize(src)
        except OSError:
            return None, ""
        if self.max_media_bytes > 0 and src_size > self.max_media_bytes:
            self.stats["media_skipped"] += 1
            return None, src
        name = "%s_%s" % (_uid_tag(uid), _safe_filename(title, 60))
        rel = self._copy_or_reuse_media(src, name)
        if not rel:
            return None, ""
        return rel, src

    def _resolve_record_media(
        self,
        uid: str,
        talker_md5: str,
        lid: int,
        ts: int,
        packed: bytes,
        rec: Dict,
        old_rec: Optional[Dict] = None,
    ) -> Tuple[bool, List[Tuple[str, str]]]:
        """递归为合并转发（及嵌套合并转发）里的图片/视频/文件精准导出或自愈升级本地缓存媒体。"""
        slot = self.rec_index.get_slot(talker_md5, packed)
        bslot = self.rec_index.get_bubble(talker_md5, lid)
        is_heal = old_rec is not None
        changed = False
        changes: List[Tuple[str, str]] = []

        def _walk(node: Dict, old_node: Optional[Dict], prefix: str = "",
                  depth: int = 0, seen: Optional[set] = None) -> None:
            nonlocal changed
            if depth > _MAX_RECORD_DEPTH or not isinstance(node, dict):
                return
            if seen is None:
                seen = set()
            node_id = id(node)
            if node_id in seen:
                return
            seen.add(node_id)
            try:
                items = node.get("items")
                if not isinstance(items, list):
                    return
                raw_old_items = old_node.get("items") if isinstance(old_node, dict) else None
                old_items = raw_old_items if isinstance(raw_old_items, list) else []
                for idx, it in enumerate(items):
                    if not isinstance(it, dict):
                        continue
                    kind = it.get("kind")
                    did = it.get("dataid") or ""
                    idx_key = "%s%d" % (prefix, idx)
                    tag = "%s_r%s" % (_uid_tag(uid), idx_key)
                    old_it = (
                        old_items[idx]
                        if is_heal and idx < len(old_items) and isinstance(old_items[idx], dict)
                        and old_items[idx].get("kind") == kind
                        else None
                    )
                    old_mpath = (old_it.get("media_path") or "") if old_it else ""
                    old_msrc = (old_it.get("media_src") or "") if old_it else ""

                    if kind == "record" and isinstance(it.get("record"), dict):
                        if depth < _MAX_RECORD_DEPTH and id(it["record"]) not in seen:
                            old_sub = (
                                old_it.get("record")
                                if old_it and isinstance(old_it.get("record"), dict)
                                else None
                            )
                            _walk(it["record"], old_sub, prefix="%s_" % idx_key, depth=depth + 1, seen=seen)
                    elif kind == "image":
                        md5s = (it.get("fullmd5") or "", it.get("thumbfullmd5") or "")
                        cands = self.rec_index.find_image(slot, bslot, idx_key, did, md5s)
                        stem_fn = lambda src, _tag=tag: "%s_%s" % (_tag, _safe_name(os.path.basename(src).split(".")[0], 12))
                        if not is_heal:
                            rel_p, src_name = self._save_image_from_variants(cands, stem_fn, allow_degraded=True)
                            if rel_p:
                                it["media_path"] = rel_p
                                it["media_src"] = src_name
                                self.stats["media_ok"] += 1
                                changed = True
                                changes.append(("", rel_p))
                        else:
                            img_rank = self._image_file_rank(old_mpath)
                            if img_rank > 0:
                                if img_rank == 3:
                                    rel_p, src_name = self._save_image_from_variants(
                                        cands, stem_fn, allow_degraded=True, max_degraded_rank=2,
                                    )
                                elif img_rank == 2:
                                    rel_p, src_name = self._save_image_from_variants(
                                        cands, stem_fn, allow_degraded=True, max_degraded_rank=0,
                                    )
                                else:
                                    rel_p, src_name = self._save_image_from_variants(
                                        cands, stem_fn, allow_degraded=False,
                                    )
                                if rel_p:
                                    it["media_path"] = rel_p
                                    it["media_src"] = src_name
                                    self.stats["media_ok"] += 1
                                    if rel_p != old_mpath or not old_mpath:
                                        changed = True
                                        changes.append((old_mpath, rel_p))
                                elif img_rank == 3:
                                    if old_mpath:
                                        changed = True
                                        changes.append((old_mpath, ""))
                                elif old_mpath:
                                    it["media_path"] = old_mpath
                                    if old_msrc:
                                        it["media_src"] = old_msrc
                            else:
                                it["media_path"] = old_mpath
                                if old_msrc:
                                    it["media_src"] = old_msrc
                                if cands:
                                    if self._needs_v2_corrupt_heal(old_mpath, old_msrc, cands):
                                        rel_p, src_name = self._save_image_from_variants(
                                            cands, stem_fn, allow_degraded=False,
                                        )
                                        if rel_p:
                                            it["media_path"] = rel_p
                                            it["media_src"] = src_name
                                            self.stats["media_ok"] += 1
                                            changed = True
                                            changes.append((old_mpath, rel_p))
                                    else:
                                        best_tier = media_mod._image_variant_tier(cands[0])
                                        if old_msrc:
                                            old_tier: Optional[int] = media_mod._image_variant_tier(old_msrc)
                                        else:
                                            base_stem = os.path.splitext(os.path.basename(old_mpath))[0].lower()
                                            if base_stem.endswith("_t"):
                                                old_tier = 2
                                            elif base_stem.endswith("_h"):
                                                old_tier = 0
                                            else:
                                                old_tier = None
                                        if old_tier is not None:
                                            if best_tier < old_tier:
                                                better = [p for p in cands if media_mod._image_variant_tier(p) < old_tier]
                                                rel_p, src_name = self._save_image_from_variants(
                                                    better, stem_fn, allow_degraded=False
                                                )
                                                if rel_p:
                                                    it["media_path"] = rel_p
                                                    it["media_src"] = src_name
                                                    self.stats["media_ok"] += 1
                                                    changed = True
                                                    changes.append((old_mpath, rel_p))
                                        elif best_tier in (0, 1):
                                            better = [p for p in cands if media_mod._image_variant_tier(p) in (0, 1)]
                                            try:
                                                old_size = os.path.getsize(os.path.join(self.out_dir, old_mpath))
                                            except OSError:
                                                old_size = 0
                                            rel_p, src_name = self._save_image_from_variants(
                                                better, stem_fn, allow_degraded=False, min_bytes=old_size
                                            )
                                            if rel_p:
                                                it["media_path"] = rel_p
                                                it["media_src"] = src_name
                                                self.stats["media_ok"] += 1
                                                changed = True
                                                changes.append((old_mpath, rel_p))
                    elif kind == "video":
                        if is_heal and self._is_healthy_media_file(old_mpath):
                            it["media_path"] = old_mpath
                        else:
                            src = self.rec_index.find_video(slot, idx_key, did)
                            if src and os.path.exists(src):
                                try:
                                    src_size = os.path.getsize(src)
                                except OSError:
                                    src_size = -1
                                if src_size < 0:
                                    if old_mpath:
                                        it["media_path"] = old_mpath
                                elif self.max_media_bytes > 0 and src_size > self.max_media_bytes:
                                    self.stats["media_skipped"] += 1
                                    if old_mpath:
                                        it["media_path"] = old_mpath
                                else:
                                    ext = _safe_ext(os.path.splitext(src)[1], ".mp4")
                                    rel_p = self._copy_or_reuse_media(
                                        src, "%s_%s%s" % (tag, _safe_name(idx_key, 24), ext),
                                    )
                                    if rel_p:
                                        it["media_path"] = rel_p
                                        self.stats["media_ok"] += 1
                                        if not is_heal or rel_p != old_mpath or not old_mpath:
                                            changed = True
                                            changes.append((old_mpath, rel_p))
                                    elif old_mpath:
                                        it["media_path"] = old_mpath
                            elif old_mpath:
                                it["media_path"] = old_mpath
                    elif kind == "file":
                        if is_heal and self._is_healthy_media_file(old_mpath):
                            it["media_path"] = old_mpath
                        else:
                            fname = it.get("title") or ""
                            src = self.rec_index.find_file(slot, talker_md5, idx_key, did, fname)
                            if not src and fname:
                                src = media_mod.find_file(self.account, fname, ts, index=self._file_index)
                            if src and os.path.exists(src):
                                try:
                                    src_size = os.path.getsize(src)
                                except OSError:
                                    src_size = -1
                                if src_size < 0:
                                    if old_mpath:
                                        it["media_path"] = old_mpath
                                elif self.max_media_bytes > 0 and src_size > self.max_media_bytes:
                                    self.stats["media_skipped"] += 1
                                    if old_mpath:
                                        it["media_path"] = old_mpath
                                else:
                                    rel_p = self._copy_or_reuse_media(
                                        src, "%s_%s" % (tag, _safe_filename(fname or os.path.basename(src), 60)),
                                    )
                                    if rel_p:
                                        it["media_path"] = rel_p
                                        self.stats["media_ok"] += 1
                                        if not is_heal or rel_p != old_mpath or not old_mpath:
                                            changed = True
                                            changes.append((old_mpath, rel_p))
                                    elif old_mpath:
                                        it["media_path"] = old_mpath
                            elif old_mpath:
                                it["media_path"] = old_mpath
                    it.pop("dataid", None)
                    it.pop("fullmd5", None)
                    it.pop("thumbfullmd5", None)
            finally:
                seen.discard(node_id)

        _walk(rec, old_rec)
        return changed, changes

    # ---------------------------------------------------------------- FTS & 名称同步
    def _update_fts_row(self, msg_rowid: int, uid: str, fts_text: str, talker_name: str) -> None:
        row = self.cur.execute(
            "select uid from msg_fts where rowid=?", (msg_rowid,)
        ).fetchone()
        if row:
            self.cur.execute("delete from msg_fts where rowid=?", (msg_rowid,))
        if not row or row[0] != uid:
            # 兼容旧库无对齐 rowid 时回退 uid 清理
            self.cur.execute("delete from msg_fts where uid=?", (uid,))
        self.cur.execute(
            "insert into msg_fts(rowid, text, talker_name, uid) values(?,?,?,?)",
            (msg_rowid, fts_text, talker_name, uid),
        )

    def _sync_talker_names(self) -> bool:
        """通讯录有更新时，同步刷新历史消息与 msg_fts 中仍为旧名的 talker_name。"""
        stale = []
        for talker, old_name in self.cur.execute(
            "select distinct talker, talker_name from messages"
        ).fetchall():
            new_name = self.names.get(talker)
            if new_name and new_name != (old_name or ""):
                stale.append((talker, new_name))
        changed = False
        for talker, new_name in stale:
            rows = self.cur.execute(
                "select rowid, uid, text, quoted from messages"
                " where talker=? and (talker_name is null or talker_name != ?)",
                (talker, new_name),
            ).fetchall()
            if not rows:
                continue
            for msg_rowid, uid, mtext, mquoted in rows:
                fts_text = (mtext or "") + ("\n" + mquoted if mquoted else "")
                self._update_fts_row(msg_rowid, uid, fts_text, new_name)
            self.cur.execute(
                "update messages set talker_name=? where talker=? and (talker_name is null or talker_name != ?)",
                (new_name, talker, new_name),
            )
            changed = True
        return changed

    def _rebuild_sessions(self) -> bool:
        latest_names: Dict[str, str] = {}
        for talker, tname in self.cur.execute(
            "select talker, talker_name from messages"
            " where talker_name is not null and talker_name != '' and talker_name != talker"
            " order by ts desc, rowid desc"
        ):
            if talker not in latest_names:
                latest_names[talker] = tname
        agg = self.cur.execute(
            "select talker, count(*), COALESCE(MIN(CASE WHEN ts > 0 THEN ts END), 0),"
            " COALESCE(max(ts), 0) from messages group by talker"
        ).fetchall()
        existing_sessions = {
            talker: (name or "", int(cnt or 0), int(first_ts or 0), int(last_ts or 0))
            for talker, name, cnt, first_ts, last_ts in self.cur.execute(
                "select talker, name, msg_count, first_ts, last_ts from sessions"
            )
        }
        new_sessions: Dict[str, Tuple[str, int, int, int]] = {}
        for talker, cnt, first_ts, last_ts in agg:
            name = self.names.get(talker) or latest_names.get(talker) or talker
            new_sessions[talker] = (name, int(cnt or 0), int(first_ts or 0), int(last_ts or 0))
        if new_sessions == existing_sessions:
            return False
        for removed_talker in existing_sessions.keys() - new_sessions.keys():
            self.cur.execute("delete from sessions where talker=?", (removed_talker,))
        for talker, row_val in new_sessions.items():
            if existing_sessions.get(talker) != row_val:
                self.cur.execute(
                    "insert or replace into sessions(talker,name,msg_count,first_ts,last_ts)"
                    " values(?,?,?,?,?)",
                    (talker, row_val[0], row_val[1], row_val[2], row_val[3]),
                )
        return True

    def _set_meta_if_changed(self, key: str, value: str) -> bool:
        row = self.cur.execute("select v from meta where k=?", (key,)).fetchone()
        if row is not None and row[0] == value:
            return False
        self.cur.execute("insert or replace into meta(k,v) values(?,?)", (key, value))
        return True

    def _record_media_status(self, uid: str, info: Dict,
                             media_path: Optional[str], media_src: str) -> None:
        if media_path:
            self.stats["media_ok"] += 1
            m_status = "ok"
            m_name = os.path.basename(media_path)
            m_out = media_path
            abs_out = os.path.join(self.out_dir, media_path)
            m_size = _safe_file_size(abs_out)
        elif media_src:
            m_status = "skipped"
            m_name = os.path.basename(media_src)
            m_out = ""
            m_size = _safe_file_size(media_src)
        else:
            self.stats["media_miss"] += 1
            m_status = "missing"
            m_name = info.get("title") or ""
            m_out = ""
            m_size = 0
        self.cur.execute(
            "insert or replace into media(id,uid,kind,name,src,out,size,status)"
            " values(?,?,?,?,?,?,?,?)",
            (uid, uid, info["kind"], m_name, media_src, m_out, m_size, m_status),
        )

    # ---------------------------------------------------------------- 主流程
    def run(self, verbose: bool = True) -> Dict:
        msg_dir = os.path.join(self.dec, "message")
        shards = paths.find_message_shards(msg_dir)
        if not shards:
            raise SystemExit("找不到解密后的消息库（message_*.db）：%s" % msg_dir)

        media_ref_counts: Dict[Tuple, int] = {}
        pending_orphans: List[Tuple[str, Tuple]] = []
        changed = False

        try:
            if self.load_contacts():
                changed = True
            self.load_talkers()

            if ensure_fts_aligned(self.cur):
                changed = True

            existing: Dict[str, Tuple[int, str, str, str, str, str, str, str, str, str, int]] = {}
            for (
                rowid, uid, kind, text, tname, mpath, extra,
                quoted, url, old_sender, old_sname, old_is_self,
            ) in self.cur.execute(
                "select rowid, uid, kind, text, talker_name, media_path, extra,"
                " quoted, url, sender, sender_name, is_self from messages"
            ):
                mpath = mpath or ""
                extra = extra or ""
                existing[uid] = (
                    rowid, kind or "", text or "", tname or "", mpath, extra,
                    quoted or "", url or "", old_sender or "", old_sname or "", int(old_is_self or 0),
                )
                if mpath:
                    mk = self._media_ref_key(mpath)
                    media_ref_counts[mk] = media_ref_counts.get(mk, 0) + 1
                if extra and (kind or "") == "record":
                    try:
                        for rp in _collect_record_media_paths(json.loads(extra)):
                            rk = self._media_ref_key(rp)
                            media_ref_counts[rk] = media_ref_counts.get(rk, 0) + 1
                    except Exception:  # noqa: BLE001
                        pass

            existing_media: Dict[str, Tuple[str, int, str]] = {}
            for m_uid, m_src, m_size, m_status in self.cur.execute(
                "select uid, src, size, status from media"
            ):
                existing_media[m_uid] = (m_src or "", int(m_size or 0), m_status or "")

            self._media_dedup.reset_and_preload(_collect_db_referenced_media(self.cur))

            def _update_media_refs(
                old_p: str, new_p: str, old_key: Optional[Tuple] = None
            ) -> None:
                new_key = self._media_ref_key(new_p) if new_p else None
                if new_key is not None:
                    media_ref_counts[new_key] = media_ref_counts.get(new_key, 0) + 1
                if old_p:
                    if old_key is None:
                        old_key = self._media_ref_key(old_p)
                    left = media_ref_counts.get(old_key, 0) - 1
                    if left <= 0:
                        media_ref_counts.pop(old_key, None)
                    else:
                        media_ref_counts[old_key] = left
                    if new_key != old_key and left <= 0:
                        pending_orphans.append((old_p, old_key))

            for shard_idx, msg_db in shards:
                if not media_mod._is_safe_regular_file(msg_db, self.dec):
                    continue
                src = _open_ro_sqlite(msg_db)
                try:
                    s = src.cursor()
                    name2id: Dict[int, str] = {}
                    try:
                        for rowid, user_name in s.execute("select rowid, user_name from Name2Id"):
                            name2id[rowid] = user_name
                    except Exception:  # noqa: BLE001
                        pass
                    self.name2id = name2id
                    known_users = (
                        {u for u in self.names if u and not u.endswith("@chatroom")}
                        | {u for u in name2id.values() if u and not u.endswith("@chatroom")}
                    )

                    tables = [
                        r[0]
                        for r in s.execute(
                            "select name from sqlite_master where type='table' and name glob 'Msg_*'"
                        )
                        if isinstance(r[0], str) and _MSG_TABLE_RE.match(r[0])
                    ]
                    for table in tables:
                        md5 = table[4:]
                        talker = self.talker_by_md5.get(md5.lower(), md5)
                        talker_name = self.names.get(talker, talker)
                        is_group = talker.endswith("@chatroom") or bool(media_mod.HEX32_FULL.match(talker.lower()))
                        src_table = table if shard_idx == 0 else ("m%d:%s" % (shard_idx, table))
                        try:
                            row_cur = s.execute(
                                "select local_id, server_id, local_type, create_time, message_content,"
                                " packed_info_data, WCDB_CT_message_content, real_sender_id"
                                " from %s order by create_time" % _quote_ident(table)
                            )
                        except sqlite3.Error as exc:
                            if verbose:
                                print("  跳过 %s：%s" % (src_table, exc))
                            continue

                        while True:
                            try:
                                row = row_cur.fetchone()
                            except sqlite3.Error as exc:
                                if verbose:
                                    print("  跳过 %s：%s" % (src_table, exc))
                                break
                            if row is None:
                                break
                            lid, server_id, ltype, ts, content, packed, ct, sender_id = row
                            ts = normalize_ts(ts)
                            raw_text = unzstd(content) if ct == 4 else (
                                content.decode("utf-8", "ignore") if isinstance(content, bytes) else (content or ""))
                            raw_sender = name2id.get(sender_id, "")
                            prefix_sender, clean_raw = parser.strip_sender_prefix(
                                raw_text, sender=raw_sender, is_group=is_group, known_users=known_users,
                            )
                            info = parser.parse(ltype, clean_raw, packed or b"")
                            uid = ("%s:%s" % (table, lid)) if shard_idx == 0 else ("m%d:%s:%s" % (shard_idx, table, lid))
                            sender = raw_sender or prefix_sender
                            is_self = 1 if self.account.is_me(sender) else 0
                            sname = "我" if is_self else self.names.get(sender, sender or "")

                            exists = existing.get(uid)
                            if exists:
                                (
                                    msg_rowid, old_kind, old_text, old_tname, old_media_path, old_extra,
                                    old_quoted, old_url, old_sender, old_sname, old_is_self,
                                ) = exists
                                cur_kind = old_kind
                                cur_text = old_text
                                cur_tname = old_tname
                                cur_media_path = old_media_path
                                cur_extra = old_extra
                                cur_quoted = old_quoted
                                cur_url = old_url
                                cur_sender = old_sender
                                cur_sname = old_sname
                                cur_is_self = old_is_self

                                # 发言人反补与备注刷新
                                if sender and (
                                    not cur_sender
                                    or is_self != cur_is_self
                                    or (sname and sname != cur_sname and cur_sname in ("", cur_sender))
                                ):
                                    self.cur.execute(
                                        "update messages set sender=?, sender_name=?, is_self=? where uid=?",
                                        (sender, sname, is_self, uid),
                                    )
                                    changed = True
                                    cur_sender = sender
                                    cur_sname = sname
                                    cur_is_self = is_self

                                # 正文/引用/系统消息增量清洗（含语音转文字补齐）
                                need_voice_heal = info["kind"] == "voice" and len(info["text"]) > len(cur_text)
                                need_prefix_heal = (
                                    bool(prefix_sender)
                                    and info["kind"] in ("text", "quote")
                                    and (
                                        info["text"] != cur_text
                                        or info["quoted"] != cur_quoted
                                        or info["kind"] != cur_kind
                                        or info["url"] != cur_url
                                    )
                                )
                                need_quoted_heal = (
                                    info["kind"] in ("text", "quote")
                                    and bool(info["quoted"])
                                    and info["quoted"] != cur_quoted
                                )
                                need_sysmsg_heal = (
                                    info["kind"] == "system"
                                    and bool(info["text"])
                                    and info["text"] != cur_text
                                    and ("<" in clean_raw or bool(prefix_sender))
                                )
                                if need_voice_heal or need_prefix_heal or need_quoted_heal or need_sysmsg_heal:
                                    self.cur.execute(
                                        "update messages set kind=?, text=?, url=?, quoted=? where uid=?",
                                        (info["kind"], info["text"], info["url"], info["quoted"], uid),
                                    )
                                    fts_text = info["text"] + ("\n" + info["quoted"] if info.get("quoted") else "")
                                    self._update_fts_row(msg_rowid, uid, fts_text, talker_name)
                                    changed = True
                                    cur_kind = info["kind"]
                                    cur_text = info["text"]
                                    cur_tname = talker_name
                                    cur_url = info["url"]
                                    cur_quoted = info["quoted"]

                                if info["kind"] == "image":
                                    old_media_key = self._media_ref_key(cur_media_path) if cur_media_path else None

                                    def _avoid_overwrite_img(abs_p: str, _ok=old_media_key) -> bool:
                                        key = self._media_ref_key_abs(abs_p)
                                        cnt = media_ref_counts.get(key, 0)
                                        if _ok is not None and key == _ok:
                                            return cnt > 1
                                        return cnt > 0

                                    img_rank = self._image_file_rank(cur_media_path)
                                    new_mpath: Optional[str] = None
                                    new_msrc = ""
                                    if img_rank == 3:
                                        new_mpath, new_msrc = self._save_image(
                                            uid, talker, ts, packed or b"", info["md5"],
                                            info.get("hdmd5", ""), allow_degraded=True, max_degraded_rank=2,
                                            avoid_overwrite_fn=_avoid_overwrite_img,
                                        )
                                    elif img_rank == 2:
                                        new_mpath, new_msrc = self._save_image(
                                            uid, talker, ts, packed or b"", info["md5"],
                                            info.get("hdmd5", ""), allow_degraded=True, max_degraded_rank=0,
                                            avoid_overwrite_fn=_avoid_overwrite_img,
                                        )
                                    elif img_rank == 1:
                                        new_mpath, new_msrc = self._save_image(
                                            uid, talker, ts, packed or b"", info["md5"],
                                            info.get("hdmd5", ""), allow_degraded=False,
                                            avoid_overwrite_fn=_avoid_overwrite_img,
                                        )
                                    else:
                                        variants = self._find_image_candidates(
                                            talker, ts, packed or b"", info["md5"], info.get("hdmd5", ""),
                                        )
                                        if variants:
                                            best_tier = media_mod._image_variant_tier(variants[0])
                                            old_msrc = existing_media.get(uid, ("", 0, ""))[0]
                                            if self._needs_v2_corrupt_heal(cur_media_path, old_msrc, variants):
                                                new_mpath, new_msrc = self._save_image(
                                                    uid, talker, ts, packed or b"", info["md5"],
                                                    info.get("hdmd5", ""), variants=variants,
                                                    allow_degraded=False,
                                                    avoid_overwrite_fn=_avoid_overwrite_img,
                                                )
                                            elif old_msrc:
                                                old_tier = media_mod._image_variant_tier(old_msrc)
                                                if best_tier < old_tier:
                                                    better = [
                                                        p for p in variants
                                                        if media_mod._image_variant_tier(p) < old_tier
                                                    ]
                                                    new_mpath, new_msrc = self._save_image(
                                                        uid, talker, ts, packed or b"", info["md5"],
                                                        info.get("hdmd5", ""), variants=better,
                                                        allow_degraded=False,
                                                        avoid_overwrite_fn=_avoid_overwrite_img,
                                                    )
                                            elif best_tier in (0, 1):
                                                better = [
                                                    p for p in variants
                                                    if media_mod._image_variant_tier(p) in (0, 1)
                                                ]
                                                old_size = _safe_file_size(os.path.join(self.out_dir, cur_media_path))
                                                new_mpath, new_msrc = self._save_image(
                                                    uid, talker, ts, packed or b"", info["md5"],
                                                    info.get("hdmd5", ""), variants=better,
                                                    allow_degraded=False, min_bytes=old_size,
                                                    avoid_overwrite_fn=_avoid_overwrite_img,
                                                )
                                    if new_mpath:
                                        self.cur.execute(
                                            "update messages set media_path=?, media_kind='image' where uid=?",
                                            (new_mpath, uid),
                                        )
                                        self._record_media_status(uid, info, new_mpath, new_msrc)
                                        changed = True
                                        abs_new = os.path.join(self.out_dir, new_mpath)
                                        new_size = _safe_file_size(abs_new)
                                        existing_media[uid] = (new_msrc, new_size, "ok")
                                        _update_media_refs(cur_media_path, new_mpath, old_key=old_media_key)
                                        cur_media_path = new_mpath
                                    elif img_rank == 3 and cur_media_path:
                                        self.cur.execute(
                                            "update messages set media_path='', media_kind='image' where uid=?",
                                            (uid,),
                                        )
                                        self._record_media_status(uid, info, None, "")
                                        changed = True
                                        existing_media[uid] = ("", 0, "missing")
                                        _update_media_refs(cur_media_path, "", old_key=old_media_key)
                                        cur_media_path = ""
                                elif info["kind"] in ("video", "file") and not cur_media_path:
                                    media_path, media_src = None, ""
                                    if info["kind"] == "video":
                                        media_path, media_src = self._save_video(uid, ts, info["md5"], packed or b"")
                                    elif info["kind"] == "file":
                                        media_path, media_src = self._save_file(uid, ts, info["title"])
                                    if media_path:
                                        self.cur.execute(
                                            "update messages set media_path=?, media_kind=? where uid=?",
                                            (media_path, info["kind"], uid),
                                        )
                                        self._record_media_status(uid, info, media_path, media_src)
                                        changed = True
                                        abs_new = os.path.join(self.out_dir, media_path)
                                        new_size = _safe_file_size(abs_new)
                                        existing_media[uid] = (media_src, new_size, "ok")
                                        cur_media_path = media_path
                                        _update_media_refs("", media_path)
                                    elif media_src:
                                        old_m_status = existing_media.get(uid, ("", 0, ""))[2]
                                        if old_m_status != "skipped":
                                            self._record_media_status(uid, info, None, media_src)
                                            changed = True
                                            s_size = _safe_file_size(media_src)
                                            existing_media[uid] = (media_src, s_size, "skipped")
                                elif info["kind"] == "record" and info.get("record"):
                                    old_rec_obj: Dict = {}
                                    if cur_extra:
                                        try:
                                            parsed_old = json.loads(cur_extra)
                                            if isinstance(parsed_old, dict):
                                                old_rec_obj = parsed_old
                                        except Exception:  # noqa: BLE001
                                            old_rec_obj = {}
                                    old_rec_keys = {
                                        rp: self._media_ref_key(rp)
                                        for rp in _collect_record_media_paths(old_rec_obj)
                                    }
                                    rec_changed, rec_changes = self._resolve_record_media(
                                        uid, md5, lid, ts, packed or b"", info["record"], old_rec=old_rec_obj,
                                    )
                                    if rec_changed:
                                        new_extra = json.dumps(info["record"], ensure_ascii=False)
                                        self.cur.execute(
                                            "update messages set extra=? where uid=?",
                                            (new_extra, uid),
                                        )
                                        changed = True
                                        cur_extra = new_extra
                                        for old_p, new_p in rec_changes:
                                            _update_media_refs(old_p, new_p, old_key=old_rec_keys.get(old_p))

                                existing[uid] = (
                                    msg_rowid, cur_kind, cur_text, cur_tname, cur_media_path, cur_extra,
                                    cur_quoted, cur_url, cur_sender, cur_sname, cur_is_self,
                                )
                                self.stats["dup"] += 1
                                continue

                            media_path, media_src = "", ""
                            extra_json = ""
                            rec_new_paths: List[str] = []
                            if info["kind"] == "image":
                                media_path, media_src = self._save_image(
                                    uid, talker, ts, packed or b"", info["md5"], info.get("hdmd5", ""),
                                )
                            elif info["kind"] == "video":
                                media_path, media_src = self._save_video(uid, ts, info["md5"], packed or b"")
                            elif info["kind"] == "file":
                                media_path, media_src = self._save_file(uid, ts, info["title"])
                            elif info["kind"] == "record" and info.get("record"):
                                _, rec_changes = self._resolve_record_media(
                                    uid, md5, lid, ts, packed or b"", info["record"],
                                )
                                rec_new_paths = [new_p for _, new_p in rec_changes if new_p]
                                extra_json = json.dumps(info["record"], ensure_ascii=False)

                            is_media_kind = info["kind"] in ("image", "video", "file")
                            media_kind = info["kind"] if is_media_kind else ""

                            self.cur.execute(
                                "insert or replace into messages(uid,talker,talker_name,sender,sender_name,"
                                "is_self,ts,local_type,kind,text,url,quoted,media_path,media_kind,src_table,extra)"
                                " values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (uid, talker, talker_name, sender, sname, is_self, ts, ltype,
                                 info["kind"], info["text"], info["url"], info["quoted"],
                                 media_path or "", media_kind, src_table, extra_json))
                            msg_rowid = self.cur.lastrowid
                            fts_text = info["text"] + ("\n" + info["quoted"] if info.get("quoted") else "")
                            self.cur.execute(
                                "insert into msg_fts(rowid,text,talker_name,uid) values(?,?,?,?)",
                                (msg_rowid, fts_text, talker_name, uid))
                            existing[uid] = (
                                msg_rowid, info["kind"], info["text"], talker_name, media_path or "", extra_json,
                                info["quoted"], info["url"], sender, sname, is_self,
                            )
                            if media_path:
                                mk = self._media_ref_key(media_path)
                                media_ref_counts[mk] = media_ref_counts.get(mk, 0) + 1
                            for rp in rec_new_paths:
                                rk = self._media_ref_key(rp)
                                media_ref_counts[rk] = media_ref_counts.get(rk, 0) + 1

                            if is_media_kind:
                                self._record_media_status(uid, info, media_path, media_src)
                                if media_path:
                                    abs_new = os.path.join(self.out_dir, media_path)
                                    m_size = _safe_file_size(abs_new)
                                    existing_media[uid] = (media_src, m_size, "ok")
                                elif media_src:
                                    m_size = _safe_file_size(media_src)
                                    existing_media[uid] = (media_src, m_size, "skipped")
                                else:
                                    existing_media[uid] = ("", 0, "missing")
                            self.stats["new"] += 1
                            changed = True
                finally:
                    src.close()

            before_dedup = self.con.total_changes
            dedup_retired = _dedup_archive_db_media(self.cur, self.out_dir, self._media_dedup)
            if dedup_retired or self.con.total_changes != before_dedup:
                changed = True
            pending_orphans.extend(dedup_retired)
            if self._sync_talker_names():
                changed = True
            if self._rebuild_sessions():
                changed = True
            if self._set_meta_if_changed("platform", "wechat"):
                changed = True
            if self._set_meta_if_changed("wxid", self.account.wxid):
                changed = True
            if not changed:
                built_row = self.cur.execute("select v from meta where k='built_at'").fetchone()
                if built_row is None or not built_row[0]:
                    changed = True
            if changed:
                self.cur.execute(
                    "insert or replace into meta(k,v) values('built_at',?)",
                    (datetime.datetime.now().isoformat(timespec="seconds"),),
                )
                self.con.commit()
            elif self.con.in_transaction:
                self.con.rollback()
        except BaseException:
            try:
                self.con.rollback()
            except sqlite3.Error:
                pass
            raise

        # 事务提交成功后，基于全表实际活跃物理文件 (st_dev, st_ino) 集合清理孤儿及零引用残留
        _cleanup_orphan_and_unreferenced_media(self.cur, self.out_dir, pending_orphans)

        self.stats["changed"] = changed
        return self.stats

    # ---------------------------------------------------------------- 导出
    def export_jsonl(self, path: str, limit: int = 0) -> int:
        q = ("select uid,talker,talker_name,sender,sender_name,is_self,ts,kind,text,url,"
             "quoted,media_path,extra from messages order by ts")
        params: Tuple = ()
        if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
            q += " limit ?"
            params = (limit,)
        n = 0
        with atomic_write_file(path, mode=0o600) as f:
            for row in self.con.execute(q, params):
                rec = {
                    "uid": row[0], "talker": row[1], "talker_name": row[2],
                    "sender": row[3], "sender_name": row[4], "is_self": bool(row[5]),
                    "time": _safe_fmt_ts(row[6], "%Y-%m-%d %H:%M:%S", fallback=""),
                    "ts": row[6], "kind": row[7], "text": row[8], "url": row[9],
                    "quoted": row[10], "media": row[11],
                }
                if row[12]:
                    try:
                        rec["record"] = json.loads(row[12])
                    except (TypeError, ValueError, RecursionError):
                        pass
                try:
                    line = json.dumps(rec, ensure_ascii=False)
                except (RecursionError, ValueError):
                    rec.pop("record", None)
                    line = json.dumps(rec, ensure_ascii=False)
                f.write(line + "\n")
                n += 1
        return n

    def export_markdown(self, path: str) -> int:
        """按会话导出可读的 markdown，方便直接归档或喂给别的工具。"""
        sessions = list(self.con.execute(
            "select talker,name,msg_count,first_ts,last_ts from sessions order by last_ts desc"))
        with atomic_write_file(path, mode=0o600) as f:
            f.write("# 微信聊天归档\n\n")
            f.write("导出时间：%s\n\n" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
            for talker, name, cnt, first, last in sessions:
                f.write("\n## %s（%d 条）\n\n" % (md_single_line(name or talker), cnt))
                f.write("时间范围：%s ~ %s\n\n" % (
                    _safe_fmt_ts(first, "%Y-%m-%d", fallback="0000-00-00"),
                    _safe_fmt_ts(last, "%Y-%m-%d", fallback="0000-00-00")))
                prev_day = None
                for ts, sender, is_self, kind, text, url, quoted, mpath in self.con.execute(
                        "select ts,sender_name,is_self,kind,text,url,quoted,media_path from messages"
                        " where talker=? order by ts", (talker,)):
                    day = _safe_fmt_ts(ts, "%Y-%m-%d", fallback="0000-00-00")
                    if day != prev_day:
                        f.write("\n### %s\n\n" % day)
                        prev_day = day
                    when = _safe_fmt_ts(ts, "%H:%M", fallback="00:00")
                    who = md_single_line("我" if is_self else (sender or "对方"))
                    text_safe = md_single_line(text)
                    line = "- `%s` **%s**：%s" % (when, who, text_safe)
                    if quoted:
                        line += "（引用：%s）" % md_single_line(quoted)
                    safe_url = md_safe_url(url)
                    if safe_url and safe_url not in text_safe:
                        line += " <%s>" % safe_url
                    if mpath and _is_safe_archive_media(mpath, self.out_dir):
                        line += " → %s" % md_inline_code(mpath)
                    f.write(line + "\n")
        return len(sessions)

    def close(self) -> None:
        if getattr(self, "_closed", True):
            return
        self._closed = True
        try:
            self.con.rollback()
        except sqlite3.Error:
            pass
        self.con.close()


# ---------------------------------------------------------------- 定向 Markdown 导出

_md_media_line = md_media_line


def _parse_date_bound(val: Optional[str], end: bool = False) -> Optional[int]:
    if not val:
        return None
    s = val.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.datetime.strptime(s, fmt)
            if fmt == "%Y-%m-%d" and end:
                dt = dt.replace(hour=23, minute=59, second=59)
            return int(dt.timestamp())
        except ValueError:
            continue
    raise SystemExit("时间格式无法识别：%s（请用 YYYY-MM-DD 或 YYYY-MM-DD HH:MM）" % val)


def _render_record_md(rec: Dict, resolve_path, depth: int = 1, _seen: Optional[set] = None) -> List[str]:
    if not isinstance(rec, dict):
        return []
    prefix = "> " * depth
    if _seen is None:
        _seen = set()
    rec_id = id(rec)
    if depth > _MAX_RECORD_DEPTH or rec_id in _seen:
        return ["%s- （嵌套过深，已省略）" % prefix]
    _seen.add(rec_id)
    try:
        title = md_single_line(rec.get("title") or "聊天记录")
        raw_items = rec.get("items")
        items = raw_items if isinstance(raw_items, list) else []
        lines = ["%s**📦 %s**（共 %d 条）" % (prefix, title, len(items)), prefix.rstrip()]
        for it in items:
            if not isinstance(it, dict):
                continue
            who = md_single_line(it.get("sender") or "未知")
            tm = (" %s" % md_inline_code(it["time"])) if it.get("time") else ""
            if it.get("kind") == "record" and isinstance(it.get("record"), dict):
                lines.append("%s- **%s**%s 转发了聊天记录：" % (prefix, who, tm))
                lines.extend(_render_record_md(it["record"], resolve_path, depth + 1, _seen))
                continue
            lines.append("%s- **%s**%s" % (prefix, who, tm))
            if it.get("quoted"):
                lines.append("%s  > 引用：%s" % (prefix, md_single_line(it["quoted"])))
            txt = (it.get("text") or "").strip() if isinstance(it.get("text"), str) else ""
            mref = resolve_path(it["media_path"]) if it.get("media_path") else ""
            if txt and not (it.get("kind") == "image" and txt == "[图片]" and mref):
                for ln in txt.splitlines():
                    lines.append("%s  %s" % (prefix, ln))
            safe_url = md_safe_url(it.get("url"))
            if safe_url and safe_url not in txt:
                lines.append("%s  <%s>" % (prefix, safe_url))
            if mref:
                lines.append("%s  %s" % (prefix, md_media_line(mref, it.get("title") or "")))
        return lines
    finally:
        _seen.discard(rec_id)


def export_segment_markdown(
    archive_db: str,
    base_dir: str,
    out_path: str,
    talker: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    keyword: Optional[str] = None,
    copy_media: bool = True,
) -> Dict:
    """按会话 / 时间段 / 关键词导出带媒体与图片的 Markdown。

    当 copy_media=True 时，若 out_path 为目录（或不以 .md 结尾），创建目录并生成
    chat.md + media/（只拷贝本段用到的媒体）；若 out_path 以 .md 结尾，则在同目录建
    <stem>_media/ 存放本段媒体。
    """
    if talker is not None and "\x00" in talker:
        raise SystemExit("会话筛选条件不能包含非法空字符（NUL）")
    if keyword is not None and "\x00" in keyword:
        raise SystemExit("关键词不能包含非法空字符（NUL）")

    con = None
    try:
        con = _open_ro_sqlite(archive_db)
        con.row_factory = sqlite3.Row
        cols = {r[1] for r in con.execute("pragma table_info(messages)")}
        has_extra = "extra" in cols

        where, params = [], []
        matched_sessions = []
        if talker:
            # 三级短路查询：1) 精确 talker ID → 2) 精确 name → 3) 转义 LIKE 模糊匹配
            sessions = con.execute(
                "select talker, name from sessions where talker=?",
                (talker,),
            ).fetchall()
            if not sessions:
                sessions = con.execute(
                    "select talker, name from sessions where name=?",
                    (talker,),
                ).fetchall()
                if len(sessions) > 1:
                    raise SystemExit(_format_ambiguous_talker_error(talker, sessions))
            if not sessions:
                pat = "%%%s%%" % _escape_like(talker)
                sessions = con.execute(
                    "select talker, name from sessions"
                    " where name like ? escape '\\' or talker like ? escape '\\'",
                    (pat, pat),
                ).fetchall()
                if not sessions:
                    safe_tk = sanitize_terminal_text(talker).replace("\n", " ")
                    raise SystemExit("找不到匹配的会话：%s（可先运行 list 查看会话名）" % safe_tk)
                if len(sessions) > 1:
                    raise SystemExit(_format_ambiguous_talker_error(talker, sessions))
            matched_sessions = [dict(r) for r in sessions]
            where.append("talker = ?")
            params.append(sessions[0]["talker"])

        ts_from = _parse_date_bound(date_from, end=False)
        ts_to = _parse_date_bound(date_to, end=True)
        if ts_from is not None:
            where.append("ts >= ?")
            params.append(ts_from)
        if ts_to is not None:
            where.append("ts <= ?")
            params.append(ts_to)
        if keyword:
            where.append("(text like ? escape '\\' or url like ? escape '\\' or quoted like ? escape '\\')")
            kw_pat = "%%%s%%" % _escape_like(keyword)
            params.extend([kw_pat, kw_pat, kw_pat])

        sql = ("select uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,quoted,media_path"
               + (",extra" if has_extra else ",'' as extra")
               + " from messages")
        if where:
            sql += " where " + " and ".join(where)
        sql += " order by ts asc"
        rows = [dict(r) for r in con.execute(sql, params).fetchall()]
    except sqlite3.Error as exc:
        raise SystemExit("归档数据库无法读取（%s）：%s" % (archive_db, exc))
    finally:
        if con is not None:
            con.close()

    if not rows:
        raise SystemExit("所选条件下没有匹配的消息。")

    out_abs = os.path.abspath(os.path.expanduser(out_path))
    if out_abs.lower().endswith(".md"):
        if os.path.islink(out_abs):
            raise SystemExit("输出文件不能为软链接：%s" % out_abs)
        if os.path.isdir(out_abs):
            raise SystemExit("输出路径是已有目录，无法写入 Markdown 文件：%s" % out_abs)
        md_file = out_abs
        out_root = os.path.dirname(md_file) or "."
        if os.path.lexists(out_root) and not os.path.isdir(out_root):
            raise SystemExit("输出父路径不是有效目录：%s" % out_root)
        stem = os.path.splitext(os.path.basename(md_file))[0]
        media_sub = stem + "_media"
    else:
        if os.path.lexists(out_abs) and (os.path.islink(out_abs) or not os.path.isdir(out_abs)):
            raise SystemExit("输出路径已存在且不是目录（或为软链接）：%s" % out_abs)
        out_root = out_abs
        md_file = os.path.join(out_root, "chat.md")
        if os.path.islink(md_file):
            raise SystemExit("目标 Markdown 文件不能为软链接：%s" % md_file)
        if os.path.isdir(md_file):
            raise SystemExit("目标 Markdown 路径已是目录，无法写入：%s" % md_file)
        media_sub = "media"
    media_dst_dir = os.path.join(out_root, media_sub)
    if copy_media and os.path.lexists(media_dst_dir) and (
        os.path.islink(media_dst_dir) or not os.path.isdir(media_dst_dir)
    ):
        raise SystemExit("媒体输出路径已存在且不是目录（或为软链接）：%s" % media_dst_dir)
    ensure_dir_0700(out_root, chmod_if_existing=False)

    copied = 0
    copied_cache: Dict[str, str] = {}
    used_names_ci: Set[str] = set()
    existing_ci: Dict[str, str] = {}
    if copy_media and os.path.isdir(media_dst_dir):
        try:
            for entry in os.listdir(media_dst_dir):
                existing_ci.setdefault(entry.casefold(), entry)
        except OSError:
            pass

    def _is_same_dest_file(src_path: str, dst_path: str) -> bool:
        try:
            dst_st = os.lstat(dst_path)
            if not stat.S_ISREG(dst_st.st_mode):
                return False
            src_st = os.stat(src_path)
            if os.path.samestat(src_st, dst_st):
                return True
            return dst_st.st_size == src_st.st_size and filecmp.cmp(src_path, dst_path, shallow=False)
        except OSError:
            return False

    def resolve_path(rel_media: str) -> str:
        nonlocal copied
        if not _is_safe_archive_media(rel_media, base_dir):
            return ""
        src = os.path.join(base_dir, rel_media)
        if not copy_media:
            return os.path.abspath(src)
        cache_key = os.path.realpath(src)
        if cache_key in copied_cache:
            return copied_cache[cache_key]
        fname = os.path.basename(src)
        try:
            media_mod._validate_output_name(fname)
        except ValueError:
            return ""
        stem, ext = os.path.splitext(fname)
        cand_name = fname
        suffix_idx = 2
        while True:
            cand_ci = cand_name.casefold()
            if cand_ci in used_names_ci:
                cand_name = "%s_%d%s" % (stem, suffix_idx, ext)
                suffix_idx += 1
                continue
            dst_cand = os.path.join(media_dst_dir, cand_name)
            if os.path.lexists(dst_cand):
                if not _is_same_dest_file(src, dst_cand):
                    cand_name = "%s_%d%s" % (stem, suffix_idx, ext)
                    suffix_idx += 1
                    continue
            elif cand_ci in existing_ci:
                cand_name = "%s_%d%s" % (stem, suffix_idx, ext)
                suffix_idx += 1
                continue
            break
        try:
            ensure_dir_0700(media_dst_dir, chmod_if_existing=False)
            media_mod.copy_media(src, media_dst_dir, cand_name)
        except (OSError, ValueError):
            return ""
        used_names_ci.add(cand_name.casefold())
        ref = "%s/%s" % (media_sub, cand_name)
        copied_cache[cache_key] = ref
        copied += 1
        return ref

    title_name = md_single_line(
        (matched_sessions[0]["name"] or matched_sessions[0]["talker"]) if len(matched_sessions) == 1 else (
            talker or "微信聊天记录")
    )
    t_min = _safe_fmt_ts(rows[0]["ts"], "%Y-%m-%d %H:%M", fallback="0000-00-00 00:00")
    t_max = _safe_fmt_ts(rows[-1]["ts"], "%Y-%m-%d %H:%M", fallback="0000-00-00 00:00")

    lines = [
        "# %s" % title_name,
        "",
        "- **时间范围**：%s ~ %s" % (t_min, t_max),
        "- **消息条数**：%d 条" % len(rows),
    ]
    if keyword:
        lines.append("- **关键词筛选**：%s" % md_inline_code(keyword))
    lines.extend(["- **导出时间**：%s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), ""])

    prev_day = None
    multi_talker = len({r["talker"] for r in rows}) > 1
    for r in rows:
        day = _safe_fmt_ts(r["ts"], "%Y-%m-%d", fallback="0000-00-00")
        if day != prev_day:
            lines.extend(["", "## %s" % day, ""])
            prev_day = day
        when = _safe_fmt_ts(r["ts"], "%H:%M", fallback="00:00")
        who = md_single_line("我" if r["is_self"] else (r["sender_name"] or "对方"))
        tlabel = (" · %s" % md_inline_code(r["talker_name"] or r["talker"])) if multi_talker else ""
        lines.append("### `%s` %s%s" % (when, who, tlabel))
        lines.append("")
        if r.get("quoted"):
            lines.append("> 引用：%s" % md_single_line(r["quoted"]))
            lines.append("")

        rec_obj = None
        if r["kind"] == "record" and r.get("extra"):
            try:
                rec_obj = json.loads(r["extra"])
            except Exception:  # noqa: BLE001
                rec_obj = None

        if isinstance(rec_obj, dict) and isinstance(rec_obj.get("items"), list) and rec_obj["items"]:
            lines.extend(_render_record_md(rec_obj, resolve_path, depth=1))
            lines.append("")
        else:
            txt = (r["text"] or "").strip() if isinstance(r.get("text"), str) else ""
            mref = resolve_path(r["media_path"]) if r.get("media_path") else ""
            if txt and not (r["kind"] == "image" and txt == "[图片]" and mref):
                lines.append(txt)
                lines.append("")
            safe_url = md_safe_url(r.get("url"))
            if safe_url and safe_url not in txt:
                lines.append("<%s>" % safe_url)
                lines.append("")
            if mref:
                lines.append(md_media_line(mref))
                lines.append("")

    try:
        with atomic_write_file(md_file, mode=0o600) as f:
            f.write("\n".join(lines).rstrip() + "\n")
    except OSError as exc:
        raise SystemExit("写入 Markdown 失败（%s）：%s" % (md_file, exc))

    return {"md": md_file, "messages": len(rows), "media": copied,
            "media_dir": media_dst_dir if (copy_media and copied) else ""}
