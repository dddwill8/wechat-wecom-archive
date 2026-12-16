"""企业微信（macOS 5.x）本地明文附件索引与拷贝落盘。

与个人微信（``.dat`` V2 混合加密）不同，企业微信本地缓存的图片、视频、Office/PDF/工程文件
全部是明文原文件，散落在：
1. ``Documents/Profiles/<Hash>/Caches/{Images,Files,Videos,Voices,Emotions,...}`` 及 ``Files/``
2. ``Library/Application Support/WXWork/Data/<vid>/{Cache,Emotion}`` 及容器 ``Downloads/``
3. ``WXWork/Data/<vid>/CacheMapping/<md5>.db`` 明文路径映射表

匹配优先级（避免同名缩略图顶替高清原图）：
``(原始字节数 + MD5)`` → ``32位Hash目录名(优先 _HD 高清目录)`` → ``原文件名(校验字节数)`` → ``唯一字节数``。
拷贝图片或无后缀缓存文件时自动按文件头魔数补正真实扩展名（例如缓存名为 ``.png`` 或 ``0`` 但实际为 JPEG）。
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
from typing import Dict, List, Optional, Tuple

from wxarchive.media import _is_safe_regular_file

_HEX32_RE = re.compile(r"([0-9a-fA-F]{32})")

MAGIC_EXTS: List[Tuple[bytes, str]] = [
    (b"\xff\xd8\xff", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"%PDF-", ".pdf"),
    (b"PK\x03\x04", ".zip"),
    (b"#!AMR", ".amr"),
    (b"\x02#!SILK_V3", ".silk"),
    (b"#!SILK_V3", ".silk"),
]

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".svg"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".webm", ".avi"}
OFFICE_ZIP_EXTS = {".docx", ".xlsx", ".pptx", ".xlsm", ".pptm", ".docm", ".apk", ".jar", ".idml", ".zip"}


def detect_magic_ext(path: str) -> str:
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        return ""
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return ".webp"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        return ".mov" if brand == b"qt  " else ".mp4"
    for magic, ext in MAGIC_EXTS:
        if head.startswith(magic):
            return ext
    return ""


def _safe_part(s: str, limit: int = 48) -> str:
    s = re.sub(r"[^\w\u4e00-\u9fff.-]+", "_", s or "").strip("._")
    return s[:limit] or "item"


def normalize_target_filename(src_path: str, preferred_name: str, tag: str) -> str:
    """生成落入 media/ 目录的安全目标文件名，并修正伪图片后缀或无后缀缓存文件。"""
    raw_name = preferred_name or os.path.basename(src_path)
    if raw_name in ("0", "1") or re.fullmatch(r"[0-9a-fA-F]{32}", raw_name):
        raw_name = ""
    stem, ext = os.path.splitext(raw_name)
    ext = re.sub(r"[^\w.]+", "", ext).lower()[:12]

    magic_ext = detect_magic_ext(src_path)
    if magic_ext in IMAGE_EXTS:
        # 缓存里常见名字叫 .png 或无后缀，实为 JPEG；以真实图像头为准
        ext = magic_ext
    elif not ext and magic_ext:
        # 若原文件本身有 .docx/.xlsx 等复合 zip 后缀则保留，仅在无后缀时用 magic_ext
        ext = magic_ext
    elif ext in OFFICE_ZIP_EXTS and magic_ext == ".zip":
        pass

    clean_stem = _safe_part(stem, 48) if stem else ""
    if clean_stem:
        return "%s_%s%s" % (tag, clean_stem, ext)
    return "%s%s" % (tag, ext or ".bin")


def copy_media_file(src: str, media_dir: str, out_name: str) -> str:
    os.makedirs(media_dir, exist_ok=True)
    dst = os.path.join(media_dir, out_name)
    if not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src):
        if os.path.exists(dst):
            try:
                os.chmod(dst, 0o644)
            except OSError:
                pass
        shutil.copy2(src, dst)
        try:
            os.chmod(dst, 0o644)
        except OSError:
            pass
    return dst


def _allowed_media_roots(account) -> List[str]:
    """构建企业微信单账号合法附件白名单根目录集合（不含 container 顶层与 data_dir）。"""
    roots: List[str] = []
    profile_dir = getattr(account, "profile_dir", "") or ""
    if profile_dir:
        roots.append(os.path.join(profile_dir, "Caches"))
        roots.append(os.path.join(profile_dir, "Files"))
    for d in (getattr(account, "cache_dir", ""), getattr(account, "emotion_dir", "")):
        if d:
            roots.append(d)
    container = getattr(account, "container", "") or ""
    if container:
        roots.append(os.path.join(container, "Downloads"))
    if hasattr(account, "media_roots"):
        for r, _ in account.media_roots():
            if r:
                roots.append(r)
    seen = set()
    out: List[str] = []
    for r in roots:
        if r and r not in seen and os.path.isdir(r):
            seen.add(r)
            out.append(r)
    return out


class WeComMediaIndex:
    """单账号明文附件多维索引（路径 Hash + 字节数分桶 + 懒计算内容 MD5 + 文件名）。"""

    def __init__(self, account, decrypted_dir: str = ""):
        self.account = account
        self._allowed_roots = _allowed_media_roots(account)
        # h32_lower -> [(priority, size, path, kind_hint), ...]  (priority 越小越优先，如 _HD 原图=0)
        self.by_hash: Dict[str, List[Tuple[int, int, str, str]]] = {}
        # size_bytes -> [(mtime, path, kind_hint), ...]
        self.by_size: Dict[int, List[Tuple[float, str, str]]] = {}
        # basename_lower -> [(mtime, size, path, kind_hint), ...]
        self.by_name: Dict[str, List[Tuple[float, int, str, str]]] = {}
        # path -> md5_hex (懒计算缓存)
        self._md5_cache: Dict[str, str] = {}
        self.total_indexed = 0

        seen_paths = set()
        for root_dir, kind_hint in account.media_roots():
            for base, _dirs, files in os.walk(root_dir):
                for fn in files:
                    if fn in (".DS_Store", "Thumbs.db") or fn.endswith(".wxworkdownload"):
                        continue
                    fp = os.path.join(base, fn)
                    if fp in seen_paths:
                        continue
                    self._add_file(fp, kind_hint, seen_paths)

        # 补充明文 CacheMapping/*.db 中记录的映射键与路径
        cm_sources = list(account.cache_mapping_dbs())
        if decrypted_dir:
            dec_cm = os.path.join(decrypted_dir, "cache_mapping")
            if os.path.isdir(dec_cm):
                cm_sources = [
                    os.path.join(dec_cm, f)
                    for f in sorted(os.listdir(dec_cm))
                    if f.endswith(".db")
                ] + cm_sources

        seen_cm = set()
        for cm_db in cm_sources:
            base_cm = os.path.basename(cm_db)
            if base_cm in seen_cm or not os.path.isfile(cm_db):
                continue
            seen_cm.add(base_cm)
            self._load_cache_mapping(cm_db, seen_paths)

        for h_list in self.by_hash.values():
            h_list.sort(key=lambda item: (item[0], -item[1]))

    def _is_allowed_file(self, fp: str) -> bool:
        return any(_is_safe_regular_file(fp, root) for root in self._allowed_roots)

    def _add_file(self, fp: str, kind_hint: str, seen_paths: set,
                  extra_hashes: Tuple[str, ...] = ()) -> None:
        if not self._is_allowed_file(fp):
            return
        try:
            st = os.stat(fp)
        except OSError:
            return
        if st.st_size <= 0:
            return
        seen_paths.add(fp)
        self.total_indexed += 1

        parent_name = os.path.basename(os.path.dirname(fp))
        fname = os.path.basename(fp)
        is_hd = parent_name.upper().endswith("_HD") or "_HD" in fname.upper()
        is_thumb = (kind_hint == "thumb") or ("Thumbnail" in fp)
        prio = 0 if is_hd else (2 if is_thumb else 1)

        self.by_size.setdefault(st.st_size, []).append((st.st_mtime, fp, kind_hint))
        if fname not in ("0", "1"):
            self.by_name.setdefault(fname.lower(), []).append((st.st_mtime, st.st_size, fp, kind_hint))

        hashes = set(h.lower() for h in extra_hashes if h and len(h) == 32)
        for token in (parent_name, fname):
            for m in _HEX32_RE.findall(token):
                hashes.add(m.lower())
        for h in hashes:
            self.by_hash.setdefault(h, []).append((prio, st.st_size, fp, kind_hint))

    def _load_cache_mapping(self, db_path: str, seen_paths: set) -> None:
        con = None
        try:
            con = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
            rows = con.execute("SELECT key, file_name, file_md5 FROM mapping").fetchall()
        except sqlite3.Error:
            return
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
        for key_s, fpath, fmd5 in rows:
            if not fpath or not isinstance(fpath, str) or not self._is_allowed_file(fpath):
                continue
            hs = tuple(
                str(x).lower()
                for x in (key_s, fmd5)
                if isinstance(x, str) and re.fullmatch(r"[0-9a-fA-F]{32}", x)
            )
            if fpath not in seen_paths:
                self._add_file(fpath, "file", seen_paths, extra_hashes=hs)
            else:
                try:
                    sz = os.path.getsize(fpath)
                except OSError:
                    continue
                for h in hs:
                    self.by_hash.setdefault(h, []).append((1, sz, fpath, "file"))

    def file_md5(self, path: str) -> str:
        hit = self._md5_cache.get(path)
        if hit is not None:
            return hit
        h = hashlib.md5()
        try:
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    h.update(chunk)
            digest = h.hexdigest().lower()
        except OSError:
            digest = ""
        self._md5_cache[path] = digest
        return digest

    def resolve(self, size: int = 0, hashes: Optional[List[str]] = None,
                name: str = "", ts: int = 0) -> Optional[str]:
        """按优先级返回最精准匹配的本地缓存文件绝对路径。"""
        h_set = [h.lower() for h in (hashes or []) if h and len(h) == 32]

        # 1) size + 真实内容 MD5（100% 零碰撞）
        if size > 0 and h_set and size in self.by_size:
            cands = self.by_size[size]
            # 同尺寸候选较少时直接算 MD5 精确核对
            if len(cands) <= 24:
                for _mt, fp, _kh in cands:
                    if self.file_md5(fp) in h_set:
                        return fp

        # 2) 路径/CacheMapping 中的 32 位 Hash 命中（_HD 高清目录已排最前）
        if h_set:
            for h in h_set:
                entries = self.by_hash.get(h)
                if not entries:
                    continue
                if size > 0:
                    for _prio, sz, fp, _kh in entries:
                        if sz == size:
                            return fp
                return entries[0][2]

        # 3) 文件名匹配（优先校验字节数一致，再按时间最近邻）
        if name:
            low = os.path.basename(name).strip().lower()
            entries_n = self.by_name.get(low) or []
            if entries_n:
                if size > 0:
                    exact = [e for e in entries_n if e[1] == size]
                    if exact:
                        exact.sort(key=lambda e: abs(e[0] - ts) if ts else 0)
                        return exact[0][2]
                entries_n_sorted = sorted(entries_n, key=lambda e: abs(e[0] - ts) if ts else -e[0])
                return entries_n_sorted[0][2]

        # 4) 较大文件字节数全局唯一兜底（仅对 >= 4KB 的非琐碎尺寸启用，避免误配）
        if size >= 4096 and size in self.by_size:
            cands = self.by_size[size]
            if len(cands) == 1:
                return cands[0][1]

        return None
