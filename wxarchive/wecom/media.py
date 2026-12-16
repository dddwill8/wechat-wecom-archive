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
import sqlite3
import stat
import tempfile
from typing import Dict, List, Optional, Tuple

from wxarchive.media import _is_safe_regular_file

_HEX32_RE = re.compile(r"([0-9a-fA-F]{32})")
_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,12}$")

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

_AVIF_BRANDS = frozenset({b"avif", b"avis"})
_HEIC_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs"})
_HEIF_META_BRANDS = frozenset({b"mif1", b"msf1", b"miaf"})
_AUDIO_MAJOR_BRANDS = frozenset({b"M4A ", b"M4B ", b"M4P "})
_VIDEO_COMPAT_BRANDS = frozenset({
    b"avc1", b"hvc1", b"hev1", b"mp4v", b"M4V ", b"qt  ",
    b"3gp4", b"3gp5", b"3gp6", b"3g2a",
})
_MP4_BRANDS = frozenset({
    b"isom", b"iso2", b"iso4", b"iso5", b"iso6",
    b"mp41", b"mp42", b"avc1", b"dash", b"f4v ",
})

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".avif", ".svg"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".3gp", ".webm", ".avi", ".mkv"}
AUDIO_EXTS = {".m4a", ".mp3", ".wav", ".amr", ".silk", ".aac", ".ogg", ".flac"}
OFFICE_ZIP_EXTS = {".docx", ".xlsx", ".pptx", ".xlsm", ".pptm", ".docm", ".apk", ".jar", ".idml", ".zip"}


def _open_regular_ro(path: str) -> int:
    """以非跟随软链、非阻塞只读方式打开常规文件，返回文件描述符。"""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise OSError("非法文件路径: %r" % (path,))
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("非本地常规文件: %r" % (path,))
    except Exception:
        os.close(fd)
        raise
    return fd


def _validate_out_name(out_name: str) -> str:
    if (
        not isinstance(out_name, str)
        or not out_name
        or out_name in (".", "..")
        or "/" in out_name
        or "\\" in out_name
        or "\x00" in out_name
        or any(ord(c) < 0x20 for c in out_name)
    ):
        raise ValueError("非法目标文件名: %r" % (out_name,))
    return out_name


def _detect_ftyp_ext(head: bytes) -> str:
    if len(head) < 16 or head[4:8] != b"ftyp":
        return ""
    box_size = int.from_bytes(head[:4], "big")
    if box_size < 16 or box_size > 4096 or (box_size % 4) != 0:
        return ""
    major = head[8:12]
    limit = min(len(head), box_size)
    compat = {head[i:i + 4] for i in range(16, limit, 4) if i + 4 <= limit}

    if major in _AVIF_BRANDS or (compat & _AVIF_BRANDS):
        return ".avif"
    if major in _HEIC_BRANDS or (
        major in _HEIF_META_BRANDS and ((compat & _HEIC_BRANDS) or not (compat & _AVIF_BRANDS))
    ):
        return ".heic"
    if major in _AUDIO_MAJOR_BRANDS or (
        major in (b"isom", b"mp42")
        and b"M4A " in compat
        and not (compat & _VIDEO_COMPAT_BRANDS)
    ):
        return ".m4a"
    if major == b"qt  ":
        return ".mov"
    if major == b"M4V ":
        return ".m4v"
    if major.startswith((b"3gp", b"3g2")):
        return ".3gp"
    if major in _MP4_BRANDS or (compat & _MP4_BRANDS):
        return ".mp4"
    return ""


def detect_magic_ext(path: str) -> str:
    try:
        fd = _open_regular_ro(path)
    except OSError:
        return ""
    try:
        with os.fdopen(fd, "rb") as f:
            head = f.read(128)
    except OSError:
        return ""
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return ".webp"
    if len(head) >= 16 and head[4:8] == b"ftyp":
        ftyp_ext = _detect_ftyp_ext(head)
        if ftyp_ext:
            return ftyp_ext
    for magic, ext in MAGIC_EXTS:
        if head.startswith(magic):
            return ext
    return ""


def _safe_part(s: str, limit: int = 48) -> str:
    s = re.sub(r"[\x00-\x1f/\\]+", "_", s or "")
    s = re.sub(r"\.{2,}", "_", s)
    s = re.sub(r"[^\w\u4e00-\u9fff.-]+", "_", s).strip("._")
    return s[:limit] or "item"


def _safe_stem(s: str, limit: int = 48) -> str:
    s = re.sub(r"[\x00-\x1f/\\]+", "_", s or "")
    s = re.sub(r"\.{2,}", "_", s)
    s = re.sub(r"[^\w\u4e00-\u9fff.-]+", "_", s).strip("._")
    return s[:limit]


def _safe_tag(tag: str, limit: int = 64) -> str:
    s = re.sub(r"[\x00-\x1f/\\]+", "_", str(tag or ""))
    s = re.sub(r"\.{2,}", "_", s)
    s = re.sub(r"[^\w\u4e00-\u9fff.-]+", "_", s).strip("._")
    return s[:limit] or "item"


def _extract_last_segment(name: str) -> str:
    if not isinstance(name, str) or not name:
        return ""
    cleaned = re.sub(r"[\x00-\x1f]+", "", name)
    return cleaned.replace("\\", "/").rsplit("/", 1)[-1].strip()


def normalize_target_filename(src_path: str, preferred_name: str, tag: str) -> str:
    """生成落入 media/ 目录的安全目标文件名，并修正伪图片后缀或无后缀缓存文件。"""
    clean_tag = _safe_tag(tag)
    raw_name = _extract_last_segment(preferred_name) if preferred_name else ""
    if not raw_name:
        raw_name = _extract_last_segment(src_path)
    if raw_name in ("", ".", "..", "0", "1") or re.fullmatch(r"[0-9a-fA-F]{32}", raw_name):
        raw_name = ""
    stem, ext = os.path.splitext(raw_name)
    ext = ext.lower()
    if ext == "." or not _SAFE_EXT_RE.fullmatch(ext):
        ext = ""

    magic_ext = detect_magic_ext(src_path)
    if magic_ext in IMAGE_EXTS:
        # 缓存里常见名字叫 .png 或无后缀，实为 JPEG/HEIC/AVIF；以真实图像头为准
        ext = magic_ext
    elif not ext and magic_ext:
        # 若原文件本身有 .docx/.xlsx 等复合 zip 后缀则保留，仅在无后缀时用 magic_ext
        ext = magic_ext
    elif ext in OFFICE_ZIP_EXTS and magic_ext == ".zip":
        pass

    clean_stem = _safe_stem(stem, 48) if stem else ""
    if clean_stem:
        return "%s_%s%s" % (clean_tag, clean_stem, ext)
    return "%s%s" % (clean_tag, ext or ".bin")


def _fd_equals_file(src_fd: int, dst_path: str, expected_size: int) -> bool:
    """安全校验 dst_path（非软链常规文件）与 src_fd 内容逐块一致。"""
    try:
        dst_fd = _open_regular_ro(dst_path)
    except OSError:
        return False
    try:
        dst_st = os.fstat(dst_fd)
        if dst_st.st_size != expected_size:
            return False
        os.lseek(src_fd, 0, os.SEEK_SET)
        chunk_size = 64 * 1024
        while True:
            b1 = os.read(src_fd, chunk_size)
            b2 = os.read(dst_fd, chunk_size)
            if b1 != b2:
                return False
            if not b1:
                return True
    except OSError:
        return False
    finally:
        os.close(dst_fd)


def copy_media_file(src: str, media_dir: str, out_name: str) -> str:
    _validate_out_name(out_name)
    src_fd = _open_regular_ro(src)
    try:
        src_st = os.fstat(src_fd)
        dst = os.path.join(media_dir, out_name)

        try:
            dst_st = os.lstat(dst)
        except OSError:
            dst_st = None

        if dst_st is not None and stat.S_ISREG(dst_st.st_mode):
            if os.path.samestat(src_st, dst_st):
                try:
                    os.fchmod(src_fd, 0o600)
                except OSError:
                    try:
                        os.chmod(dst, 0o600)
                    except OSError:
                        pass
                return dst
            if dst_st.st_size == src_st.st_size and _fd_equals_file(src_fd, dst, src_st.st_size):
                try:
                    os.chmod(dst, 0o600)
                except OSError:
                    pass
                return dst

        os.makedirs(media_dir, mode=0o700, exist_ok=True)
        os.lseek(src_fd, 0, os.SEEK_SET)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=media_dir)
        try:
            os.fchmod(tmp_fd, 0o600)
            with os.fdopen(tmp_fd, "wb") as out_f:
                tmp_fd = -1
                while True:
                    chunk = os.read(src_fd, 1 << 20)
                    if not chunk:
                        break
                    out_f.write(chunk)
            os.replace(tmp_path, dst)
        except Exception:
            if tmp_fd >= 0:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return dst
    finally:
        os.close(src_fd)


def _allowed_media_root_specs(account) -> List[Tuple[str, str, bool]]:
    """构建企业微信单账号合法附件白名单根目录及默认 (kind_hint, is_shared)。"""
    container = getattr(account, "container", "") or ""
    shared_downloads_real = (
        os.path.realpath(os.path.join(container, "Downloads")) if container else ""
    )

    def _is_shared_root(path: str) -> bool:
        if not shared_downloads_real:
            return False
        try:
            return os.path.realpath(path) == shared_downloads_real
        except OSError:
            return False

    specs: List[Tuple[str, str, bool]] = []
    if hasattr(account, "media_roots"):
        for r, kh in account.media_roots():
            if r:
                specs.append((r, kh or "file", _is_shared_root(r)))

    profile_dir = getattr(account, "profile_dir", "") or ""
    if profile_dir:
        specs.append((os.path.join(profile_dir, "Caches"), "file", False))
        specs.append((os.path.join(profile_dir, "Files"), "file", False))
    cache_dir = getattr(account, "cache_dir", "") or ""
    if cache_dir:
        specs.append((cache_dir, "image", False))
    emotion_dir = getattr(account, "emotion_dir", "") or ""
    if emotion_dir:
        specs.append((emotion_dir, "image", False))
    if container:
        specs.append((os.path.join(container, "Downloads"), "file", True))

    seen = set()
    out: List[Tuple[str, str, bool]] = []
    for r, kh, is_shared in specs:
        if not r or not os.path.isdir(r):
            continue
        real_r = os.path.realpath(r)
        if real_r in seen:
            continue
        seen.add(real_r)
        out.append((r, kh, is_shared))
    # 更深层具体子目录优先匹配（例如 Caches/Images 优先于 Caches）
    out.sort(key=lambda item: len(os.path.realpath(item[0])), reverse=True)
    return out


def _allowed_media_roots(account) -> List[str]:
    """构建企业微信单账号合法附件白名单根目录集合（不含 container 顶层与 data_dir）。"""
    return [r for r, _kh, _shared in _allowed_media_root_specs(account)]


def _infer_expected_kind(kind: str, name: str) -> str:
    req_kind = (kind or "").strip().lower()
    if req_kind in ("image", "emoji", "video", "voice", "file"):
        return req_kind
    if req_kind == "audio":
        return "voice"
    if not req_kind and name:
        seg = _extract_last_segment(name)
        ext = os.path.splitext(seg)[1].lower()
        if ext in IMAGE_EXTS:
            return "image"
        if ext in VIDEO_EXTS:
            return "video"
        if ext in AUDIO_EXTS:
            return "voice"
        if ext:
            return "file"
    return ""


class WeComMediaIndex:
    """单账号明文附件多维索引（路径 Hash + 字节数分桶 + 懒计算内容 MD5 + 文件名）。"""

    def __init__(self, account, decrypted_dir: str = ""):
        self.account = account
        self._allowed_root_specs = _allowed_media_root_specs(account)
        self._allowed_roots = [r for r, _kh, _shared in self._allowed_root_specs]
        # h32_lower -> [(priority, size, path, kind_hint), ...]  (priority 越小越优先，如 _HD 原图=0)
        self.by_hash: Dict[str, List[Tuple[int, int, str, str]]] = {}
        # size_bytes -> [(mtime, path, kind_hint), ...]
        self.by_size: Dict[int, List[Tuple[float, str, str]]] = {}
        # basename_lower -> [(mtime, size, path, kind_hint), ...]
        self.by_name: Dict[str, List[Tuple[float, int, str, str]]] = {}
        # path -> md5_hex (懒计算缓存)
        self._md5_cache: Dict[str, str] = {}
        # path -> magic_ext (懒计算缓存)
        self._magic_cache: Dict[str, str] = {}
        # h32_lower -> {(st_dev, st_ino), ...} 防止同 hash 同物理文件重复入桶
        self._hash_inodes: Dict[str, set] = {}
        # 共享容器 Downloads/ 下的 canonical 路径集合
        self._shared_paths: set = set()
        # canonical_fp -> prio
        self._path_prio: Dict[str, int] = {}
        self.total_indexed = 0

        container = getattr(account, "container", "") or ""
        shared_dl_real = (
            os.path.realpath(os.path.join(container, "Downloads")) if container else ""
        )

        # (st_dev, st_ino) -> (prio, size, canonical_fp, kind_hint, is_shared)
        seen_inodes: Dict[Tuple[int, int], Tuple[int, int, str, str, bool]] = {}
        for root_dir, kind_hint in account.media_roots():
            is_shared = bool(shared_dl_real and os.path.realpath(root_dir) == shared_dl_real)
            for base, _dirs, files in os.walk(root_dir):
                for fn in files:
                    if fn in (".DS_Store", "Thumbs.db") or fn.endswith(".wxworkdownload"):
                        continue
                    fp = os.path.join(base, fn)
                    self._add_file(fp, kind_hint, seen_inodes, is_shared=is_shared)

        # 补充明文 CacheMapping/*.db 中记录的映射键与路径
        cm_sources: List[Tuple[str, str]] = []
        if decrypted_dir:
            dec_cm = os.path.join(decrypted_dir, "cache_mapping")
            if os.path.isdir(dec_cm):
                for f in sorted(os.listdir(dec_cm)):
                    if f.endswith(".db"):
                        cm_sources.append((os.path.join(dec_cm, f), dec_cm))
        acc_cm_dir = getattr(account, "cache_mapping_dir", "") or ""
        for cm_db in account.cache_mapping_dbs():
            cm_sources.append((cm_db, acc_cm_dir))

        seen_cm = set()
        for cm_db, expected_root in cm_sources:
            base_cm = os.path.basename(cm_db)
            if base_cm in seen_cm:
                continue
            if not expected_root or not _is_safe_regular_file(cm_db, expected_root):
                continue
            seen_cm.add(base_cm)
            self._load_cache_mapping(cm_db, seen_inodes)

        for h_list in self.by_hash.values():
            h_list.sort(key=lambda item: (item[0], -item[1]))

    def _classify_allowed_file(self, fp: str) -> Optional[Tuple[str, bool]]:
        for root, kind_hint, is_shared in self._allowed_root_specs:
            if _is_safe_regular_file(fp, root):
                return kind_hint, is_shared
        return None

    def _is_allowed_file(self, fp: str) -> bool:
        return self._classify_allowed_file(fp) is not None

    def _append_hash_entry(self, h: str, inode_key: Tuple[int, int],
                           prio: int, size: int, fp: str, kind_hint: str) -> None:
        seen_for_h = self._hash_inodes.setdefault(h, set())
        if inode_key in seen_for_h:
            return
        seen_for_h.add(inode_key)
        self.by_hash.setdefault(h, []).append((prio, size, fp, kind_hint))

    def _add_file(self, fp: str, kind_hint: str,
                  seen_inodes: Dict[Tuple[int, int], Tuple[int, int, str, str, bool]],
                  extra_hashes: Tuple[str, ...] = (),
                  is_shared: Optional[bool] = None) -> None:
        classified = self._classify_allowed_file(fp)
        if classified is None:
            return
        inferred_kh, inferred_shared = classified
        if is_shared is None:
            is_shared = inferred_shared
        if not kind_hint:
            kind_hint = inferred_kh

        try:
            st = os.lstat(fp)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            return

        inode_key = (st.st_dev, st.st_ino)
        existing = seen_inodes.get(inode_key)
        if existing is not None:
            prio, sz, canonical_fp, orig_kh, _orig_shared = existing
            for h in {x.lower() for x in extra_hashes if x and len(x) == 32}:
                self._append_hash_entry(h, inode_key, prio, sz, canonical_fp, orig_kh)
            return

        parent_name = os.path.basename(os.path.dirname(fp))
        fname = os.path.basename(fp)
        is_hd = parent_name.upper().endswith("_HD") or "_HD" in fname.upper()
        is_thumb = (kind_hint == "thumb") or ("Thumbnail" in fp)
        prio = 0 if is_hd else (2 if is_thumb else 1)

        seen_inodes[inode_key] = (prio, st.st_size, fp, kind_hint, bool(is_shared))
        self._path_prio[fp] = prio
        if is_shared:
            self._shared_paths.add(fp)
        self.total_indexed += 1

        self.by_size.setdefault(st.st_size, []).append((st.st_mtime, fp, kind_hint))
        if fname not in ("0", "1"):
            self.by_name.setdefault(fname.lower(), []).append((st.st_mtime, st.st_size, fp, kind_hint))

        hashes = {h.lower() for h in extra_hashes if h and len(h) == 32}
        # 共享容器 Downloads/ 仅允许经 CacheMapping 显式映射进入 by_hash，避免文件名 32 位 hex 跨账号撞名
        if not is_shared:
            for token in (parent_name, fname):
                for m in _HEX32_RE.findall(token):
                    hashes.add(m.lower())
        for h in hashes:
            self._append_hash_entry(h, inode_key, prio, st.st_size, fp, kind_hint)

    def _load_cache_mapping(
        self,
        db_path: str,
        seen_inodes: Dict[Tuple[int, int], Tuple[int, int, str, str, bool]],
    ) -> None:
        con = None
        try:
            uri = Path(db_path).resolve().as_uri() + "?mode=ro&immutable=1"
            con = sqlite3.connect(uri, uri=True)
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
            if not fpath or not isinstance(fpath, str):
                continue
            classified = self._classify_allowed_file(fpath)
            if classified is None:
                continue
            hs = tuple(dict.fromkeys(
                str(x).lower()
                for x in (key_s, fmd5)
                if isinstance(x, str) and re.fullmatch(r"[0-9a-fA-F]{32}", x)
            ))
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                continue
            inode_key = (st.st_dev, st.st_ino)
            existing = seen_inodes.get(inode_key)
            if existing is None:
                inferred_kh, inferred_shared = classified
                self._add_file(
                    fpath,
                    inferred_kh,
                    seen_inodes,
                    extra_hashes=hs,
                    is_shared=inferred_shared,
                )
            else:
                prio, sz, canonical_fp, orig_kh, _orig_shared = existing
                for h in hs:
                    self._append_hash_entry(h, inode_key, prio, sz, canonical_fp, orig_kh)

    def file_md5(self, path: str) -> str:
        hit = self._md5_cache.get(path)
        if hit is not None:
            return hit
        h = hashlib.md5()
        try:
            fd = _open_regular_ro(path)
            with os.fdopen(fd, "rb") as f:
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

    def _get_magic_ext(self, path: str) -> str:
        hit = self._magic_cache.get(path)
        if hit is not None:
            return hit
        ext = detect_magic_ext(path)
        self._magic_cache[path] = ext
        return ext

    def _is_thumb_candidate(self, fp: str, kind_hint: str) -> bool:
        return kind_hint == "thumb" or self._path_prio.get(fp) == 2 or ("Thumbnail" in fp)

    def _is_kind_compatible(self, expected_kind: str, fp: str, kind_hint: str,
                            req_name: str = "") -> bool:
        if not expected_kind:
            return True
        is_thumb = self._is_thumb_candidate(fp, kind_hint)
        cand_ext = os.path.splitext(fp)[1].lower()
        cand_magic = self._get_magic_ext(fp)

        if expected_kind in ("image", "emoji"):
            if kind_hint in ("video", "voice"):
                return False
            if cand_magic in VIDEO_EXTS or cand_magic in AUDIO_EXTS:
                return False
            if cand_magic and cand_magic not in IMAGE_EXTS:
                return False
            if cand_ext in VIDEO_EXTS or cand_ext in AUDIO_EXTS:
                return False
            return (
                kind_hint in ("image", "thumb")
                or cand_magic in IMAGE_EXTS
                or cand_ext in IMAGE_EXTS
            )

        if expected_kind == "video":
            if is_thumb or kind_hint in ("image", "voice", "thumb"):
                return False
            if cand_magic in IMAGE_EXTS or cand_magic in AUDIO_EXTS:
                return False
            if not cand_magic and (cand_ext in IMAGE_EXTS or cand_ext in AUDIO_EXTS):
                return False
            return kind_hint in ("video", "file")

        if expected_kind == "voice":
            if is_thumb or kind_hint in ("image", "video", "thumb"):
                return False
            if cand_magic in IMAGE_EXTS or cand_magic in VIDEO_EXTS:
                return False
            if not cand_magic and (cand_ext in IMAGE_EXTS or cand_ext in VIDEO_EXTS):
                return False
            return kind_hint in ("voice", "file")

        if expected_kind == "file":
            if is_thumb:
                return False
            req_ext = os.path.splitext(_extract_last_segment(req_name))[1].lower() if req_name else ""
            if req_ext not in IMAGE_EXTS:
                if kind_hint == "image":
                    return False
                if req_ext and cand_magic in IMAGE_EXTS:
                    return False
            return True

        return True

    def resolve(self, size: int = 0, hashes: Optional[List[str]] = None,
                name: str = "", ts: int = 0, kind: str = "") -> Optional[str]:
        """按优先级返回最精准匹配的本地缓存文件绝对路径。"""
        h_set = [h.lower() for h in (hashes or []) if h and len(h) == 32]
        expected_kind = _infer_expected_kind(kind, name)

        # 1) size + 真实内容 MD5（100% 零碰撞，允许共享 Downloads/ 精确校验命中）
        if size > 0 and h_set and size in self.by_size:
            cands = self.by_size[size]
            # 同尺寸候选较少时直接算 MD5 精确核对
            if len(cands) <= 24:
                for _mt, fp, _kh in cands:
                    if self.file_md5(fp) in h_set:
                        return fp

        # 2) 路径/CacheMapping 中的 32 位 Hash 命中（跨全部候选两轮择优，杜绝早退选缩略图）
        if h_set:
            by_fp: Dict[str, Tuple[int, int, str, str]] = {}
            for h in h_set:
                for entry in self.by_hash.get(h) or ():
                    prio, sz, fp, kh = entry
                    prev = by_fp.get(fp)
                    if prev is None or (prio, -sz) < (prev[0], -prev[1]):
                        by_fp[fp] = entry
            all_cands = list(by_fp.values())
            if all_cands:
                if size > 0:
                    exact_sz = [e for e in all_cands if e[1] == size]
                    if exact_sz:
                        exact_sz.sort(key=lambda item: (item[0], -item[1]))
                        return exact_sz[0][2]
                all_cands.sort(key=lambda item: (item[0], -item[1]))
                return all_cands[0][2]

        # 3) 文件名匹配（size > 0 严格要求尺寸一致；禁止共享 Downloads/ 与不兼容 kind）
        if name:
            low = _extract_last_segment(name).lower()
            entries_n = [
                e for e in (self.by_name.get(low) or ())
                if e[2] not in self._shared_paths
                and self._is_kind_compatible(expected_kind, e[2], e[3], req_name=name)
            ]
            if entries_n:
                if size > 0:
                    exact = [e for e in entries_n if e[1] == size]
                    if exact:
                        exact.sort(key=lambda e: abs(e[0] - ts) if ts else 0)
                        return exact[0][2]
                else:
                    entries_n_sorted = sorted(entries_n, key=lambda e: abs(e[0] - ts) if ts else -e[0])
                    return entries_n_sorted[0][2]

        # 4) 较大文件字节数全局唯一兜底（排除共享 Downloads/、缩略图及不兼容 kind）
        if size >= 4096 and size in self.by_size:
            cands = [
                c for c in self.by_size[size]
                if c[1] not in self._shared_paths
                and not self._is_thumb_candidate(c[1], c[2])
                and self._is_kind_compatible(expected_kind, c[1], c[2], req_name=name)
            ]
            if len(cands) == 1:
                return cands[0][1]

        return None
