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
from typing import Any, Dict, List, Optional, Set, Tuple

from wxarchive.media import _is_safe_regular_file, _try_clonefile_atomic

_HEX32_RE = re.compile(r"([0-9a-fA-F]{32})")
_HEX32_FULL_RE = re.compile(r"\A[0-9a-fA-F]{32}\Z")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,12}$")

_FILE_DB_MAX_ROWS_PER_TABLE = 100_000
_FILE_META_MAX_PER_KEY = 32
_FTS_SHADOW_SUFFIXES = ("_content", "_segments", "_segdir", "_docsize", "_stat", "_data", "_idx", "_config")
_FILE_DB_MD5_COLS = frozenset({"md5", "file_md5", "filemd5"})
_FILE_DB_INFO_EXT_COLS = frozenset({"info_extension", "infoextension"})
_FILE_DB_SIZE_COLS = frozenset({"size", "file_size", "filesize"})
_FILE_DB_NAME_COLS = frozenset({"name", "file_name", "filename"})
_FILE_DB_MSG_ID_COLS = frozenset({"message_id", "msg_id", "msgid"})
_FILE_DB_FILE_INDEX_COLS = frozenset({"file_index", "fileindex"})
_FILE_DB_META_KEY_COLS = frozenset({
    "server_id", "serverid", "url", "download_url", "cdn_url",
    "file_id", "fileid", "remote_id", "media_id", "object_id",
    "cache_key", "file_key", "filekey",
})
_EXTRA_DATA_MEDIA_DIRS: Tuple[Tuple[str, str], ...] = (
    ("File", "file"),
    ("Files", "file"),
    ("Image", "image"),
    ("Images", "image"),
    ("Video", "video"),
    ("Videos", "video"),
    ("Voice", "voice"),
    ("Voices", "voice"),
    ("Attachment", "file"),
    ("Temp", "file"),
)
_FILE_DB_IGNORED_ID_COLS = frozenset({
    "id", "rowid", "local_id", "localid", "conv_id", "conversation_id",
    "sender_id", "user_id", "room_id", "corp_id", "gid", "uid", "vid",
})
_FILE_DB_KEY_COLS = frozenset({
    "file_id", "fileid", "server_id", "serverid", "msg_id", "msgid",
    "remote_id", "media_id", "object_id", "aes_key", "aeskey", "key",
    "cache_key", "url", "download_url", "cdn_url", "file_key", "filekey",
    "md5", "file_md5",
})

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
                if dst_st.st_nlink == 1:
                    try:
                        os.chmod(dst, 0o600)
                    except OSError:
                        pass
                    return dst
                # 硬链接指向源端时绝不 chmod，转为独立写时复制/流式拷贝断开硬链接
            elif dst_st.st_size == src_st.st_size and _fd_equals_file(src_fd, dst, src_st.st_size):
                try:
                    os.chmod(dst, 0o600)
                except OSError:
                    pass
                return dst

        os.makedirs(media_dir, mode=0o700, exist_ok=True)
        if _try_clonefile_atomic(src, media_dir, dst, src_st):
            return dst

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
        specs.append((cache_dir, "file", False))
    emotion_dir = getattr(account, "emotion_dir", "") or ""
    if emotion_dir:
        specs.append((emotion_dir, "image", False))
    data_root = getattr(account, "data_root", "") or ""
    if data_root:
        for sub, kh in _EXTRA_DATA_MEDIA_DIRS:
            specs.append((os.path.join(data_root, sub), kh, False))
    if container:
        specs.append((os.path.join(container, "Downloads"), "file", True))

    seen = set()
    out: List[Tuple[str, str, bool]] = []
    for r, kh, is_shared in specs:
        if not r or os.path.islink(r) or not os.path.isdir(r):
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


def _normalize_lookup_key(key: str) -> str:
    if not isinstance(key, str):
        return ""
    return key.strip()


def _is_file_db_key_col(col_name: str) -> bool:
    low = (col_name or "").strip().lower()
    if not low or low in _FILE_DB_IGNORED_ID_COLS:
        return False
    if low in _FILE_DB_KEY_COLS:
        return True
    return low.endswith(("_id", "fileid", "msgid", "serverid", "_key", "_url", "_md5", "_hash"))


def _decode_cell_text(val: Any, max_len: int = 4096) -> str:
    """将 SQLite TEXT/BLOB 列值安全解码为去首尾空白的 UTF-8 字符串。"""
    if isinstance(val, str):
        s = val.strip()
        return s if s and len(s) <= max_len else ""
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val).rstrip(b"\x00")
        if not raw or len(raw) > max_len or b"\x00" in raw:
            return ""
        try:
            s = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return ""
        return s if s and len(s) <= max_len else ""
    return ""


def _parse_nonneg_int(val: Any) -> Optional[int]:
    if isinstance(val, int) and not isinstance(val, bool):
        return val if val >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return int(s)
    return None


def _extract_hex32_from_pb(raw: Any, depth: int = 0) -> List[str]:
    """从 file.db info_extension Protobuf 中提取全部 32 位 hex（如 f2 缓存哈希、f8 文件 MD5）。"""
    if depth > 2 or not isinstance(raw, (bytes, bytearray)) or not raw:
        return []
    from . import pb

    fmap = pb.safe_fields_map(raw)
    if not fmap:
        return []
    out: List[str] = []
    seen: Set[str] = set()
    for vals in fmap.values():
        for v in vals:
            if not isinstance(v, (bytes, bytearray)) or not v:
                continue
            txt = _decode_cell_text(v, max_len=4096)
            if txt:
                if "://" not in txt:
                    for m in _HEX32_RE.findall(txt):
                        ml = m.lower()
                        if ml not in seen:
                            seen.add(ml)
                            out.append(ml)
                continue
            if depth < 2:
                for sub_h in _extract_hex32_from_pb(v, depth + 1):
                    if sub_h not in seen:
                        seen.add(sub_h)
                        out.append(sub_h)
    return out


def _infer_subpath_kind_hint(fp: str, root_dir: str, default_hint: str) -> str:
    """按文件相对扫描根的子路径各目录段名称动态细分 kind_hint。"""
    fallback = default_hint or "file"
    if not fp or not root_dir:
        return fallback
    try:
        rel = os.path.relpath(os.path.realpath(fp), os.path.realpath(root_dir))
    except (OSError, ValueError):
        return fallback
    if not rel or rel == "." or rel.startswith(".."):
        return fallback
    dir_parts = [p.lower() for p in Path(rel).parts[:-1]]
    if not dir_parts:
        return fallback
    if any("thumb" in seg for seg in dir_parts):
        return "thumb"
    if any("video" in seg for seg in dir_parts):
        return "video"
    if any(("voice" in seg or "audio" in seg) for seg in dir_parts):
        return "voice"
    if any(
        ("image" in seg or "img" in seg or "pic" in seg or "emotion" in seg or "avatar" in seg)
        for seg in dir_parts
    ):
        return "image"
    return fallback


def _extract_rel_hashes(fp: str, root_dir: str) -> Set[str]:
    """从非共享根文件的相对子路径全部目录段与文件名提取 32 位 hex 哈希。"""
    hashes: Set[str] = set()
    if not fp or not root_dir:
        return hashes
    try:
        rel = os.path.relpath(os.path.realpath(fp), os.path.realpath(root_dir))
    except (OSError, ValueError):
        return hashes
    if not rel or rel == "." or rel.startswith(".."):
        return hashes
    for part in Path(rel).parts:
        for m in _HEX32_RE.findall(part):
            hashes.add(m.lower())
    return hashes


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
        # lookup_key -> [(priority, size, path, kind_hint), ...]  (URL / fileid / server_id 等精确映射键)
        self.by_key: Dict[str, List[Tuple[int, int, str, str]]] = {}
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
        # lookup_key -> {(st_dev, st_ino), ...} 防止同 key 同物理文件重复入桶
        self._key_inodes: Dict[str, set] = {}
        # 共享容器 Downloads/ 下的 canonical 路径集合
        self._shared_paths: set = set()
        # canonical_fp -> prio
        self._path_prio: Dict[str, int] = {}
        # lookup_key -> [(hashes_tuple, size, name), ...]  (file.db 无本地路径列的元数据桥接表)
        self._file_meta_by_key: Dict[str, List[Tuple[Tuple[str, ...], int, str]]] = {}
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
                    self._add_file(
                        fp,
                        kind_hint,
                        seen_inodes,
                        is_shared=is_shared,
                        root_dir=root_dir,
                    )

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

        # 补充已解密 decrypted/data/file.db 中的路径与标识键映射
        if decrypted_dir:
            self._load_decrypted_file_db(decrypted_dir, seen_inodes)

        for h_list in self.by_hash.values():
            h_list.sort(key=lambda item: (item[0], -item[1]))
        for k_list in self.by_key.values():
            k_list.sort(key=lambda item: (item[0], -item[1]))

    def _classify_allowed_file_with_root(self, fp: str) -> Optional[Tuple[str, bool, str]]:
        for root, kind_hint, is_shared in self._allowed_root_specs:
            if _is_safe_regular_file(fp, root):
                inferred = _infer_subpath_kind_hint(fp, root, kind_hint)
                return inferred, is_shared, root
        return None

    def _classify_allowed_file(self, fp: str) -> Optional[Tuple[str, bool]]:
        res = self._classify_allowed_file_with_root(fp)
        if res is None:
            return None
        return res[0], res[1]

    def _is_allowed_file(self, fp: str) -> bool:
        return self._classify_allowed_file_with_root(fp) is not None

    def _append_hash_entry(self, h: str, inode_key: Tuple[int, int],
                           prio: int, size: int, fp: str, kind_hint: str) -> None:
        seen_for_h = self._hash_inodes.setdefault(h, set())
        if inode_key in seen_for_h:
            return
        seen_for_h.add(inode_key)
        self.by_hash.setdefault(h, []).append((prio, size, fp, kind_hint))

    def _append_key_entry(self, key: str, inode_key: Tuple[int, int],
                          prio: int, size: int, fp: str, kind_hint: str) -> None:
        nk = _normalize_lookup_key(key)
        if not nk:
            return
        seen_for_k = self._key_inodes.setdefault(nk, set())
        if inode_key in seen_for_k:
            return
        seen_for_k.add(inode_key)
        self.by_key.setdefault(nk, []).append((prio, size, fp, kind_hint))

    def _add_file(self, fp: str, kind_hint: str,
                  seen_inodes: Dict[Tuple[int, int], Tuple[int, int, str, str, bool]],
                  extra_hashes: Tuple[str, ...] = (),
                  extra_keys: Tuple[str, ...] = (),
                  is_shared: Optional[bool] = None,
                  root_dir: str = "") -> None:
        classified = self._classify_allowed_file_with_root(fp)
        if classified is None:
            return
        inferred_kh, inferred_shared, matched_root = classified
        if is_shared is None:
            is_shared = inferred_shared
        eff_root = root_dir or matched_root
        if root_dir:
            eff_kh = _infer_subpath_kind_hint(fp, root_dir, kind_hint or inferred_kh)
        else:
            eff_kh = kind_hint or inferred_kh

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
            for h in {x.lower() for x in extra_hashes if isinstance(x, str) and _HEX32_FULL_RE.match(x)}:
                self._append_hash_entry(h, inode_key, prio, sz, canonical_fp, orig_kh)
            for k in extra_keys:
                self._append_key_entry(k, inode_key, prio, sz, canonical_fp, orig_kh)
            return

        parent_name = os.path.basename(os.path.dirname(fp))
        fname = os.path.basename(fp)
        is_hd = parent_name.upper().endswith("_HD") or "_HD" in fname.upper()
        is_thumb = (eff_kh == "thumb") or ("Thumbnail" in fp)
        prio = 0 if is_hd else (2 if is_thumb else 1)

        seen_inodes[inode_key] = (prio, st.st_size, fp, eff_kh, bool(is_shared))
        self._path_prio[fp] = prio
        if is_shared:
            self._shared_paths.add(fp)
        self.total_indexed += 1

        self.by_size.setdefault(st.st_size, []).append((st.st_mtime, fp, eff_kh))
        if fname not in ("0", "1"):
            self.by_name.setdefault(fname.lower(), []).append((st.st_mtime, st.st_size, fp, eff_kh))

        hashes = {h.lower() for h in extra_hashes if isinstance(h, str) and _HEX32_FULL_RE.match(h)}
        # 共享容器 Downloads/ 仅允许经 CacheMapping / file.db 显式映射进入 by_hash，避免文件名 32 位 hex 跨账号撞名
        if not is_shared:
            hashes.update(_extract_rel_hashes(fp, eff_root))
        for h in hashes:
            self._append_hash_entry(h, inode_key, prio, st.st_size, fp, eff_kh)
        for k in extra_keys:
            self._append_key_entry(k, inode_key, prio, st.st_size, fp, eff_kh)

    def _register_mapped_file(
        self,
        fpath: str,
        seen_inodes: Dict[Tuple[int, int], Tuple[int, int, str, str, bool]],
        extra_hashes: Tuple[str, ...] = (),
        extra_keys: Tuple[str, ...] = (),
    ) -> None:
        if not fpath or not isinstance(fpath, str):
            return
        expanded = os.path.expanduser(fpath.strip())
        if not expanded:
            return
        classified = self._classify_allowed_file_with_root(expanded)
        if classified is None:
            return
        inferred_kh, inferred_shared, _matched_root = classified
        try:
            st = os.lstat(expanded)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            return

        all_hashes: Set[str] = {
            h.lower() for h in extra_hashes if isinstance(h, str) and _HEX32_FULL_RE.match(h)
        }
        all_keys: List[str] = []
        seen_k: Set[str] = set()
        for raw_k in extra_keys:
            nk = _normalize_lookup_key(raw_k)
            if not nk or nk in seen_k:
                continue
            seen_k.add(nk)
            all_keys.append(nk)
            if _HEX32_FULL_RE.match(nk):
                all_hashes.add(nk.lower())
            else:
                all_hashes.add(hashlib.md5(nk.encode("utf-8")).hexdigest().lower())

        inode_key = (st.st_dev, st.st_ino)
        existing = seen_inodes.get(inode_key)
        if existing is None:
            self._add_file(
                expanded,
                inferred_kh,
                seen_inodes,
                extra_hashes=tuple(all_hashes),
                extra_keys=tuple(all_keys),
                is_shared=inferred_shared,
            )
        else:
            prio, sz, canonical_fp, orig_kh, _orig_shared = existing
            for h in all_hashes:
                self._append_hash_entry(h, inode_key, prio, sz, canonical_fp, orig_kh)
            for nk in all_keys:
                self._append_key_entry(nk, inode_key, prio, sz, canonical_fp, orig_kh)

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
            extra_hashes: List[str] = []
            extra_keys: List[str] = []
            if isinstance(fmd5, str):
                fm = fmd5.strip()
                if _HEX32_FULL_RE.match(fm):
                    extra_hashes.append(fm.lower())
            if isinstance(key_s, str):
                nk = key_s.strip()
                if nk:
                    extra_keys.append(nk)
            self._register_mapped_file(
                fpath,
                seen_inodes,
                extra_hashes=tuple(extra_hashes),
                extra_keys=tuple(extra_keys),
            )

    def _register_file_meta(
        self,
        keys: List[str],
        hashes: List[str],
        size: int,
        name: str,
    ) -> None:
        clean_hashes = tuple(dict.fromkeys(
            h.lower() for h in hashes if isinstance(h, str) and _HEX32_FULL_RE.match(h)
        ))
        clean_size = size if isinstance(size, int) and size > 0 else 0
        clean_name = _extract_last_segment(name) if name else ""
        if not clean_hashes and clean_size <= 0 and not clean_name:
            return
        entry = (clean_hashes, clean_size, clean_name)
        seen_k: Set[str] = set()
        for raw_k in keys:
            nk = _normalize_lookup_key(raw_k)
            if not nk or nk in seen_k:
                continue
            seen_k.add(nk)
            bucket = self._file_meta_by_key.setdefault(nk, [])
            if entry not in bucket and len(bucket) < _FILE_META_MAX_PER_KEY:
                bucket.append(entry)

    def _load_decrypted_file_db(
        self,
        decrypted_dir: str,
        seen_inodes: Dict[Tuple[int, int], Tuple[int, int, str, str, bool]],
    ) -> None:
        dec_data_dir = os.path.join(decrypted_dir, "data")
        file_db = os.path.join(dec_data_dir, "file.db")
        if not _is_safe_regular_file(file_db, dec_data_dir):
            return
        con = None
        try:
            uri = Path(file_db).resolve().as_uri() + "?mode=ro&immutable=1"
            con = sqlite3.connect(uri, uri=True)
            master_rows = con.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table'"
            ).fetchall()
        except (sqlite3.Error, OSError):
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
            return

        try:
            virtual_tables: Set[str] = set()
            for name, sql in master_rows:
                if isinstance(name, str) and isinstance(sql, str):
                    if sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                        virtual_tables.add(name)

            tables: List[str] = []
            for name, sql in master_rows:
                if not isinstance(name, str) or not name or name.startswith("sqlite_"):
                    continue
                if name in virtual_tables:
                    continue
                if not isinstance(sql, str) or sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                    continue
                if any(
                    name.startswith(vt) and name[len(vt):] in _FTS_SHADOW_SUFFIXES
                    for vt in virtual_tables
                ):
                    continue
                tables.append(name)

            for tbl in tables:
                q_tbl = '"' + tbl.replace('"', '""') + '"'
                try:
                    cur = con.execute(f"SELECT * FROM {q_tbl} LIMIT ?", (_FILE_DB_MAX_ROWS_PER_TABLE,))
                    col_names = [
                        (d[0] or "").strip().lower() if d else ""
                        for d in (cur.description or ())
                    ]
                    key_col_flags = [_is_file_db_key_col(c) for c in col_names]
                    md5_col_idxs = [i for i, c in enumerate(col_names) if c in _FILE_DB_MD5_COLS]
                    info_ext_col_idxs = [i for i, c in enumerate(col_names) if c in _FILE_DB_INFO_EXT_COLS]
                    size_col_idxs = [i for i, c in enumerate(col_names) if c in _FILE_DB_SIZE_COLS]
                    name_col_idxs = [i for i, c in enumerate(col_names) if c in _FILE_DB_NAME_COLS]
                    msg_id_col_idxs = [i for i, c in enumerate(col_names) if c in _FILE_DB_MSG_ID_COLS]
                    file_index_col_idxs = [i for i, c in enumerate(col_names) if c in _FILE_DB_FILE_INDEX_COLS]
                    meta_key_col_flags = [c in _FILE_DB_META_KEY_COLS for c in col_names]

                    while True:
                        batch = cur.fetchmany(2000)
                        if not batch:
                            break
                        for row in batch:
                            row_paths: List[str] = []
                            path_col_idxs: Set[int] = set()
                            for idx_c, val in enumerate(row):
                                s = _decode_cell_text(val, max_len=4096)
                                if not s:
                                    continue
                                if s.startswith("/") or s.startswith("~/"):
                                    cand_fp = os.path.expanduser(s)
                                    if self._classify_allowed_file_with_root(cand_fp) is not None:
                                        row_paths.append(cand_fp)
                                        path_col_idxs.add(idx_c)

                            if row_paths:
                                row_hashes: List[str] = []
                                row_keys: List[str] = []
                                for idx_c, val in enumerate(row):
                                    if idx_c in path_col_idxs or val is None:
                                        continue
                                    is_key_col = idx_c < len(key_col_flags) and key_col_flags[idx_c]
                                    if idx_c in info_ext_col_idxs and isinstance(val, (bytes, bytearray)):
                                        row_hashes.extend(_extract_hex32_from_pb(val))
                                    s = _decode_cell_text(val, max_len=4096)
                                    if s:
                                        if "://" not in s:
                                            for m in _HEX32_RE.findall(s):
                                                row_hashes.append(m.lower())
                                        if s.startswith(("http://", "https://")):
                                            row_keys.append(s)
                                        else:
                                            for u in _URL_RE.findall(s):
                                                row_keys.append(u)
                                            if (
                                                is_key_col
                                                and not s.startswith(("/", "~/"))
                                                and len(s) <= 4096
                                                and s not in ("0", "-1")
                                            ):
                                                row_keys.append(s)
                                    elif isinstance(val, int) and not isinstance(val, bool):
                                        if is_key_col and val > 0:
                                            row_keys.append(str(val))

                                if not row_hashes and not row_keys:
                                    continue
                                for cand_fp in row_paths:
                                    self._register_mapped_file(
                                        cand_fp,
                                        seen_inodes,
                                        extra_hashes=tuple(row_hashes),
                                        extra_keys=tuple(row_keys),
                                    )
                                continue

                            # 无本地路径列：构建 file.db 元数据桥接索引（如 file_table4）
                            meta_hashes: List[str] = []
                            for idx_c in md5_col_idxs:
                                if idx_c < len(row):
                                    s = _decode_cell_text(row[idx_c], max_len=256)
                                    if s:
                                        for m in _HEX32_RE.findall(s):
                                            meta_hashes.append(m.lower())
                            for idx_c in info_ext_col_idxs:
                                if idx_c < len(row):
                                    meta_hashes.extend(_extract_hex32_from_pb(row[idx_c]))

                            meta_size = 0
                            for idx_c in size_col_idxs:
                                if idx_c < len(row):
                                    parsed_sz = _parse_nonneg_int(row[idx_c])
                                    if parsed_sz is not None and parsed_sz > 0:
                                        meta_size = parsed_sz
                                        break

                            meta_name = ""
                            for idx_c in name_col_idxs:
                                if idx_c < len(row):
                                    s = _decode_cell_text(row[idx_c], max_len=512)
                                    if s:
                                        seg = _extract_last_segment(s)
                                        if seg:
                                            meta_name = seg
                                            break

                            if not meta_hashes and meta_size <= 0 and not meta_name:
                                continue

                            meta_keys: List[str] = []
                            for idx_c, val in enumerate(row):
                                if val is None or idx_c >= len(meta_key_col_flags) or not meta_key_col_flags[idx_c]:
                                    continue
                                s = _decode_cell_text(val, max_len=4096)
                                if s:
                                    if s.startswith(("http://", "https://")):
                                        meta_keys.append(s)
                                    else:
                                        for u in _URL_RE.findall(s):
                                            meta_keys.append(u)
                                        if not s.startswith(("/", "~/")) and s not in ("0", "-1"):
                                            meta_keys.append(s)
                                elif isinstance(val, int) and not isinstance(val, bool):
                                    if val > 0:
                                        meta_keys.append(str(val))

                            mid_val: Optional[int] = None
                            for idx_c in msg_id_col_idxs:
                                if idx_c < len(row):
                                    parsed_mid = _parse_nonneg_int(row[idx_c])
                                    if parsed_mid is not None and parsed_mid > 0:
                                        mid_val = parsed_mid
                                        break
                            if mid_val is not None:
                                fidx_val: Optional[int] = None
                                for idx_c in file_index_col_idxs:
                                    if idx_c < len(row):
                                        parsed_fidx = _parse_nonneg_int(row[idx_c])
                                        if parsed_fidx is not None:
                                            fidx_val = parsed_fidx
                                            break
                                if fidx_val is None:
                                    fidx_val = 0
                                meta_keys.append(f"msgid:{mid_val}:{fidx_val}")
                                if fidx_val == 0:
                                    meta_keys.append(f"msgid:{mid_val}")

                            if meta_keys:
                                self._register_file_meta(meta_keys, meta_hashes, meta_size, meta_name)
                except sqlite3.Error:
                    continue
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass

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
                name: str = "", ts: int = 0, kind: str = "",
                lookup_keys: Optional[List[str]] = None) -> Optional[str]:
        """按优先级返回最精准匹配的本地缓存文件绝对路径。"""
        h_set = list(dict.fromkeys(
            h.lower() for h in (hashes or [])
            if isinstance(h, str) and _HEX32_FULL_RE.match(h)
        ))
        key_list = list(dict.fromkeys(
            nk for k in (lookup_keys or [])
            if (nk := _normalize_lookup_key(k))
        ))

        # 合并 file.db 元数据桥接表命中的 hashes / size / name
        bridged_hashes: List[str] = []
        bridged_sizes: List[int] = []
        bridged_names: List[str] = []
        for nk in key_list:
            for b_hashes, b_size, b_name in self._file_meta_by_key.get(nk) or ():
                for bh in b_hashes:
                    if _HEX32_FULL_RE.match(bh):
                        bridged_hashes.append(bh.lower())
                if b_size > 0:
                    bridged_sizes.append(b_size)
                if b_name:
                    bridged_names.append(b_name)

        if bridged_hashes:
            h_set = list(dict.fromkeys(h_set + bridged_hashes))
        h_lookup = set(h_set)
        effective_size = size if size > 0 else (bridged_sizes[0] if bridged_sizes else 0)
        candidate_sizes = list(dict.fromkeys(
            ([size] if size > 0 else []) + bridged_sizes
        ))
        size_set = set(candidate_sizes)
        effective_name = name or (bridged_names[0] if bridged_names else "")
        expected_kind = _infer_expected_kind(kind, effective_name)

        # 0) lookup_keys 中显式本机路径：经白名单、防软链与 kind 兼容校验（共享 Downloads/ 须满足 size+MD5 精确一致）后优先采纳
        for nk in key_list:
            if not (nk.startswith("/") or nk.startswith("~/")):
                continue
            cand_fp = os.path.expanduser(nk)
            classified = self._classify_allowed_file_with_root(cand_fp)
            if classified is None:
                continue
            inferred_kh, is_shared, _matched_root = classified
            if not self._is_kind_compatible(expected_kind, cand_fp, inferred_kh, req_name=effective_name):
                continue
            try:
                st = os.lstat(cand_fp)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                continue
            if is_shared:
                if st.st_size not in size_set or not h_lookup or self.file_md5(cand_fp) not in h_lookup:
                    continue
            return cand_fp

        # 1) size + 真实内容 MD5（先按 kind 兼容过滤，严禁跨类型误命中；允许共享 Downloads/ 精确校验命中）
        if candidate_sizes and h_lookup:
            for cand_sz in candidate_sizes:
                if cand_sz <= 0 or cand_sz not in self.by_size:
                    continue
                compat_cands = [
                    (mt, fp, kh)
                    for mt, fp, kh in self.by_size[cand_sz]
                    if self._is_kind_compatible(expected_kind, fp, kh, req_name=effective_name)
                ]
                if len(compat_cands) <= 64:
                    for _mt, fp, _kh in compat_cands:
                        if self.file_md5(fp) in h_lookup:
                            return fp

        # 2) by_key 精确映射键 + by_hash 32 位哈希 + MD5(lookup_key) 派生哈希（全部按 kind 兼容过滤）
        tier2_hashes = list(h_set)
        for nk in key_list:
            if _HEX32_FULL_RE.match(nk):
                tier2_hashes.append(nk.lower())
            else:
                tier2_hashes.append(hashlib.md5(nk.encode("utf-8")).hexdigest().lower())
        tier2_hashes = list(dict.fromkeys(tier2_hashes))

        if key_list or tier2_hashes:
            by_fp: Dict[str, Tuple[int, int, str, str]] = {}
            for nk in key_list:
                for entry in self.by_key.get(nk) or ():
                    prio, sz, fp, kh = entry
                    if not self._is_kind_compatible(expected_kind, fp, kh, req_name=effective_name):
                        continue
                    prev = by_fp.get(fp)
                    if prev is None or (prio, -sz) < (prev[0], -prev[1]):
                        by_fp[fp] = entry
            for h in tier2_hashes:
                for entry in self.by_hash.get(h) or ():
                    prio, sz, fp, kh = entry
                    if not self._is_kind_compatible(expected_kind, fp, kh, req_name=effective_name):
                        continue
                    prev = by_fp.get(fp)
                    if prev is None or (prio, -sz) < (prev[0], -prev[1]):
                        by_fp[fp] = entry
            all_cands = list(by_fp.values())
            if all_cands:
                if expected_kind == "image":
                    hd_cands = [e for e in all_cands if e[0] == 0]
                    if hd_cands:
                        hd_cands.sort(
                            key=lambda item: (0 if (size_set and item[1] in size_set) else 1, -item[1])
                        )
                        return hd_cands[0][2]
                if size_set:
                    exact_sz = [e for e in all_cands if e[1] in size_set]
                    if exact_sz:
                        exact_sz.sort(key=lambda item: (item[0], -item[1]))
                        return exact_sz[0][2]
                all_cands.sort(key=lambda item: (item[0], -item[1]))
                return all_cands[0][2]

        # 3) 文件名匹配（size > 0 严格要求尺寸一致；禁止共享 Downloads/ 与不兼容 kind）
        if effective_name:
            low = _extract_last_segment(effective_name).lower()
            entries_n = [
                e for e in (self.by_name.get(low) or ())
                if e[2] not in self._shared_paths
                and self._is_kind_compatible(expected_kind, e[2], e[3], req_name=effective_name)
            ]
            if entries_n:
                if size_set:
                    exact = [e for e in entries_n if e[1] in size_set]
                    if exact:
                        exact.sort(key=lambda e: abs(e[0] - ts) if ts else 0)
                        return exact[0][2]
                else:
                    entries_n_sorted = sorted(entries_n, key=lambda e: abs(e[0] - ts) if ts else -e[0])
                    return entries_n_sorted[0][2]

        # 4) 较大文件字节数全局唯一兜底（排除共享 Downloads/、缩略图及不兼容 kind）
        if effective_size >= 4096 and effective_size in self.by_size:
            cands = [
                c for c in self.by_size[effective_size]
                if c[1] not in self._shared_paths
                and not self._is_thumb_candidate(c[1], c[2])
                and self._is_kind_compatible(expected_kind, c[1], c[2], req_name=effective_name)
            ]
            if len(cands) == 1:
                return cands[0][1]

        return None
