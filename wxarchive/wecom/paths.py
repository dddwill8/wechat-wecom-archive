"""企业微信（macOS 5.x）路径发现与多账号自动绑定。

macOS 版企业微信的数据位于沙盒容器 ``~/Library/Containers/com.tencent.WeWorkMac/Data``，
内部拆成两套命名空间：

1. ``Library/Application Support/WXWork/Data/<vid>/``（16 位数字成员 ID）
   ├── ``Data/{message.db, session.db, user.db, file.db, ...}``   # wxSQLite3 AES-128 加密库
   ├── ``Cache/Image/<YYYY-MM>/...``                              # 部分明文图片缓存
   ├── ``Emotion/<YYYY-MM>/...``                                  # 表情缓存
   └── ``CacheMapping/<md5>.db``                                  # 明文缓存路径映射表

2. ``Documents/Profiles/<32位Hash>/``（每个企业身份对应一个独立 Profile）
   ├── ``setting.json`` / ``io_data.json``                        # 含 vid 绑定信息
   ├── ``conv_snapshot``                                          # 明文 Protobuf 会话快照
   ├── ``Messages1/{Info.db, Session.db}``                        # CEF/原生侧加密消息与用户库
   ├── ``VOICE_RECORDS/voice_records.db``                         # 语音记录加密库
   ├── ``Caches/{Images, Files, Videos, Voices, Emotions}/...``   # 主明文附件缓存
   └── ``Files/...``                                              # 已下载文件

本模块自动把全部 ``<vid>`` 与 ``<32位Hash>`` 一对一精确绑定，无需手工维护映射表。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import sqlite3
import stat
import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

CONTAINER_CANDIDATES = [
    "~/Library/Containers/com.tencent.WeWorkMac/Data",
]

WECOM_APP_CANDIDATES = [
    "/Applications/企业微信.app",
    "/Applications/WeCom.app",
    "/Applications/WeWork.app",
    "~/Applications/企业微信.app",
    "~/Applications/WeCom.app",
]

_VID_RE = re.compile(r"\A\d{10,22}\Z")
_HEX32_RE = re.compile(r"\A[0-9A-Fa-f]{32}\Z")
_PROFILE_PATH_RE = re.compile(
    r"(?:^|[\\/])Documents[\\/]Profiles[\\/]([0-9A-Fa-f]{32})(?:[\\/]|$)",
    re.IGNORECASE,
)

_PROFILE_JSON_MAX_BYTES = 16 * 1024 * 1024
_JSON_MAX_NODES = 500_000
_CONV_SNAPSHOT_MAX_BYTES = 32 * 1024 * 1024
_CACHE_MAPPING_SCAN_LIMIT = 200_000
_CORP_INFO_SCAN_MAX_BYTES = 64 * 1024 * 1024
_CORP_INFO_CHUNK_BYTES = 1024 * 1024
_CORP_INFO_OVERLAP_BYTES = 20 * 1024
_CORP_INFO_PREFIX_B64_BYTES = 32 * 1024
_CORP_INFO_MAX_B64_BYTES = 4 * 1024 * 1024
_CORP_INFO_PB_MAX_FIELDS = 10_000
_CORP_INFO_KEY_RE = re.compile(rb'"corp_info"\s*:\s*"')
_CORP_INFO_VAL_SEG_RE = re.compile(rb'(?:[A-Za-z0-9+/=_-]|\\/)+')
_EXPLICIT_VID_KEYS = frozenset({
    "vid",
    "current_vid",
    "my_vid",
    "self_vid",
    "login_vid",
    "account_vid",
    "user_vid",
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


def _expand(p: str) -> str:
    return os.path.expanduser(p)


def find_app() -> Optional[str]:
    for p in WECOM_APP_CANDIDATES:
        ep = _expand(p)
        if os.path.isdir(ep):
            return ep
    return None


def app_version(app_path: Optional[str] = None) -> str:
    app = app_path or find_app()
    if not app:
        return ""
    plist_path = os.path.join(app, "Contents", "Info.plist")
    if not os.path.isfile(plist_path):
        return ""
    try:
        with open(plist_path, "rb") as f:
            info = plistlib.load(f)
        short = str(info.get("CFBundleShortVersionString") or "")
        build = str(info.get("CFBundleVersion") or "")
        return f"{short} ({build})" if (short and build and build != short) else (short or build)
    except Exception:  # noqa: BLE001
        return ""


def find_container() -> Optional[str]:
    for p in CONTAINER_CANDIDATES:
        ep = _expand(p)
        wx_data = os.path.join(ep, "Library", "Application Support", "WXWork", "Data")
        prof = os.path.join(ep, "Documents", "Profiles")
        if os.path.isdir(wx_data) or os.path.isdir(prof):
            return ep
    return None


def _stat_regular(path: str) -> Optional[os.stat_result]:
    if not path:
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st if stat.S_ISREG(st.st_mode) else None


def _is_safe_regular_file(path: str) -> bool:
    return _stat_regular(path) is not None


def _is_safe_dir(path: str) -> bool:
    if not path:
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _read_regular_bytes_checked(path: str, max_bytes: int) -> Tuple[str, Optional[bytes]]:
    """安全只读常规文件（O_NOFOLLOW + O_NONBLOCK），区分 ok / too_large / invalid。"""
    if not path:
        return "invalid", None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return "invalid", None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return "invalid", None
        if st.st_size > max_bytes:
            os.close(fd)
            return "too_large", None
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            return "too_large", None
        return "ok", data
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return "invalid", None


def _read_regular_bytes(path: str, max_bytes: int) -> Optional[bytes]:
    status, data = _read_regular_bytes_checked(path, max_bytes)
    return data if status == "ok" else None


def _file_latest_mtime(path: str) -> float:
    st = _stat_regular(path)
    if st is None:
        return 0.0
    t = st.st_mtime
    wal_st = _stat_regular(path + "-wal")
    if wal_st is not None:
        t = max(t, wal_st.st_mtime)
    return t


def _parse_conv_snapshot_hints(snap_path: str) -> Dict[str, str]:
    """从明文 conv_snapshot 中提取 {id_str: 会话显示名}，用于给无名会话补名。"""
    blob = _read_regular_bytes(snap_path, _CONV_SNAPSHOT_MAX_BYTES)
    if blob is None or len(blob) < 12:
        return {}
    n = struct.unpack_from("<I", blob, 0)[0]
    off = 4 + n
    if off + 4 > len(blob):
        return {}
    plen = struct.unpack_from("<I", blob, off)[0]
    if plen <= 0 or off + 4 + plen > len(blob):
        return {}
    payload = blob[off + 4: off + 4 + plen]

    from . import pb

    hints: Dict[str, str] = {}
    ambiguous = set()
    try:
        top_fields = pb.parse_fields(payload)
    except ValueError:
        return {}

    for fno, wt, val in top_fields:
        if fno != 1 or wt != 2 or not isinstance(val, (bytes, bytearray)):
            continue
        try:
            sub = pb.fields_map(val)
        except ValueError:
            continue
        cid = pb.first_int(sub, 1)
        peer = pb.first_int(sub, 2)
        name = pb.first_str(sub, 3).strip()
        if not name:
            continue
        for tok in (str(cid) if cid else "", str(peer) if peer else ""):
            if not tok or tok == "0":
                continue
            if tok in hints and hints[tok] != name:
                ambiguous.add(tok)
            hints[tok] = name

    for tok in ambiguous:
        hints.pop(tok, None)
    return hints


@dataclass
class WeComAccount:
    """一个企业微信身份账号在本地容器中的全部路径入口。"""

    vid: str
    container: str
    data_root: str                  # .../WXWork/Data/<vid>
    profile_id: str = ""            # 32 位大写 HEX
    profile_dir: str = ""           # .../Documents/Profiles/<profile_id>
    data_dir: str = ""              # .../WXWork/Data/<vid>/Data
    cache_dir: str = ""             # .../WXWork/Data/<vid>/Cache
    emotion_dir: str = ""           # .../WXWork/Data/<vid>/Emotion
    cache_mapping_dir: str = ""     # .../WXWork/Data/<vid>/CacheMapping

    def __post_init__(self) -> None:
        if self.data_root:
            self.data_dir = os.path.join(self.data_root, "Data")
            self.cache_dir = os.path.join(self.data_root, "Cache")
            self.emotion_dir = os.path.join(self.data_root, "Emotion")
            self.cache_mapping_dir = os.path.join(self.data_root, "CacheMapping")
        else:
            self.data_dir = ""
            self.cache_dir = ""
            self.emotion_dir = ""
            self.cache_mapping_dir = ""

    @property
    def wxid(self) -> str:
        """兼容上层通用接口（如 meta 表记录账号 ID）。"""
        return self.vid

    def is_me(self, sender_id: str) -> bool:
        return str(sender_id) == self.vid

    # ---- 核心数据库路径 ----
    @property
    def message_db(self) -> str:
        if not self.data_dir:
            return ""
        return os.path.join(self.data_dir, "message.db")

    @property
    def session_db(self) -> str:
        if not self.data_dir:
            return ""
        return os.path.join(self.data_dir, "session.db")

    @property
    def user_db(self) -> str:
        if not self.data_dir:
            return ""
        return os.path.join(self.data_dir, "user.db")

    @property
    def file_db(self) -> str:
        if not self.data_dir:
            return ""
        return os.path.join(self.data_dir, "file.db")

    @property
    def profile_info_db(self) -> str:
        if not self.profile_dir:
            return ""
        return os.path.join(self.profile_dir, "Messages1", "Info.db")

    @property
    def profile_session_db(self) -> str:
        if not self.profile_dir:
            return ""
        return os.path.join(self.profile_dir, "Messages1", "Session.db")

    @property
    def profile_contact_db(self) -> str:
        if not self.profile_dir:
            return ""
        return os.path.join(self.profile_dir, "Contact", "Contact.db")

    @property
    def profile_voice_db(self) -> str:
        if not self.profile_dir:
            return ""
        return os.path.join(self.profile_dir, "VOICE_RECORDS", "voice_records.db")

    @property
    def conv_snapshot_path(self) -> str:
        if not self.profile_dir:
            return ""
        return os.path.join(self.profile_dir, "conv_snapshot")

    def data_db_files(self) -> List[str]:
        """返回 WXWork/Data/<vid>/Data 下的全部主 .db 文件（不含 Backup）。"""
        if not self.data_dir or not _is_safe_dir(self.data_dir):
            return []
        try:
            entries = os.listdir(self.data_dir)
        except OSError:
            return []
        out: List[str] = []
        for f in sorted(entries):
            if not f.endswith(".db"):
                continue
            fp = os.path.join(self.data_dir, f)
            if _is_safe_regular_file(fp):
                out.append(fp)
        return out

    def profile_core_db_files(self) -> List[str]:
        """返回 Profile 下需要解密的核心业务库（跳过 FTS 分词索引库）。"""
        if not self.profile_dir or not _is_safe_dir(self.profile_dir):
            return []
        cands = [
            self.profile_info_db,
            self.profile_session_db,
            self.profile_contact_db,
            self.profile_voice_db,
        ]
        out: List[str] = []
        for p in cands:
            if not p:
                continue
            parent = os.path.dirname(p)
            if _is_safe_dir(parent) and _is_safe_regular_file(p):
                out.append(p)
        return out

    def cache_mapping_dbs(self) -> List[str]:
        if not self.cache_mapping_dir or not _is_safe_dir(self.cache_mapping_dir):
            return []
        try:
            entries = os.listdir(self.cache_mapping_dir)
        except OSError:
            return []
        out: List[str] = []
        for f in sorted(entries):
            if not f.endswith(".db"):
                continue
            fp = os.path.join(self.cache_mapping_dir, f)
            if _is_safe_regular_file(fp):
                out.append(fp)
        return out

    def media_roots(self) -> List[Tuple[str, str]]:
        """返回 [(目录绝对路径, 默认媒体类别提示), ...] 供附件索引扫描。"""
        roots: List[Tuple[str, str]] = []
        if self.profile_dir and _is_safe_dir(self.profile_dir):
            caches = os.path.join(self.profile_dir, "Caches")
            if _is_safe_dir(caches):
                for sub, kind in (
                    ("Images", "image"),
                    ("Files", "file"),
                    ("Videos", "video"),
                    ("Voices", "voice"),
                    ("Emotions", "image"),
                    ("Video_Thumbnail", "thumb"),
                    ("Emotion_Thumbnail", "thumb"),
                    ("Link_Thumbnail", "thumb"),
                ):
                    p = os.path.join(caches, sub)
                    if _is_safe_dir(p):
                        roots.append((p, kind))
                # 将 Caches 整体纳入扫描根，覆盖其下任意未预列名的子目录
                roots.append((caches, "file"))
            p_files = os.path.join(self.profile_dir, "Files")
            if _is_safe_dir(p_files):
                roots.append((p_files, "file"))
        if self.cache_dir and _is_safe_dir(self.cache_dir):
            roots.append((self.cache_dir, "file"))
        if self.emotion_dir and _is_safe_dir(self.emotion_dir):
            roots.append((self.emotion_dir, "image"))
        if self.data_root and _is_safe_dir(self.data_root):
            for sub, kind in _EXTRA_DATA_MEDIA_DIRS:
                p = os.path.join(self.data_root, sub)
                if _is_safe_dir(p):
                    roots.append((p, kind))
        if self.container and _is_safe_dir(self.container):
            dl_dir = os.path.join(self.container, "Downloads")
            if _is_safe_dir(dl_dir):
                roots.append((dl_dir, "file"))
        return roots

    def has_active_wal(self) -> bool:
        for p in (self.message_db, self.session_db, self.profile_info_db, self.profile_session_db):
            if not p:
                continue
            st = _stat_regular(p + "-wal")
            if st is not None and st.st_size > 32:
                return True
        return False

    def latest_mtime(self) -> float:
        return max(
            _file_latest_mtime(self.message_db),
            _file_latest_mtime(self.profile_info_db),
            _file_latest_mtime(self.conv_snapshot_path),
        )

    def msg_storage_size(self) -> int:
        total = 0
        for base in (self.message_db, self.profile_info_db):
            if not base:
                continue
            for p in (base, base + "-wal"):
                st = _stat_regular(p)
                if st is not None:
                    total += st.st_size
        return total

    def conv_name_hints(self) -> Dict[str, str]:
        return _parse_conv_snapshot_hints(self.conv_snapshot_path)

    def corp_name(self) -> str:
        """纯离线从 Profile 的 io_data.json['corp_info'] 提取企业名称。"""
        return _extract_profile_corp_name(self.profile_dir)


def _extract_json_vids(obj: Any, max_nodes: int = _JSON_MAX_NODES) -> Optional[Set[str]]:
    """迭代遍历 JSON 对象，提取全部精确匹配 _VID_RE 的字符串、纯整数与字典键。"""
    found: Set[str] = set()
    stack: List[Any] = [obj]
    visited = 0
    while stack:
        visited += 1
        if visited > max_nodes:
            return None
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and _VID_RE.match(k):
                    found.add(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            if _VID_RE.match(cur):
                found.add(cur)
        elif isinstance(cur, int) and not isinstance(cur, bool):
            s = str(cur)
            if _VID_RE.match(s):
                found.add(s)
    return found


def _extract_json_token_hits(
    obj: Any,
    vid_token_re: re.Pattern,
    max_nodes: int = _JSON_MAX_NODES,
) -> Optional[Set[str]]:
    """迭代遍历 JSON 对象，提取字符串值与字典键中的定界数字令牌命中。"""
    found: Set[str] = set()
    stack: List[Any] = [obj]
    visited = 0
    while stack:
        visited += 1
        if visited > max_nodes:
            return None
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str):
                    for m in vid_token_re.findall(k):
                        found.add(m)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            for m in vid_token_re.findall(cur):
                found.add(m)
    return found


def _clean_corp_name_candidate(raw: Any, *, strict_non_noise: bool = False) -> str:
    from . import pb

    s = pb.decode_utf8(raw, min_len=1)
    if s is None:
        return ""
    cleaned = "".join(ch for ch in s if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    if not cleaned or len(cleaned) > 200:
        return ""
    if strict_non_noise:
        if cleaned.isdigit():
            return ""
        if _HEX32_RE.match(cleaned):
            return ""
        low = cleaned.lower()
        if low.startswith(("http://", "https://")):
            return ""
    return cleaned


def _parse_pb_prefix_fields(
    buf: bytes,
    max_fields: int = _CORP_INFO_PB_MAX_FIELDS,
) -> Dict[int, List[Any]]:
    """前缀容错解析单层 Protobuf：遇到尾部截断或非法尾字节时停止并保留已解出的前序字段。"""
    if not isinstance(buf, (bytes, bytearray)) or not buf or max_fields <= 0:
        return {}
    from . import pb

    data = bytes(buf)
    n = len(data)
    pos = 0
    count = 0
    out: Dict[int, List[Any]] = {}
    while pos < n and count < max_fields:
        try:
            tag, next_pos = pb.read_varint(data, pos)
        except ValueError:
            break
        fno, wt = tag >> 3, tag & 7
        if fno <= 0 or fno > pb._MAX_FIELD_NO:
            break
        if wt == 0:
            try:
                val, next_pos = pb.read_varint(data, next_pos)
            except ValueError:
                break
        elif wt == 1:
            if next_pos + 8 > n:
                break
            val = data[next_pos: next_pos + 8]
            next_pos += 8
        elif wt == 2:
            try:
                ln, next_pos = pb.read_varint(data, next_pos)
            except ValueError:
                break
            if ln < 0 or next_pos + ln > n:
                break
            val = data[next_pos: next_pos + ln]
            next_pos += ln
        elif wt == 5:
            if next_pos + 4 > n:
                break
            val = data[next_pos: next_pos + 4]
            next_pos += 4
        else:
            break
        out.setdefault(fno, []).append(val)
        pos = next_pos
        count += 1
    return out


def _extract_corp_name_from_fmap(fmap: Dict[int, List[Any]]) -> str:
    if not fmap:
        return ""
    for val in fmap.get(1, ()):
        name = _clean_corp_name_candidate(val, strict_non_noise=False)
        if name:
            return name
    for fno in (2, 3):
        for val in fmap.get(fno, ()):
            name = _clean_corp_name_candidate(val, strict_non_noise=True)
            if name:
                return name
    return ""


def _extract_corp_name_from_pb_bytes(raw_pb: bytes) -> str:
    if not isinstance(raw_pb, (bytes, bytearray)) or not raw_pb:
        return ""
    return _extract_corp_name_from_fmap(_parse_pb_prefix_fields(bytes(raw_pb)))


def _decode_corp_info_b64_to_pb(b64_bytes: bytes, *, truncated: bool = False) -> bytes:
    if not isinstance(b64_bytes, (bytes, bytearray)) or not b64_bytes:
        return b""
    b64_norm = bytes(b64_bytes).replace(b"\\/", b"/").replace(b"-", b"+").replace(b"_", b"/")
    if truncated:
        aligned_len = (len(b64_norm) // 4) * 4
        if aligned_len < 4:
            return b""
        b64_norm = b64_norm[:aligned_len]
    else:
        rem = len(b64_norm) % 4
        if rem == 1:
            return b""
        if rem:
            b64_norm += b"=" * (4 - rem)
    try:
        return base64.b64decode(b64_norm, validate=True)
    except (binascii.Error, ValueError):
        return b""


def _decode_corp_info_pb(b64_bytes: bytes, *, truncated: bool = False) -> str:
    raw_pb = _decode_corp_info_b64_to_pb(b64_bytes, truncated=truncated)
    if not raw_pb:
        return ""
    return _extract_corp_name_from_pb_bytes(raw_pb)


def _extract_profile_corp_name(profile_dir: str) -> str:
    """纯离线只读 Profile/io_data.json，定界流式提取 corp_info Base64 Protobuf 中的企业名称。"""
    if not profile_dir or not _is_safe_dir(profile_dir):
        return ""
    io_path = os.path.join(profile_dir, "io_data.json")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(io_path, flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            os.close(fd)
            return ""
        with os.fdopen(fd, "rb") as f:
            fd = -1
            scanned = 0
            tail = b""
            collecting = False
            pending_backslash = False
            prefix_tried = False
            hit_max_cap = False
            b64_buf = bytearray()
            overlap = max(64, int(_CORP_INFO_OVERLAP_BYTES))

            while scanned < _CORP_INFO_SCAN_MAX_BYTES:
                to_read = min(_CORP_INFO_CHUNK_BYTES, _CORP_INFO_SCAN_MAX_BYTES - scanned)
                chunk = f.read(to_read)
                if not chunk:
                    break
                scanned += len(chunk)
                buf = chunk if collecting else (tail + chunk)
                pos = 0
                blen = len(buf)

                while pos < blen:
                    if not collecting:
                        m = _CORP_INFO_KEY_RE.search(buf, pos)
                        if m is None:
                            break
                        collecting = True
                        pending_backslash = False
                        prefix_tried = False
                        hit_max_cap = False
                        b64_buf.clear()
                        pos = m.end()
                        continue

                    if pending_backslash:
                        if buf[pos: pos + 1] == b"/":
                            if len(b64_buf) < _CORP_INFO_MAX_B64_BYTES:
                                b64_buf.append(ord("/"))
                            else:
                                hit_max_cap = True
                            pos += 1
                            pending_backslash = False
                        else:
                            collecting = False
                            pending_backslash = False
                            hit_max_cap = False
                            b64_buf.clear()
                            continue

                    m_seg = _CORP_INFO_VAL_SEG_RE.match(buf, pos)
                    if m_seg is not None:
                        seg = m_seg.group(0).replace(b"\\/", b"/")
                        rem_cap = _CORP_INFO_MAX_B64_BYTES - len(b64_buf)
                        if rem_cap > 0:
                            if len(seg) > rem_cap:
                                b64_buf.extend(seg[:rem_cap])
                                hit_max_cap = True
                            else:
                                b64_buf.extend(seg)
                        else:
                            hit_max_cap = True
                        pos = m_seg.end()

                    if not prefix_tried and len(b64_buf) >= _CORP_INFO_PREFIX_B64_BYTES:
                        prefix_tried = True
                        name = _decode_corp_info_pb(
                            bytes(b64_buf[:_CORP_INFO_PREFIX_B64_BYTES]),
                            truncated=True,
                        )
                        if name:
                            return name

                    if pos >= blen:
                        break

                    ch = buf[pos: pos + 1]
                    if ch == b'"':
                        name = _decode_corp_info_pb(bytes(b64_buf), truncated=hit_max_cap)
                        if name:
                            return name
                        collecting = False
                        pending_backslash = False
                        hit_max_cap = False
                        b64_buf.clear()
                        pos += 1
                        continue

                    if ch == b"\\" and pos + 1 == blen:
                        pending_backslash = True
                        pos = blen
                        break

                    collecting = False
                    pending_backslash = False
                    hit_max_cap = False
                    b64_buf.clear()
                    pos += 1

                if collecting:
                    if len(b64_buf) >= _CORP_INFO_MAX_B64_BYTES:
                        name = _decode_corp_info_pb(bytes(b64_buf), truncated=True)
                        if name:
                            return name
                        collecting = False
                        pending_backslash = False
                        hit_max_cap = False
                        b64_buf.clear()
                    tail = b""
                else:
                    keep_start = max(pos, blen - overlap)
                    tail = buf[keep_start:]

            if collecting and len(b64_buf) >= 4:
                name = _decode_corp_info_pb(bytes(b64_buf), truncated=True)
                if name:
                    return name
        return ""
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return ""


def _extract_explicit_json_vids(obj: Any, max_nodes: int = _JSON_MAX_NODES) -> Optional[Set[str]]:
    """迭代遍历 JSON 对象，提取显式账号 vid 键（如 vid/current_vid）下的精确匹配数字。"""
    found: Set[str] = set()
    stack: List[Any] = [obj]
    visited = 0
    while stack:
        visited += 1
        if visited > max_nodes:
            return None
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and k.strip().lower() in _EXPLICIT_VID_KEYS:
                    if isinstance(v, str) and _VID_RE.match(v):
                        found.add(v)
                    elif isinstance(v, int) and not isinstance(v, bool):
                        s = str(v)
                        if _VID_RE.match(s):
                            found.add(s)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return found


def _is_prefix_conflict_vid(tok: str, vid_set: Set[str], min_vid_len: int) -> bool:
    if tok in vid_set:
        return False
    for v in vid_set:
        if tok.startswith(v):
            return True
        if len(tok) >= min_vid_len and v.startswith(tok):
            return True
    return False


def _analyze_single_profile_json(
    fpath: str,
    vid_set: Set[str],
    vid_token_re: re.Pattern,
    min_vid_len: int,
) -> Tuple[Set[str], Set[str], Set[str], str]:
    """独立解析单个 Profile JSON 文件，返回 (exact_hits, other_exact_vids, token_hits, status)。

    status:
      - "missing": 文件不存在
      - "skipped": 文件超体积或超节点上限（仅跳过提取，不标记损坏）
      - "corrupt": 软链/非常规文件/读取异常/UTF-8 解码失败/JSON 语法损坏
      - "ok": 解析成功
    """
    if not os.path.lexists(fpath):
        return set(), set(), set(), "missing"
    status, raw = _read_regular_bytes_checked(fpath, _PROFILE_JSON_MAX_BYTES)
    if status == "too_large":
        return set(), set(), set(), "skipped"
    if status != "ok" or raw is None:
        return set(), set(), set(), "corrupt"
    try:
        text = raw.decode("utf-8-sig")
        parsed = json.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return set(), set(), set(), "corrupt"

    extracted = _extract_json_vids(parsed)
    if extracted is None:
        return set(), set(), set(), "skipped"
    explicit_vids = _extract_explicit_json_vids(parsed)
    if explicit_vids is None:
        return set(), set(), set(), "skipped"
    toks = _extract_json_token_hits(parsed, vid_token_re)
    if toks is None:
        return set(), set(), set(), "skipped"

    exact_hits = extracted & vid_set
    other_exact_vids = {
        tok for tok in extracted
        if _is_prefix_conflict_vid(tok, vid_set, min_vid_len)
    }
    other_exact_vids.update(tok for tok in explicit_vids if tok not in vid_set)
    token_hits = toks & vid_set
    return exact_hits, other_exact_vids, token_hits, "ok"


@dataclass
class _ProfileJsonSignals:
    exact_hits: Set[str]
    other_exact_vids: Set[str]
    token_hits: Set[str]
    has_corrupt_json: bool


def _analyze_profile_json(
    profile_dir: str,
    vid_set: Set[str],
    vid_token_re: re.Pattern,
    min_vid_len: int,
) -> _ProfileJsonSignals:
    """独立分析 setting.json 与 io_data.json，返回结构化精确命中、冲突 vid、定界令牌命中与损坏标记。"""
    exact_hits: Set[str] = set()
    other_exact_vids: Set[str] = set()
    token_hits: Set[str] = set()
    has_corrupt_json = False

    for fname in ("setting.json", "io_data.json"):
        fpath = os.path.join(profile_dir, fname)
        ex_h, other_h, tok_h, status = _analyze_single_profile_json(
            fpath, vid_set, vid_token_re, min_vid_len
        )
        if status == "corrupt":
            has_corrupt_json = True
            continue
        if status != "ok":
            continue
        exact_hits.update(ex_h)
        other_exact_vids.update(other_h)
        token_hits.update(tok_h)

    return _ProfileJsonSignals(
        exact_hits=exact_hits,
        other_exact_vids=other_exact_vids,
        token_hits=token_hits,
        has_corrupt_json=has_corrupt_json,
    )


def _scan_conv_snapshot_owner_vids(
    profile_dir: str,
    vid_token_bytes_re: re.Pattern,
) -> Set[str]:
    """严格校验真实非空 Profile 的 conv_snapshot 头与顶层 Protobuf 后，按定界 ASCII 正则提取归属 vid。"""
    if not _is_real_profile_dir(profile_dir):
        return set()
    snap_path = os.path.join(profile_dir, "conv_snapshot")
    blob = _read_regular_bytes(snap_path, _CONV_SNAPSHOT_MAX_BYTES)
    if blob is None or len(blob) < 40:
        return set()
    n = struct.unpack_from("<I", blob, 0)[0]
    if n != 32:
        return set()
    hdr = blob[4:36]
    try:
        hdr_str = hdr.decode("ascii")
    except UnicodeDecodeError:
        return set()
    if not _HEX32_RE.match(hdr_str):
        return set()
    off = 4 + n
    if off + 4 > len(blob):
        return set()
    plen = struct.unpack_from("<I", blob, off)[0]
    if plen <= 0 or off + 4 + plen != len(blob):
        return set()
    payload = blob[off + 4:]

    from . import pb

    try:
        top_fields = pb.parse_fields(payload)
    except ValueError:
        return set()
    if not top_fields:
        return set()

    return {m.decode("ascii") for m in vid_token_bytes_re.findall(payload)}


def _profile_json_vid_hits(profile_dir: str, vid_set: Set[str]) -> Set[str]:
    """结构化解析 setting.json 与 io_data.json，返回该 Profile 命中的全部 vid 集合。"""
    hits: Set[str] = set()
    for fname in ("setting.json", "io_data.json"):
        raw = _read_regular_bytes(os.path.join(profile_dir, fname), _PROFILE_JSON_MAX_BYTES)
        if raw is None:
            continue
        try:
            text = raw.decode("utf-8-sig")
            parsed = json.loads(text)
        except (UnicodeDecodeError, ValueError, RecursionError):
            continue
        extracted = _extract_json_vids(parsed)
        if extracted is None:
            continue
        hits.update(extracted & vid_set)
    return hits


def _scan_cache_mapping_profile_refs(
    vids: List[str],
    wxdata_root: str,
    prof_upper_map: Dict[str, str],
) -> Dict[str, Set[str]]:
    """只读扫描各账号 CacheMapping/*.db 中指向 Documents/Profiles/<Hash>/ 的路径，返回 {profile_id: {vid, ...}}。"""
    prof_refs: Dict[str, Set[str]] = {}
    if not wxdata_root or not _is_safe_dir(wxdata_root):
        return prof_refs
    for v in vids:
        vdir = os.path.join(wxdata_root, v)
        cm_dir = os.path.join(vdir, "CacheMapping")
        if not _is_safe_dir(vdir) or not _is_safe_dir(cm_dir):
            continue
        try:
            entries = sorted(os.listdir(cm_dir))
        except OSError:
            continue
        for fn in entries:
            if not fn.endswith(".db"):
                continue
            db_path = os.path.join(cm_dir, fn)
            if not _is_safe_regular_file(db_path):
                continue
            con = None
            try:
                uri = Path(db_path).resolve().as_uri() + "?mode=ro&immutable=1"
                con = sqlite3.connect(uri, uri=True)
                cur = con.execute("SELECT file_name FROM mapping LIMIT ?", (_CACHE_MAPPING_SCAN_LIMIT,))
                for (fname,) in cur:
                    if not isinstance(fname, str) or not fname:
                        continue
                    m = _PROFILE_PATH_RE.search(fname)
                    if not m:
                        continue
                    pid = prof_upper_map.get(m.group(1).upper())
                    if pid is not None:
                        prof_refs.setdefault(pid, set()).add(v)
            except (sqlite3.Error, OSError):
                continue
            finally:
                if con is not None:
                    try:
                        con.close()
                    except sqlite3.Error:
                        pass
    return prof_refs


def _is_real_profile_dir(profile_dir: str) -> bool:
    """判断目录是否为真实非空 Profile（至少含安全常规 Messages1/Info.db、Session.db 或安全实目录 Caches）。"""
    if not _is_safe_dir(profile_dir):
        return False
    if _is_safe_dir(os.path.join(profile_dir, "Caches")):
        return True
    msgs_dir = os.path.join(profile_dir, "Messages1")
    if _is_safe_dir(msgs_dir):
        if _is_safe_regular_file(os.path.join(msgs_dir, "Info.db")):
            return True
        if _is_safe_regular_file(os.path.join(msgs_dir, "Session.db")):
            return True
    return False


def _profile_activity_key(profiles_root: str, profile_id: str) -> Tuple[bool, bool, float, int, str]:
    """同 vid 多 Profile 活跃度排序键：
    (has_info_db, has_active_wal, latest_profile_mtime, info_db_total_size, profile_id)
    """
    pdir = os.path.join(profiles_root, profile_id)
    msgs_dir = os.path.join(pdir, "Messages1")
    info_st: Optional[os.stat_result] = None
    info_wal_st: Optional[os.stat_result] = None
    sess_st: Optional[os.stat_result] = None
    sess_wal_st: Optional[os.stat_result] = None
    if _is_safe_dir(msgs_dir):
        info_db = os.path.join(msgs_dir, "Info.db")
        sess_db = os.path.join(msgs_dir, "Session.db")
        info_st = _stat_regular(info_db)
        info_wal_st = _stat_regular(info_db + "-wal")
        sess_st = _stat_regular(sess_db)
        sess_wal_st = _stat_regular(sess_db + "-wal")

    has_info_db = info_st is not None
    has_active_wal = (
        (info_wal_st is not None and info_wal_st.st_size > 32)
        or (sess_wal_st is not None and sess_wal_st.st_size > 32)
    )

    mtimes: List[float] = []
    for st in (
        info_st,
        info_wal_st,
        sess_st,
        sess_wal_st,
        _stat_regular(os.path.join(pdir, "conv_snapshot")),
        _stat_regular(os.path.join(pdir, "setting.json")),
        _stat_regular(os.path.join(pdir, "io_data.json")),
    ):
        if st is not None:
            mtimes.append(st.st_mtime)
    latest_profile_mtime = max(mtimes) if mtimes else 0.0

    info_db_total_size = (
        (info_st.st_size if info_st is not None else 0)
        + (info_wal_st.st_size if info_wal_st is not None else 0)
    )
    return (has_info_db, has_active_wal, latest_profile_mtime, info_db_total_size, profile_id)


def _bind_profiles(vids: List[str], profiles_root: str, wxdata_root: str = "") -> Dict[str, str]:
    """返回 {vid: profile_hash} 的安全一对一映射（多信号优先级绑定，同 vid 多 Profile 按活跃度择优）。"""
    if not vids or not profiles_root or not _is_safe_dir(profiles_root):
        return {}
    try:
        entries = os.listdir(profiles_root)
    except OSError:
        return {}
    profs = [
        p for p in sorted(entries)
        if _HEX32_RE.match(p) and _is_safe_dir(os.path.join(profiles_root, p))
    ]
    if not profs:
        return {}

    vid_set = set(vids)
    min_vid_len = min(len(v) for v in vid_set)
    sorted_vids = sorted(vid_set, key=len, reverse=True)
    vid_token_re = re.compile(r"(?<!\d)(?:" + "|".join(re.escape(v) for v in sorted_vids) + r")(?!\d)")
    prof_upper_map: Dict[str, str] = {p.upper(): p for p in profs}

    json_signals: Dict[str, _ProfileJsonSignals] = {
        p: _analyze_profile_json(os.path.join(profiles_root, p), vid_set, vid_token_re, min_vid_len)
        for p in profs
    }

    vid_to_prof: Dict[str, str] = {}
    claimed_profs: Set[str] = set()
    conflicted_profs: Set[str] = set()

    def _commit_candidates(cands_by_vid: Dict[str, List[str]]) -> None:
        for v, cands in cands_by_vid.items():
            if v in vid_to_prof:
                claimed_profs.update(cands)
                continue
            if len(cands) == 1:
                best = cands[0]
            else:
                best = max(cands, key=lambda p: _profile_activity_key(profiles_root, p))
            vid_to_prof[v] = best
            claimed_profs.update(cands)

    # 1) setting.json / io_data.json 结构化精确 vid 匹配
    tier1_cands: Dict[str, List[str]] = {}
    for p in profs:
        sig = json_signals[p]
        if len(sig.exact_hits) == 1:
            owner_vid = next(iter(sig.exact_hits))
            tier1_cands.setdefault(owner_vid, []).append(p)
        elif len(sig.exact_hits) > 1:
            conflicted_profs.add(p)
    _commit_candidates(tier1_cands)

    # 2) CacheMapping/*.db 明文路径反推绑定
    if len(vid_to_prof) < len(vid_set) and wxdata_root:
        prof_refs = _scan_cache_mapping_profile_refs(vids, wxdata_root, prof_upper_map)
        tier2_cands: Dict[str, List[str]] = {}
        for p, ref_vids in prof_refs.items():
            if p in claimed_profs or p in conflicted_profs:
                continue
            if len(ref_vids) == 1:
                owner_vid = next(iter(ref_vids))
                if owner_vid not in vid_to_prof:
                    tier2_cands.setdefault(owner_vid, []).append(p)
                else:
                    claimed_profs.add(p)
            elif len(ref_vids) > 1:
                conflicted_profs.add(p)
        _commit_candidates(tier2_cands)

    # 3) MD5(vid) 确定性目录名匹配
    if len(vid_to_prof) < len(vid_set):
        for v in vids:
            if v in vid_to_prof:
                continue
            md5_upper = hashlib.md5(v.encode("utf-8")).hexdigest().upper()
            p = prof_upper_map.get(md5_upper)
            if p is None or p in claimed_profs or p in conflicted_profs:
                continue
            sig = json_signals[p]
            if (sig.exact_hits - {v}) or sig.other_exact_vids or (sig.token_hits - {v}):
                conflicted_profs.add(p)
                continue
            vid_to_prof[v] = p
            claimed_profs.add(p)

    # 4) setting.json / io_data.json 字符串值与键名定界数字令牌匹配
    if len(vid_to_prof) < len(vid_set):
        tier4_cands: Dict[str, List[str]] = {}
        for p in profs:
            if p in claimed_profs or p in conflicted_profs:
                continue
            sig = json_signals[p]
            if sig.other_exact_vids:
                conflicted_profs.add(p)
                continue
            if len(sig.token_hits) == 1:
                owner_vid = next(iter(sig.token_hits))
                if owner_vid not in vid_to_prof:
                    tier4_cands.setdefault(owner_vid, []).append(p)
                else:
                    claimed_profs.add(p)
            elif len(sig.token_hits) > 1:
                conflicted_profs.add(p)
        _commit_candidates(tier4_cands)

    # 4.5) 真实非空且无损坏 JSON 的 Profile：校验合法 32 位 HEX 头 conv_snapshot 的定界 ASCII 归属 vid
    if len(vid_to_prof) < len(vid_set):
        vid_token_bytes_re = re.compile(
            rb"(?<!\d)(?:"
            + b"|".join(re.escape(v.encode("ascii")) for v in sorted_vids)
            + rb")(?!\d)"
        )
        tier_snap_cands: Dict[str, List[str]] = {}
        for p in profs:
            if p in claimed_profs or p in conflicted_profs:
                continue
            sig = json_signals[p]
            if sig.has_corrupt_json or sig.other_exact_vids:
                continue
            pdir = os.path.join(profiles_root, p)
            if not _is_real_profile_dir(pdir):
                continue
            snap_hits = _scan_conv_snapshot_owner_vids(pdir, vid_token_bytes_re)
            if len(snap_hits) == 1:
                owner_vid = next(iter(snap_hits))
                if owner_vid not in vid_to_prof:
                    tier_snap_cands.setdefault(owner_vid, []).append(p)
                else:
                    claimed_profs.add(p)
            elif len(snap_hits) > 1:
                conflicted_profs.add(p)
        _commit_candidates(tier_snap_cands)

    # 5) 单剩余账号 + 单剩余非空真实 Profile 兜底
    rem_vids = [v for v in vids if v not in vid_to_prof]
    if len(rem_vids) == 1:
        rem_profs = [
            p for p in profs
            if p not in claimed_profs
            and p not in conflicted_profs
            and not json_signals[p].has_corrupt_json
            and not json_signals[p].other_exact_vids
            and not json_signals[p].exact_hits
            and not json_signals[p].token_hits
            and _is_real_profile_dir(os.path.join(profiles_root, p))
        ]
        if len(rem_profs) == 1:
            vid_to_prof[rem_vids[0]] = rem_profs[0]

    return vid_to_prof


def find_accounts(container: Optional[str] = None) -> List[WeComAccount]:
    """枚举本地所有存在消息库的企业微信身份账号。"""
    container = container or find_container()
    if not container or not _is_safe_dir(container):
        return []
    wxdata = os.path.join(container, "Library", "Application Support", "WXWork", "Data")
    profiles_root = os.path.join(container, "Documents", "Profiles")
    if not _is_safe_dir(wxdata):
        return []

    try:
        entries = os.listdir(wxdata)
    except OSError:
        return []

    vids: List[str] = []
    for name in sorted(entries):
        if not _VID_RE.match(name):
            continue
        vid_dir = os.path.join(wxdata, name)
        data_dir = os.path.join(vid_dir, "Data")
        mdb = os.path.join(data_dir, "message.db")
        if _is_safe_dir(vid_dir) and _is_safe_dir(data_dir) and _is_safe_regular_file(mdb):
            vids.append(name)

    mapping = _bind_profiles(vids, profiles_root, wxdata)
    accounts: List[WeComAccount] = []
    for v in vids:
        pid = mapping.get(v, "")
        pdir = os.path.join(profiles_root, pid) if pid else ""
        accounts.append(WeComAccount(
            vid=v,
            container=container,
            data_root=os.path.join(wxdata, v),
            profile_id=pid,
            profile_dir=pdir,
        ))
    return accounts


def pick_account(vid: Optional[str] = None,
                 container: Optional[str] = None,
                 prefer_keys: Optional[Dict] = None) -> WeComAccount:
    """选择目标企业账号：
    1. 显式传入 vid（或 profile_id 前缀）时精确匹配；
    2. 若提供了已缓存密钥表 prefer_keys，优先在已有有效密钥的账号里选消息体积最大的；
    3. 否则选有活跃 WAL 或消息库总体积最大的主账号。
    """
    accounts = find_accounts(container)
    if not accounts:
        raise SystemExit(
            "没有找到企业微信 5.x 本地数据目录（~/Library/Containers/com.tencent.WeWorkMac/Data）。\n"
            "请确认已安装并登录过企业微信 macOS 客户端，且当前终端拥有「完全磁盘访问权限」。"
        )
    q = (vid or "").strip()
    if q:
        for a in accounts:
            if a.vid == q or (a.profile_id and a.profile_id.upper() == q.upper()):
                return a
        matches = [
            a for a in accounts
            if a.vid.endswith(q) or (a.profile_id and a.profile_id.upper().startswith(q.upper()))
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise SystemExit(
                "企业微信账号=%s 匹配到多个候选：%s，请指定完整 vid 或 profile_id"
                % (vid, [a.vid for a in matches])
            )
        raise SystemExit("找不到企业微信账号=%s，可选 vid：%s" % (vid, [a.vid for a in accounts]))

    if prefer_keys:
        from . import crypto
        unlocked = [a for a in accounts if crypto.account_has_valid_key(a, prefer_keys.get(a.vid))]
        if unlocked:
            return max(unlocked, key=lambda a: (a.has_active_wal(), a.msg_storage_size(), a.latest_mtime()))

    return max(accounts, key=lambda a: (a.has_active_wal(), a.msg_storage_size(), a.latest_mtime()))
