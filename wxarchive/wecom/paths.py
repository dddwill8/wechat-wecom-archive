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

import json
import os
import plistlib
import re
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

_PROFILE_JSON_MAX_BYTES = 4 * 1024 * 1024
_JSON_MAX_NODES = 100_000
_CONV_SNAPSHOT_MAX_BYTES = 32 * 1024 * 1024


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


def _read_regular_bytes(path: str, max_bytes: int) -> Optional[bytes]:
    if not path:
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            os.close(fd)
            return None
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return None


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
            p_files = os.path.join(self.profile_dir, "Files")
            if _is_safe_dir(p_files):
                roots.append((p_files, "file"))
        if self.cache_dir and _is_safe_dir(self.cache_dir):
            roots.append((self.cache_dir, "image"))
        if self.emotion_dir and _is_safe_dir(self.emotion_dir):
            roots.append((self.emotion_dir, "image"))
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


def _bind_profiles(vids: List[str], profiles_root: str) -> Dict[str, str]:
    """返回 {vid: profile_hash} 的安全一对一映射（零盲绑，同 vid 多 Profile 按活跃度择优）。"""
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
    vid_candidates: Dict[str, List[str]] = {}
    for p in profs:
        pdir = os.path.join(profiles_root, p)
        hits = _profile_json_vid_hits(pdir, vid_set)
        if len(hits) != 1:
            continue
        owner_vid = next(iter(hits))
        vid_candidates.setdefault(owner_vid, []).append(p)

    vid_to_prof: Dict[str, str] = {}
    for v, cands in vid_candidates.items():
        if len(cands) == 1:
            vid_to_prof[v] = cands[0]
        else:
            vid_to_prof[v] = max(cands, key=lambda p: _profile_activity_key(profiles_root, p))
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

    mapping = _bind_profiles(vids, profiles_root)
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
