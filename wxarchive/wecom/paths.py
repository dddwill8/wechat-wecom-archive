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
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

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

_VID_RE = re.compile(r"^\d{10,22}$")
_HEX32_RE = re.compile(r"^[0-9A-Fa-f]{32}$")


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


def _file_latest_mtime(path: str) -> float:
    if not path or not os.path.exists(path):
        return 0.0
    t = os.path.getmtime(path)
    wal = path + "-wal"
    if os.path.exists(wal):
        try:
            t = max(t, os.path.getmtime(wal))
        except OSError:
            pass
    return t


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _parse_conv_snapshot_hints(snap_path: str) -> Dict[str, str]:
    """从明文 conv_snapshot 中提取 {id_str: 会话显示名}，用于给无名会话补名。"""
    if not snap_path or not os.path.isfile(snap_path):
        return {}
    try:
        with open(snap_path, "rb") as f:
            blob = f.read()
    except OSError:
        return {}
    if len(blob) < 12:
        return {}
    n = struct.unpack_from("<I", blob, 0)[0]
    off = 4 + n
    if off + 4 > len(blob):
        return {}
    plen = struct.unpack_from("<I", blob, off)[0]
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
        self.data_dir = os.path.join(self.data_root, "Data")
        self.cache_dir = os.path.join(self.data_root, "Cache")
        self.emotion_dir = os.path.join(self.data_root, "Emotion")
        self.cache_mapping_dir = os.path.join(self.data_root, "CacheMapping")

    @property
    def wxid(self) -> str:
        """兼容上层通用接口（如 meta 表记录账号 ID）。"""
        return self.vid

    def is_me(self, sender_id: str) -> bool:
        return str(sender_id) == self.vid

    # ---- 核心数据库路径 ----
    @property
    def message_db(self) -> str:
        return os.path.join(self.data_dir, "message.db")

    @property
    def session_db(self) -> str:
        return os.path.join(self.data_dir, "session.db")

    @property
    def user_db(self) -> str:
        return os.path.join(self.data_dir, "user.db")

    @property
    def file_db(self) -> str:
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
        if not os.path.isdir(self.data_dir):
            return []
        return sorted(
            os.path.join(self.data_dir, f)
            for f in os.listdir(self.data_dir)
            if f.endswith(".db") and os.path.isfile(os.path.join(self.data_dir, f))
        )

    def profile_core_db_files(self) -> List[str]:
        """返回 Profile 下需要解密的核心业务库（跳过 FTS 分词索引库）。"""
        cands = [
            self.profile_info_db,
            self.profile_session_db,
            self.profile_contact_db,
            self.profile_voice_db,
        ]
        return [p for p in cands if p and os.path.isfile(p)]

    def cache_mapping_dbs(self) -> List[str]:
        if not os.path.isdir(self.cache_mapping_dir):
            return []
        return sorted(
            os.path.join(self.cache_mapping_dir, f)
            for f in os.listdir(self.cache_mapping_dir)
            if f.endswith(".db") and os.path.isfile(os.path.join(self.cache_mapping_dir, f))
        )

    def media_roots(self) -> List[Tuple[str, str]]:
        """返回 [(目录绝对路径, 默认媒体类别提示), ...] 供附件索引扫描。"""
        roots: List[Tuple[str, str]] = []
        if self.profile_dir and os.path.isdir(self.profile_dir):
            caches = os.path.join(self.profile_dir, "Caches")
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
                if os.path.isdir(p):
                    roots.append((p, kind))
            p_files = os.path.join(self.profile_dir, "Files")
            if os.path.isdir(p_files):
                roots.append((p_files, "file"))
        if os.path.isdir(self.cache_dir):
            roots.append((self.cache_dir, "image"))
        if os.path.isdir(self.emotion_dir):
            roots.append((self.emotion_dir, "image"))
        dl_dir = os.path.join(self.container, "Downloads")
        if os.path.isdir(dl_dir):
            roots.append((dl_dir, "file"))
        return roots

    def has_active_wal(self) -> bool:
        for p in (self.message_db, self.session_db, self.profile_info_db, self.profile_session_db):
            if p and os.path.exists(p + "-wal") and os.path.getsize(p + "-wal") > 32:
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
        for p in (self.message_db, self.message_db + "-wal",
                  self.profile_info_db, self.profile_info_db + "-wal"):
            if p and os.path.isfile(p):
                try:
                    total += os.path.getsize(p)
                except OSError:
                    pass
        return total

    def conv_name_hints(self) -> Dict[str, str]:
        return _parse_conv_snapshot_hints(self.conv_snapshot_path)


def _bind_profiles(vids: List[str], profiles_root: str) -> Dict[str, str]:
    """返回 {vid: profile_hash} 的自动一对一映射。"""
    if not vids or not os.path.isdir(profiles_root):
        return {}
    profs = [
        p for p in sorted(os.listdir(profiles_root))
        if _HEX32_RE.match(p) and os.path.isdir(os.path.join(profiles_root, p))
    ]
    if not profs:
        return {}

    vid_to_prof: Dict[str, str] = {}
    used_profs = set()

    # 第 1 优先级：setting.json 精确包含唯一 vid
    for p in profs:
        sfile = os.path.join(profiles_root, p, "setting.json")
        if not os.path.isfile(sfile):
            continue
        try:
            raw = open(sfile, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        hits = [v for v in vids if v in raw]
        if len(hits) == 1 and hits[0] not in vid_to_prof:
            vid_to_prof[hits[0]] = p
            used_profs.add(p)

    # 第 2 优先级：单账号单 Profile 兜底，或按 conv_snapshot + mtime 最近邻绑定剩余项
    rem_vids = [v for v in vids if v not in vid_to_prof]
    rem_profs = [p for p in profs if p not in used_profs]
    if len(rem_vids) == 1 and len(rem_profs) == 1:
        vid_to_prof[rem_vids[0]] = rem_profs[0]
        return vid_to_prof

    for p in list(rem_profs):
        snap = os.path.join(profiles_root, p, "conv_snapshot")
        if not os.path.isfile(snap):
            continue
        try:
            raw_b = open(snap, "rb").read()
        except OSError:
            continue
        cands = [v for v in rem_vids if v not in vid_to_prof
                 and (_encode_varint(int(v)) in raw_b or v.encode() in raw_b)]
        if len(cands) == 1:
            vid_to_prof[cands[0]] = p
            used_profs.add(p)

    return vid_to_prof


def find_accounts(container: Optional[str] = None) -> List[WeComAccount]:
    """枚举本地所有存在消息库的企业微信身份账号。"""
    container = container or find_container()
    if not container:
        return []
    wxdata = os.path.join(container, "Library", "Application Support", "WXWork", "Data")
    profiles_root = os.path.join(container, "Documents", "Profiles")
    if not os.path.isdir(wxdata):
        return []

    vids: List[str] = []
    for name in sorted(os.listdir(wxdata)):
        if not _VID_RE.match(name):
            continue
        mdb = os.path.join(wxdata, name, "Data", "message.db")
        if os.path.isfile(mdb):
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
    if vid:
        q = vid.strip()
        for a in accounts:
            if a.vid == q or (a.profile_id and a.profile_id.upper() == q.upper()):
                return a
        matches = [a for a in accounts if a.vid.endswith(q) or (a.profile_id and a.profile_id.upper().startswith(q.upper()))]
        if len(matches) == 1:
            return matches[0]
        raise SystemExit("找不到企业微信账号=%s，可选 vid：%s" % (vid, [a.vid for a in accounts]))

    if prefer_keys:
        from . import crypto
        unlocked = [a for a in accounts if crypto.account_has_valid_key(a, prefer_keys.get(a.vid))]
        if unlocked:
            return max(unlocked, key=lambda a: (a.has_active_wal(), a.msg_storage_size(), a.latest_mtime()))

    return max(accounts, key=lambda a: (a.has_active_wal(), a.msg_storage_size(), a.latest_mtime()))
