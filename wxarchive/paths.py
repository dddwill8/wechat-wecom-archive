"""路径与账号发现。

微信 4.x for macOS 把数据放在 App 容器里，结构如下：

    ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/
    ├── app_data/{net,ilink}/kvcomm/key_<code>_*.statistic   # 媒体密钥派生用
    └── xwechat_files/<wxid>/                                # 每个账号一个目录
        ├── db_storage/{message,contact,session,...}/*.db     # SQLCipher 加密库
        ├── msg/{attach,video,file}/…                         # 图片 / 视频 / 文件
        └── cache/…                                           # 朋友圈等缓存

本模块只做「找得到」这件事，不做解密，方便单独测试。
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

_WXID_SUFFIX_RE = re.compile(r"_[0-9a-fA-F]{4}$")
_FTS_INDEX_DB_RE = re.compile(r"(?:^|_)fts(?:_\d+)?\.db\Z", re.IGNORECASE)
_ARCHIVE_CORE_DB_RE = re.compile(
    r"\A(?:message/message_\d+\.db|contact/contact\.db|session/session\.db|hardlink/hardlink\.db)\Z"
)


def is_fts_index_db(name: str) -> bool:
    """判断文件名是否为微信客户端本地 FTS 分词索引缓存库（如 *_fts.db、*_fts_0.db、fts.db）。"""
    base = os.path.basename(name or "")
    return _FTS_INDEX_DB_RE.search(base) is not None


def is_archive_core_db(rel_path: str) -> bool:
    """判断 db_storage 下的相对路径是否为个人微信归档入库实际读取的核心库。"""
    if not rel_path:
        return False
    norm = rel_path.replace("\\", "/")
    return _ARCHIVE_CORE_DB_RE.match(norm) is not None


def clean_wxid(wxid: str) -> str:
    """保守剥离末尾 4 位十六进制设备后缀（如 wxid_a_b_8a1e -> wxid_a_b、alice_1a2b -> alice）。"""
    if not wxid:
        return wxid
    stripped = _WXID_SUFFIX_RE.sub("", wxid)
    return stripped if stripped else wxid

# 4.x 容器路径（第一个是最常见的）
CONTAINER_CANDIDATES = [
    "~/Library/Containers/com.tencent.xinWeChat/Data/Documents",
    # 部分早期 4.0 版本
    "~/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat",
]

# 3.x 老版本（本工具不支持，仅用于给出明确提示）
LEGACY_CANDIDATES = [
    "~/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/2.0b4.0.9",
]

WECHAT_APP_CANDIDATES = [
    "/Applications/WeChat.app",
    "/Applications/微信.app",
    "~/Applications/WeChat.app",
]


def _expand(p: str) -> str:
    return os.path.expanduser(p)


def find_container() -> Optional[str]:
    """返回微信容器 Documents 目录。"""
    for p in CONTAINER_CANDIDATES:
        p = _expand(p)
        if os.path.isdir(os.path.join(p, "xwechat_files")):
            return p
    return None


def find_legacy_container() -> Optional[str]:
    for p in LEGACY_CANDIDATES:
        p = _expand(p)
        if os.path.isdir(p):
            return p
    return None


def find_app() -> Optional[str]:
    for p in WECHAT_APP_CANDIDATES:
        p = _expand(p)
        if os.path.isdir(p):
            return p
    return None


def find_message_shards(msg_dir: str) -> List[Tuple[int, str]]:
    """扫描 msg_dir 下匹配 ^message_(\\d+)\\.db$ 的常规文件，按分片整数序号升序返回 (shard_idx, fpath)。"""
    try:
        if os.path.islink(msg_dir) or not os.path.isdir(msg_dir):
            return []
        entries = os.listdir(msg_dir)
    except OSError:
        return []
    shards: List[Tuple[int, str]] = []
    for fname in entries:
        m = re.match(r"^message_(\d+)\.db$", fname)
        if m:
            fpath = os.path.join(msg_dir, fname)
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                shards.append((int(m.group(1)), fpath))
    shards.sort(key=lambda x: x[0])
    return shards


@dataclass
class Account:
    """一个微信账号在磁盘上的全部入口。"""

    root: str                      # .../xwechat_files/<wxid>
    container: str                 # .../Data/Documents
    wxid: str                      # 目录名，可能带 _8a1e 这类设备后缀
    db_storage: str = ""
    msg_dir: str = ""
    attach_dir: str = ""
    video_dir: str = ""
    file_dir: str = ""
    cache_dir: str = ""
    kvcomm_files: List[str] = field(default_factory=list)
    wxid_clean: str = ""           # 去掉后缀的 wxid，库里的用户名与它一致

    def __post_init__(self):
        self.db_storage = os.path.join(self.root, "db_storage")
        self.msg_dir = os.path.join(self.root, "msg")
        self.attach_dir = os.path.join(self.msg_dir, "attach")
        self.video_dir = os.path.join(self.msg_dir, "video")
        self.file_dir = os.path.join(self.msg_dir, "file")
        self.cache_dir = os.path.join(self.root, "cache")
        self.wxid_clean = clean_wxid(self.wxid)

    def is_me(self, username: str) -> bool:
        return username in (self.wxid, self.wxid_clean)

    # ---- 关键文件 ----
    def message_dbs(self) -> List[str]:
        """按分片整数序号升序返回全部主消息库 message_<k>.db。"""
        msg_dir = os.path.join(self.db_storage, "message")
        return [p for _, p in find_message_shards(msg_dir)]

    def msg_storage_size(self) -> int:
        """汇总所有现存消息库分片的字节总大小。"""
        total = 0
        for p in self.message_dbs():
            try:
                total += os.path.getsize(p)
            except OSError:
                pass
        return total

    @property
    def message_db(self) -> str:
        default = os.path.join(self.db_storage, "message", "message_0.db")
        if os.path.exists(default):
            return default
        dbs = self.message_dbs()
        return dbs[0] if dbs else default

    @property
    def contact_db(self) -> str:
        return os.path.join(self.db_storage, "contact", "contact.db")

    @property
    def session_db(self) -> str:
        return os.path.join(self.db_storage, "session", "session.db")

    def db_files(self) -> List[str]:
        try:
            if os.path.islink(self.db_storage) or not os.path.isdir(self.db_storage):
                return []
        except OSError:
            return []
        out = []
        for base, dirs, files in os.walk(self.db_storage, followlinks=False, onerror=lambda _e: None):
            dirs[:] = [
                d for d in dirs
                if not os.path.islink(os.path.join(base, d))
            ]
            for f in files:
                if f.lower().endswith(".db") and not is_fts_index_db(f):
                    p = os.path.join(base, f)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        out.append(p)
        return sorted(out)

    # ---- 目录名即 md5(会话 id) ----
    @staticmethod
    def md5(s: str) -> str:
        return hashlib.md5(s.encode("utf-8")).hexdigest()

    def chat_attach_dir(self, talker: str) -> str:
        return os.path.join(self.attach_dir, self.md5(talker))

    # ---- 媒体密钥的 code（UIN） ----
    def media_codes(self) -> List[int]:
        """从 kvcomm 统计文件名里提取全部非零候选 UIN（跳过 key_0_*）。"""
        seen, out = set(), []
        for f in self.kvcomm_files:
            m = re.search(r"key_(?:reportnow_)?(\d{1,20})_", os.path.basename(f))
            if m:
                try:
                    val = int(m.group(1))
                except ValueError:
                    continue
                if val > 0 and val not in seen:
                    seen.add(val)
                    out.append(val)
        return out

    def media_code(self) -> Optional[int]:
        codes = self.media_codes()
        return codes[0] if codes else None


def _find_kvcomm(container: str, max_depth: int = 4) -> List[str]:
    try:
        if not container or not os.path.isdir(container):
            return []
    except OSError:
        return []
    seen, out = set(), []
    for base, dirs, files in os.walk(container, followlinks=False, onerror=lambda _e: None):
        rel = os.path.relpath(base, container)
        rel_parts = [] if rel == "." else rel.split(os.sep)
        depth = len(rel_parts)
        if depth >= max_depth:
            dirs[:] = []
        else:
            kept_dirs = []
            for d in sorted(dirs):
                if d == "xwechat_files":
                    continue
                dp = os.path.join(base, d)
                try:
                    if os.path.islink(dp):
                        continue
                except OSError:
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs
        in_app_data = bool(rel_parts and rel_parts[0] == "app_data")
        in_kvcomm = bool(rel_parts and rel_parts[-1] == "kvcomm")
        if not (in_app_data or in_kvcomm):
            continue
        for f in sorted(files):
            if not f.startswith("key_"):
                continue
            if not (in_kvcomm or (in_app_data and f.endswith(".statistic"))):
                continue
            p = os.path.join(base, f)
            if p in seen:
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                seen.add(p)
                out.append(p)
    return sorted(out)


def find_accounts(container: Optional[str] = None) -> List[Account]:
    """列出所有本地登录过、且留有数据库的账号。"""
    container = container or find_container()
    if not container:
        return []
    base = os.path.join(container, "xwechat_files")
    try:
        if not os.path.isdir(base):
            return []
        names = sorted(os.listdir(base))
    except OSError:
        return []
    kvcomm = _find_kvcomm(container)
    out = []
    for name in names:
        if name == "all_users":
            continue
        root = os.path.join(base, name)
        db_storage = os.path.join(root, "db_storage")
        try:
            if os.path.islink(root) or not os.path.isdir(root):
                continue
            if os.path.islink(db_storage) or not os.path.isdir(db_storage):
                continue
        except OSError:
            continue
        out.append(Account(root=root, container=container, wxid=name, kvcomm_files=kvcomm))
    return out


def pick_account(wxid: Optional[str] = None, container: Optional[str] = None) -> Account:
    accounts = find_accounts(container)
    if not accounts:
        legacy = find_legacy_container()
        if legacy:
            raise SystemExit(
                "只找到微信 3.x 的旧数据目录（%s）。\n"
                "本项目针对 4.x 磁盘格式，请先把微信升级到 4.x 并登录一次。" % legacy
            )
        raise SystemExit(
            "没有找到微信数据目录。请确认：\n"
            "  1) 已在「设置 → 通用 → 文件管理」里开启本地文件存储；\n"
            "  2) 当前用户至少登录过一次微信。"
        )
    if wxid:
        for a in accounts:
            if a.wxid == wxid:
                return a
        clean_matches = [a for a in accounts if a.wxid_clean == wxid]
        if len(clean_matches) == 1:
            return clean_matches[0]
        if len(clean_matches) > 1:
            raise SystemExit(
                "wxid=%s 匹配到多个账号目录：%s，请指定完整目录名"
                % (wxid, [a.wxid for a in clean_matches])
            )
        raise SystemExit("找不到 wxid=%s，可选：%s" % (wxid, [a.wxid for a in accounts]))
    if len(accounts) == 1:
        return accounts[0]
    # 多个账号时选消息库总大小最大的那个
    return max(accounts, key=lambda a: a.msg_storage_size())
