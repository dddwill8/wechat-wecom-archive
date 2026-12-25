"""企业微信归一化入库构建器：解密后的双套库 + 明文附件缓存 → 标准 ``archive.db``。

直接复用 ``wxarchive.archive.SCHEMA`` 的四张核心表（``messages``、``sessions``、``media``、``contacts``）
及 ``msg_fts`` 中文 trigram 全文索引，使上层 ``viewer.py`` 与 ``export_segment_markdown`` 100% 零改动通用。

同时支持读取并互补融合：
1. ``decrypted/data/{user.db, session.db, message.db}``（5.x 跨平台主库）
2. ``decrypted/profile/Messages1/{Session.db, Info.db}``（macOS Profile 原生库，补充最新未同步帧与同事名录）
"""
from __future__ import annotations

from collections import Counter, defaultdict
import datetime
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any, Dict, List, Optional, Set, Tuple
import warnings

from .. import archive as archive_mod
from .. import media as media_mod
from ..markdown import md_inline_code, md_safe_url, md_single_line
from . import media as wecom_media
from . import parser as wecom_parser
from . import paths as wecom_paths
from . import pb as wecom_pb

_POS_INT_RE = re.compile(r"[1-9][0-9]*")
_REQUIRED_MEDIA_KINDS = ("image", "video", "file")
_MEDIA_KINDS = ("image", "video", "file", "voice", "emoji")
_PLAYABLE_AUDIO_EXTS = frozenset({".mp3", ".m4a", ".wav", ".ogg", ".aac", ".flac"})
_NON_PLAYABLE_AUDIO_EXTS = frozenset({".silk", ".amr"})
_VOICE_RECORDS_MAX_ROWS_PER_TABLE = 100_000
_FTS_SHADOW_SUFFIXES = ("_content", "_segdir", "_segments", "_docsize", "_idx", "_data", "_config", "_stat")
_VR_IGNORED_KEY_COLS = frozenset({
    "rowid", "conv_id", "conversation_id", "sender_id",
    "user_id", "room_id", "corp_id", "gid", "uid", "vid",
})
_VR_IGNORED_VALUE_COLS = frozenset({
    "rowid", "create_time", "update_time", "modify_time", "send_time",
    "msg_time", "timestamp", "time", "status", "state", "flag", "flags",
    "type", "size", "len", "length", "duration", "version", "seq",
    "conv_id", "conversation_id", "sender_id", "user_id", "room_id",
    "corp_id", "gid", "uid", "vid",
})
_VR_KEY_COLS = frozenset({
    "id", "key", "cache_key", "client_id", "cli_id",
    "name", "file_name", "filename", "url",
    "msg_id", "msgid", "local_id", "localid", "server_id", "serverid",
    "svrid", "remote_id", "voice_id", "voiceid", "file_id", "fileid",
    "md5", "file_md5", "audio_md5", "hash",
})
_VR_TEXT_COLS = frozenset({
    "text", "content", "trans_text", "transtext", "transcript",
    "translate", "asr_text", "asrtext", "voice_text", "voicetext",
    "result", "recognition", "msg_text",
    "value", "data", "info", "pb", "blob", "wording", "body",
    "record", "detail", "ext",
})
_VR_JSON_TEXT_KEYS = frozenset({
    "text", "content", "trans_text", "transtext", "transcript",
    "translate", "translate_text", "asr_text", "asrtext", "asr",
    "voice_text", "voicetext", "result", "recognition", "wording",
    "msg_text", "body", "desc", "value",
})
_VR_INFO_AUX_TOKENS = ("voice", "trans", "asr", "stt")
_VR_AUDIO_EXTS = _PLAYABLE_AUDIO_EXTS | _NON_PLAYABLE_AUDIO_EXTS
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_HEX64_FIND_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_WECOM_FILEID_FIND_RE = re.compile(r"3068[0-9a-fA-F]{16,}")
_AUDIO_FNAME_FIND_RE = re.compile(
    r"[A-Za-z0-9_.\-]{4,160}\.(?:silk|amr|mp3|m4a|wav|ogg|aac|flac)",
    re.I,
)
_ASCII_HEX_STR_RE = re.compile(r"^[0-9a-fA-F]+\Z")
_VR_MAX_KEY_LEN = 4096
_VR_MAX_VAL_BYTES = 2 * 1024 * 1024


_CORP_NAME_COL_CANDS = (
    "corp_name", "corpname", "short_name", "shortname",
    "full_name", "fullname", "company_name", "company",
    "name", "display_name", "title",
)
_CORP_INFO_BLOB_COL_CANDS = (
    "self_corp_info", "corp_info", "company_info",
    "corpinfo", "companyinfo",
)
_CORP_TABLE_MAX_ROWS = 200


def _vr_add_audio_name_keys(out: List[str], text: str) -> None:
    if not text:
        return
    base = text.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if base:
        stem, ext = os.path.splitext(base)
        if ext.lower() in _VR_AUDIO_EXTS:
            out.append(base)
            if len(stem) >= 4 and not stem.isdigit():
                out.append(stem)
    for m in _AUDIO_FNAME_FIND_RE.findall(text):
        out.append(m)
        stem = os.path.splitext(m)[0]
        if len(stem) >= 4 and not stem.isdigit():
            out.append(stem)


def _vr_extract_keys_from_str(out: List[str], s: str, *, include_exact: bool = True) -> None:
    ks = (s or "").strip()
    if not ks or ks in ("0", "-1") or len(ks) > _VR_MAX_KEY_LEN:
        return
    if include_exact:
        if wecom_parser.HEX32_RE.fullmatch(ks) or _HEX64_RE.fullmatch(ks):
            out.append(ks.lower())
        else:
            out.append(ks)
    for m in _WECOM_FILEID_FIND_RE.findall(ks):
        out.append(m)
        ml = m.lower()
        if ml != m:
            out.append(ml)
    for m in _HEX64_FIND_RE.findall(ks):
        out.append(m.lower())
    for m in wecom_parser.HEX32_FIND_RE.findall(ks):
        out.append(m.lower())
    _vr_add_audio_name_keys(out, ks)


def _vr_extract_pb_binary_keys(out: List[str], raw_b: bytes, depth: int = 0) -> None:
    if depth > 4 or not raw_b or len(raw_b) > 65536:
        return
    fmap = wecom_pb.safe_fields_map(raw_b)
    if not fmap:
        return
    for fno in sorted(fmap):
        for v in fmap[fno]:
            if not isinstance(v, (bytes, bytearray)) or not v:
                continue
            vb = bytes(v)
            if len(vb) > _VR_MAX_KEY_LEN:
                continue
            dec = wecom_pb.decode_utf8(vb, min_ratio=0.95)
            if dec is not None:
                _vr_extract_keys_from_str(out, dec, include_exact=False)
            else:
                if len(vb) in (16, 32):
                    out.append(vb.hex().lower())
                elif vb.startswith(b"\x30\x68") and 10 <= len(vb) <= 512:
                    out.append(vb.hex().lower())
                if depth < 4 and len(vb) >= 4 and wecom_pb.looks_like_pb(vb):
                    _vr_extract_pb_binary_keys(out, vb, depth + 1)


def _vr_extract_keys_from_value(
    val: Any,
    *,
    allow_int: bool = True,
    include_exact: bool = True,
) -> List[str]:
    out: List[str] = []
    if val is None or isinstance(val, bool):
        return out
    if isinstance(val, int):
        if allow_int and val > 0:
            out.append(str(val))
        return out
    if isinstance(val, memoryview):
        val = val.tobytes()
    if isinstance(val, (bytes, bytearray)):
        raw_b = bytes(val)
        if not raw_b or len(raw_b) > _VR_MAX_KEY_LEN:
            return out
        s = wecom_pb.decode_utf8(raw_b, min_ratio=0.95)
        if s is not None:
            _vr_extract_keys_from_str(out, s, include_exact=include_exact)
        else:
            if include_exact and 10 <= len(raw_b) <= 512:
                out.append(raw_b.hex().lower())
            elif len(raw_b) in (16, 32):
                out.append(raw_b.hex().lower())
            latin = raw_b.decode("latin-1", "ignore")
            _vr_extract_keys_from_str(out, latin, include_exact=False)
            if wecom_pb.looks_like_pb(raw_b):
                _vr_extract_pb_binary_keys(out, raw_b)
        return list(dict.fromkeys(out))
    if isinstance(val, str):
        _vr_extract_keys_from_str(out, val, include_exact=include_exact)
        return list(dict.fromkeys(out))
    return out


def _is_valid_vr_transcript(cand: str) -> bool:
    s = wecom_parser._clean_ctrl(cand)
    if not s:
        return False
    if wecom_parser._is_noise_string(s):
        return False
    if wecom_parser._is_media_filename(s):
        return False
    if s.isdigit():
        return False
    low = s.lower()
    if low.startswith(("http://", "https://", "file://")):
        return False
    if _WECOM_FILEID_FIND_RE.fullmatch(s):
        return False
    if re.fullmatch(r"[\W_]+\Z", s):
        return False
    if (s.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", s)) and "\n" not in s and " " not in s:
        return False
    return True


def _extract_vr_transcript_from_json(obj: Any, depth: int = 0) -> List[str]:
    if depth > 8:
        return []
    preferred: List[str] = []
    fallback: List[str] = []

    def _walk(cur: Any, d: int) -> None:
        if d > 8:
            return
        if isinstance(cur, list):
            for it in cur[:64]:
                _walk(it, d + 1)
            return
        if not isinstance(cur, dict):
            return
        for raw_k, v in cur.items():
            kl = str(raw_k or "").strip().lower()
            if isinstance(v, (dict, list)):
                _walk(v, d + 1)
            elif isinstance(v, str):
                cleaned = wecom_parser._clean_ctrl(v)
                if not _is_valid_vr_transcript(cleaned):
                    continue
                if kl in _VR_JSON_TEXT_KEYS:
                    preferred.append(cleaned)
                else:
                    fallback.append(cleaned)

    _walk(obj, depth)
    chosen = preferred if preferred else fallback
    return list(dict.fromkeys(chosen))


def _extract_vr_transcript(val: Any, _hex_unwrapped: bool = False) -> str:
    if val is None or isinstance(val, (int, float, bool)):
        return ""
    if isinstance(val, memoryview):
        raw_b = val.tobytes()
    elif isinstance(val, (bytes, bytearray)):
        raw_b = bytes(val)
    elif isinstance(val, str):
        raw_b = val.encode("utf-8", "replace")
    else:
        return ""
    if not raw_b or len(raw_b) > _VR_MAX_VAL_BYTES:
        return ""

    # 若首字节是控制字节且像 Protobuf（且非 JSON/XML 空白开头），优先按 Protobuf 提取避免把 tag/len 误当明文
    lstripped_b = raw_b.lstrip()
    if (
        raw_b[0] < 0x20
        and not lstripped_b.startswith((b"{", b"[", b"<"))
        and wecom_pb.looks_like_pb(raw_b)
    ):
        pb_lines = [wecom_parser._clean_ctrl(x) for x in wecom_parser._deep_pb_strings(raw_b)]
        valid_pb = [x for x in dict.fromkeys(pb_lines) if _is_valid_vr_transcript(x)]
        if valid_pb:
            return "\n".join(valid_pb)

    s = wecom_pb.decode_utf8(raw_b, min_ratio=0.85)
    if s is not None:
        stripped = s.strip()
        if not stripped:
            return ""
        # 1) 十六进制字符串包裹解包
        if (
            not _hex_unwrapped
            and len(stripped) >= 8
            and len(stripped) % 2 == 0
            and _ASCII_HEX_STR_RE.fullmatch(stripped)
        ):
            try:
                unwrapped = bytes.fromhex(stripped)
            except ValueError:
                unwrapped = b""
            if unwrapped:
                res = _extract_vr_transcript(unwrapped, _hex_unwrapped=True)
                if res:
                    return res
            return ""

        # 2) JSON 形态
        if (
            (stripped.startswith("{") and stripped.endswith("}"))
            or (stripped.startswith("[") and stripped.endswith("]"))
        ) and len(stripped) <= 512 * 1024:
            try:
                parsed = json.loads(stripped)
            except Exception:  # noqa: BLE001
                parsed = None
            if isinstance(parsed, (dict, list)):
                jlines = _extract_vr_transcript_from_json(parsed)
                return "\n".join(jlines) if jlines else ""

        # 3) XML 形态
        if stripped.startswith("<") and (
            wecom_parser._looks_like_xml_message(stripped, strict_for_text=False)
            or any(
                tag in stripped.lower()
                for tag in ("<voicetrans", "<translate", "<transcript", "<text", "<content", "<result")
            )
        ):
            xlines: List[str] = []
            for _tag, xval in wecom_parser._extract_xml_tags_linear(
                stripped, ("voicetrans", "translate", "transcript", "text", "content", "result")
            ):
                vc = wecom_parser._clean_ctrl(
                    html.unescape(wecom_parser._XML_TAG_STRIP_RE.sub("", wecom_parser._expand_cdata(xval)))
                )
                if _is_valid_vr_transcript(vc):
                    xlines.append(vc)
            return "\n".join(dict.fromkeys(xlines)) if xlines else ""

        # 4) 纯 UTF-8 文本
        cleaned = wecom_parser._clean_ctrl(stripped)
        if _is_valid_vr_transcript(cleaned):
            return cleaned

    # 5) 二进制内嵌 JSON 或 Protobuf 负载
    if b"{" in raw_b:
        jobj = wecom_parser._extract_embedded_json(raw_b)
        if jobj is not None:
            jlines = _extract_vr_transcript_from_json(jobj)
            if jlines:
                return "\n".join(jlines)

    if wecom_pb.looks_like_pb(raw_b) or wecom_pb.safe_fields_map(raw_b):
        pb_lines = [wecom_parser._clean_ctrl(x) for x in wecom_parser._deep_pb_strings(raw_b)]
        valid_pb = [x for x in dict.fromkeys(pb_lines) if _is_valid_vr_transcript(x)]
        if valid_pb:
            return "\n".join(valid_pb)

    return ""


def _top_media_lookup_keys(svrid: str, msgid: str) -> Tuple[str, ...]:
    keys: List[str] = []
    if svrid:
        keys.append(svrid)
    if msgid:
        keys.append(msgid)
        keys.append("msgid:%s:0" % msgid)
        keys.append("msgid:%s" % msgid)
    return tuple(dict.fromkeys(keys))


def _record_item_lookup_keys(
    base_keys: Tuple[str, ...],
    depth: int,
    msgid: str,
    meta: Any,
    idx: int,
) -> Tuple[str, ...]:
    if depth != 0 or not msgid:
        return base_keys
    raw_fidx = meta.get("file_index", idx) if isinstance(meta, dict) else idx
    fidx = raw_fidx if (isinstance(raw_fidx, int) and not isinstance(raw_fidx, bool) and raw_fidx >= 0) else idx
    bridge_key = "msgid:%s:%d" % (msgid, fidx)
    if bridge_key in base_keys:
        return base_keys
    return (*base_keys, bridge_key)


def _is_playable_audio_file(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    magic = wecom_media.detect_magic_ext(path)
    ext = os.path.splitext(path)[1].lower()
    if magic in _NON_PLAYABLE_AUDIO_EXTS or magic in wecom_media.IMAGE_EXTS or magic in wecom_media.VIDEO_EXTS:
        return False
    if magic in _PLAYABLE_AUDIO_EXTS:
        return True
    return not magic and ext in _PLAYABLE_AUDIO_EXTS


def _is_valid_video_file(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    magic = wecom_media.detect_magic_ext(path)
    ext = os.path.splitext(path)[1].lower()
    if magic in wecom_media.IMAGE_EXTS or magic in wecom_media.AUDIO_EXTS:
        return False
    if magic in wecom_media.VIDEO_EXTS:
        return True
    return not magic and ext in wecom_media.VIDEO_EXTS


def _file_md5(path: str) -> str:
    h = hashlib.md5()
    try:
        fd = wecom_media._open_regular_ro(path)
        with os.fdopen(fd, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest().lower()
    except OSError:
        return ""


def _valid_server_id(raw: Any) -> str:
    s = str(raw or "").strip()
    return s if _POS_INT_RE.fullmatch(s) else ""


def _quote_ident(ident: str) -> str:
    if not isinstance(ident, str) or not ident or "\x00" in ident:
        raise ValueError("非法 SQL 标识符: %r" % (ident,))
    return '"' + ident.replace('"', '""') + '"'


def _safe_file_size(path: str) -> int:
    if not path:
        return 0
    try:
        return int(os.path.getsize(path))
    except OSError:
        return 0


def _normalize_wecom_ts(raw_ts: Any) -> int:
    """将企业微信原始时间戳（秒/毫秒/微秒/纳秒）安全归一化为秒级整数；非法或超界返回 0。"""
    if raw_ts is None or isinstance(raw_ts, bool):
        return 0
    if isinstance(raw_ts, int):
        ts = raw_ts
    elif isinstance(raw_ts, float):
        if not math.isfinite(raw_ts):
            return 0
        ts = int(raw_ts)
    elif isinstance(raw_ts, str):
        s = raw_ts.strip()
        if not s:
            return 0
        try:
            ts = int(s)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                return 0
            if not math.isfinite(f):
                return 0
            ts = int(f)
    else:
        return 0
    if ts <= 0:
        return 0
    for _ in range(3):
        if ts > 10 ** 11:
            ts //= 1000
        else:
            break
    if ts <= 0 or ts > media_mod.MAX_VALID_TS:
        return 0
    try:
        datetime.datetime.fromtimestamp(ts)
    except (ValueError, OSError, OverflowError):
        return 0
    return ts


def _open_ro(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    con.row_factory = sqlite3.Row
    return con


def _tables(con: sqlite3.Connection) -> List[str]:
    rows = con.execute("SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()
    virtual_tables: Set[str] = set()
    for name, sql in rows:
        if isinstance(name, str) and isinstance(sql, str):
            if sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                virtual_tables.add(name)
    out: List[str] = []
    for name, sql in rows:
        if not isinstance(name, str) or not name:
            continue
        if name in virtual_tables:
            continue
        if isinstance(sql, str) and sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
            continue
        if any(
            name.startswith(vt) and name[len(vt):] in _FTS_SHADOW_SUFFIXES
            for vt in virtual_tables
        ):
            continue
        out.append(name)
    return out


def _table_sql(con: sqlite3.Connection, table: str) -> str:
    row = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return str(row[0] or "") if row else ""


def _cols(con: sqlite3.Connection, table: str) -> List[str]:
    return [r[1] for r in con.execute("PRAGMA table_info(%s)" % _quote_ident(table))]


def _pick_col(cols: List[str], candidates: Tuple[str, ...]) -> Optional[str]:
    low = {c.lower(): c for c in cols}
    for cand in candidates:
        if cand.lower() in low:
            return low[cand.lower()]
    for cand in candidates:
        cl = cand.lower()
        if len(cl) <= 3:
            continue
        for lc, orig in low.items():
            if cl not in lc:
                continue
            if cl == "content" and ("type" in lc or "extra" in lc):
                continue
            return orig
    return None


def _table_tag(tbl: str) -> str:
    clean = re.sub(r"[^\w.-]+", "_", str(tbl or "").strip().lower()).strip("_")
    return clean or "tbl"


def _uid_tag(uid: str) -> str:
    clean = re.sub(r"[^\w.-]+", "_", uid or "")
    if not clean:
        return "msg"
    if len(clean) <= 28:
        return clean
    digest = hashlib.md5((uid or "").encode("utf-8", "replace")).hexdigest()[:8]
    return "%s_%s" % (digest, clean[-20:])


def _normalize_fp_text(val: Any) -> str:
    return re.sub(r"\s+", " ", str(val or "")).strip()


def _msg_fingerprint(
    talker: str, sender: str, ts: int, kind: str,
    text: Any, quoted: Any, url: Any,
) -> Tuple[str, str, int, str, str, str, str]:
    raw_url = str(url or "").strip()
    clean_url = "" if wecom_parser._is_cdn_url(raw_url) else raw_url
    return (
        str(talker or "").strip(),
        str(sender or "").strip(),
        int(ts or 0),
        str(kind or "").strip(),
        _normalize_fp_text(text),
        _normalize_fp_text(quoted),
        clean_url,
    )


class WeComBuilder:
    def __init__(self, account, decrypted_dir: str, out_dir: str,
                 archive_db: str, max_media_mb: int = 50):
        if isinstance(max_media_mb, bool) or not isinstance(max_media_mb, int) or max_media_mb < 0:
            raise ValueError("max_media_mb 必须为 >= 0 的整数，收到：%r" % (max_media_mb,))
        self.account = account
        self.dec = os.path.expanduser(decrypted_dir)
        self.out_dir = os.path.expanduser(out_dir)
        self.media_dir = os.path.join(self.out_dir, "media")
        self.db_path = archive_mod._prepare_archive_db_path(archive_db)
        self.warnings: List[str] = []
        self._closed = True
        self.con = sqlite3.connect(self.db_path)
        self._closed = False
        try:
            self.con.executescript(archive_mod.SCHEMA)
            cols = {r[1] for r in self.con.execute("PRAGMA table_info(messages)")}
            if "extra" not in cols:
                self.con.execute("ALTER TABLE messages ADD COLUMN extra TEXT DEFAULT ''")
            self.cur = self.con.cursor()

            # user_id_str -> (priority, display_name)
            self._user_prio: Dict[str, Tuple[int, str]] = {}
            self.users: Dict[str, str] = {}
            # talker_id -> display_name
            self.conv_names: Dict[str, str] = {}
            # 数字会话 ID -> 主库归一化 talker（仅收录非本账号且 >=8 位的远端数字号段）
            self.num_to_talker: Dict[str, str] = {}
            # 仅用于 Info.db（source_tag == "prof"）的局部会话 ID/LID/RID 映射，避免污染全局 num_to_talker
            self._prof_conv_to_talker: Dict[str, str] = {}
            # 主库内容级指纹计数：只读总频次（供自愈）与可扣减预算（供 prof 阶段模糊去重）彻底分离
            self._data_fp_total: Counter = Counter()
            self._prof_dedup_budget: Counter = Counter()
            self._prof_fp_counts: Counter = Counter()
            self._prof_scanned: bool = False
            self._prof_uid_by_fp: Dict[Tuple, List[str]] = defaultdict(list)
            self._bad_svr_uid_by_fp: Dict[Tuple, List[str]] = defaultdict(list)
            self._seen_server_ids: Set[Tuple[str, str]] = set()
            self._svrid_to_uid: Dict[Tuple[str, str], str] = {}
            self._data_svr_sig_to_talker: Dict[Tuple[str, str, int], Optional[str]] = {}
            self._missing_media_uids: Set[str] = set()
            self._heal_candidate_uids: Set[str] = set()
            self._healed_uids: Set[str] = set()
            self._orphan_media_candidates: Set[str] = set()
            self._voice_transcripts: Dict[str, str] = {}
            self._run_media_miss_uids: Set[str] = set()
            self._claimed_legacy_uids: Set[str] = set()
            self._changed: bool = False
            self._existing_contacts: Optional[Dict[str, Tuple[str, str, str]]] = None
            self._pending_contacts: Dict[str, Tuple[str, str, str]] = {}

            self.media_index = wecom_media.WeComMediaIndex(account, decrypted_dir=decrypted_dir)
            self._media_dedup = archive_mod._AccountMediaDedupIndex(self.out_dir)
            self.max_media_bytes = max_media_mb * 1024 * 1024
            self.stats = {
                "new": 0, "upgraded": 0, "dup": 0,
                "media_ok": 0, "media_miss": 0, "media_skipped": 0,
            }

            # 预加载已有归档里的消息指纹，保证多次增量同步时跨库幂等
            for uid, talker, sender, ts, kind, text, quoted, url, mpath in self.con.execute(
                    "SELECT uid, talker, sender, ts, kind, text, quoted, url, media_path"
                    " FROM messages ORDER BY ts ASC, rowid ASC"):
                uid_s = str(uid or "")
                talker_s = str(talker or "").strip()
                kind_s = str(kind or "")
                url_s = str(url or "")
                fp = _msg_fingerprint(talker_s, sender, int(ts or 0), kind_s, text, quoted, url_s)
                is_bad_svr = False
                if ":svr:" in uid_s:
                    svr_part = _valid_server_id(uid_s.split(":svr:", 1)[1])
                    if svr_part:
                        svr_key = (talker_s, svr_part)
                        self._seen_server_ids.add(svr_key)
                        self._svrid_to_uid[svr_key] = uid_s
                        if not uid_s.startswith("wecom:prof:"):
                            self._record_data_svr_sig(
                                svr_part, str(sender or "").strip(), int(ts or 0), talker_s
                            )
                    else:
                        is_bad_svr = True
                if uid_s.startswith("wecom:prof:"):
                    self._prof_uid_by_fp[fp].append(uid_s)
                elif is_bad_svr:
                    self._bad_svr_uid_by_fp[fp].append(uid_s)
                else:
                    self._data_fp_total[fp] += 1
                    self._prof_dedup_budget[fp] += 1
                if kind_s in _REQUIRED_MEDIA_KINDS and not str(mpath or "").strip() and not is_bad_svr:
                    self._missing_media_uids.add(uid_s)
                if not is_bad_svr and (
                    kind_s in ("image", "video", "file", "voice", "emoji", "record")
                    or wecom_parser._is_cdn_url(url_s)
                ):
                    self._heal_candidate_uids.add(uid_s)
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> "WeComBuilder":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _warn(self, msg: str) -> None:
        self.warnings.append(msg)
        warnings.warn(msg, RuntimeWarning, stacklevel=2)

    def _load_existing_contacts(self) -> Dict[str, Tuple[str, str, str]]:
        if self._existing_contacts is None:
            self._existing_contacts = {
                u: (n or "", r or "", nk or "")
                for u, n, r, nk in self.cur.execute(
                    "SELECT username, name, remark, nick FROM contacts"
                )
            }
        return self._existing_contacts

    def _flush_contacts(self) -> bool:
        if not self._pending_contacts:
            return False
        existing = self._load_existing_contacts()
        changed = False
        for uid, row_val in self._pending_contacts.items():
            if existing.get(uid) != row_val:
                self.cur.execute(
                    "INSERT OR REPLACE INTO contacts(username, name, remark, nick) VALUES(?,?,?,?)",
                    (uid, row_val[0], row_val[1], row_val[2]),
                )
                existing[uid] = row_val
                changed = True
        self._pending_contacts.clear()
        if changed:
            self._changed = True
        return changed

    def _put_user(self, uid: str, name: str, prio: int,
                  remark: str = "", nick: str = "", *, _defer_db: bool = False) -> None:
        uid = str(uid or "").strip()
        name = str(name or "").strip()
        if not uid or not name or name.lower() == "null":
            return
        old = self._user_prio.get(uid)
        if old is None or prio >= old[0]:
            self._user_prio[uid] = (prio, name)
            self.users[uid] = name
            new_row = (name, remark or "", nick or name)
            if _defer_db:
                self._pending_contacts[uid] = new_row
            else:
                existing = self._load_existing_contacts()
                if existing.get(uid) != new_row:
                    self.cur.execute(
                        "INSERT OR REPLACE INTO contacts(username, name, remark, nick) VALUES(?,?,?,?)",
                        (uid, new_row[0], new_row[1], new_row[2]),
                    )
                    existing[uid] = new_row
                    self._changed = True

    # ---------------------------------------------------------------- 联系人与会话名
    def load_contacts(self) -> bool:
        self._pending_contacts.clear()
        # 1) Profile Messages1/Session.db -> USER(RID, name, alias)
        p_sess = os.path.join(self.dec, "profile", "Messages1", "Session.db")
        if os.path.isfile(p_sess):
            con = None
            try:
                con = _open_ro(p_sess)
                if "USER" in _tables(con):
                    ucols = _cols(con, "USER")
                    rid_c = _pick_col(ucols, ("RID", "id", "user_id"))
                    name_c = _pick_col(ucols, ("name", "nick_name"))
                    alias_c = _pick_col(ucols, ("alias",))
                    if rid_c and name_c:
                        sel_cols = [_quote_ident(rid_c), _quote_ident(name_c)]
                        if alias_c:
                            sel_cols.append(_quote_ident(alias_c))
                        for row in con.execute('SELECT %s FROM "USER"' % ", ".join(sel_cols)):
                            uid = str(row[0] or "")
                            nm = str(row[1] or "").strip()
                            al = str(row[2] or "").strip() if alias_c and len(row) > 2 else ""
                            if al:
                                self._put_user(uid, al, 2, remark=al, nick=nm, _defer_db=True)
                            if nm:
                                self._put_user(uid, nm, 1, nick=nm, _defer_db=True)
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取联系人库失败 (%s): %s" % (p_sess, exc))
            finally:
                if con is not None:
                    con.close()

        # 2) Data user.db -> user_table / wechat_contactV1 / room_robot / external_user_relation_v3
        u_db = os.path.join(self.dec, "data", "user.db")
        if os.path.isfile(u_db):
            specs = [
                ("user_table", ("id", "user_id"), (("name", 2), ("real_name", 2), ("account", 1))),
                ("wechat_contactV1", ("wxid", "id"), (("name", 2), ("nick_name", 2))),
                ("room_robot", ("robotid", "id"), (("name", 2),)),
                ("external_user_relation_v3", ("user_id", "id"),
                 (("remarks", 4), ("real_remarks", 3), ("corp_remark", 3))),
            ]
            con = None
            try:
                con = _open_ro(u_db)
                avail = set(_tables(con))
                for tbl, id_cands, col_prios in specs:
                    if tbl not in avail:
                        continue
                    tcols = _cols(con, tbl)
                    idc = _pick_col(tcols, id_cands)
                    if not idc:
                        continue
                    picked = [(_pick_col(tcols, (cname,)), pr) for cname, pr in col_prios]
                    picked = [(c, pr) for c, pr in picked if c]
                    if not picked:
                        continue
                    sel = ", ".join(_quote_ident(c) for c, _ in picked)
                    for row in con.execute("SELECT %s, %s FROM %s" % (_quote_ident(idc), sel, _quote_ident(tbl))):
                        uid = str(row[0] or "")
                        for (_c, pr), val in zip(picked, list(row)[1:]):
                            if val:
                                self._put_user(uid, str(val), pr, _defer_db=True)
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取联系人库失败 (%s): %s" % (u_db, exc))
            finally:
                if con is not None:
                    con.close()
        return self._flush_contacts()

    def _register_talker_tokens(self, talker: str) -> None:
        for tok in re.findall(r"\d{8,22}", talker):
            if tok != self.account.vid:
                self.num_to_talker.setdefault(tok, talker)

    def _record_data_svr_sig(self, svrid: str, sender_id: str, ts: int, talker: str) -> None:
        if not svrid or not talker or ts <= 0:
            return
        sig = (svrid, sender_id, ts)
        if sig not in self._data_svr_sig_to_talker:
            self._data_svr_sig_to_talker[sig] = talker
        elif self._data_svr_sig_to_talker[sig] != talker:
            self._data_svr_sig_to_talker[sig] = None

    def load_sessions(self) -> None:
        hints = self.account.conv_name_hints()

        # 1) Data session.db -> conversation_table
        s_db = os.path.join(self.dec, "data", "session.db")
        if os.path.isfile(s_db):
            con = None
            try:
                con = _open_ro(s_db)
                for tbl in _tables(con):
                    if "conversation" not in tbl.lower() or "user" in tbl.lower():
                        continue
                    tcols = _cols(con, tbl)
                    idc = _pick_col(tcols, ("id", "conversation_id", "conv_id"))
                    nmc = _pick_col(tcols, ("name", "roomname_remark", "display_name", "title"))
                    if not idc:
                        continue
                    sel = _quote_ident(idc) + ((", %s" % _quote_ident(nmc)) if nmc else "")
                    for row in con.execute("SELECT %s FROM %s" % (sel, _quote_ident(tbl))):
                        cid = str(row[0] or "").strip()
                        if not cid:
                            continue
                        raw_nm = str(row[1] or "").strip() if (nmc and len(row) > 1 and row[1]) else ""
                        self._register_talker_tokens(cid)
                        resolved = self._resolve_talker_name(cid, raw_nm, hints)
                        if resolved:
                            self.conv_names[cid] = resolved
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取会话库失败 (%s): %s" % (s_db, exc))
            finally:
                if con is not None:
                    con.close()

        # 主库非纯数字系统会话显示名索引（仅供 Profile CONVERSATION 唯一同名桥接，不写入 num_to_talker）
        main_sys_by_name: Dict[str, List[str]] = defaultdict(list)
        for tk, tnm in self.conv_names.items():
            if (
                tnm
                and tnm != tk
                and not tk.isdigit()
                and not re.search(r"\d{8,22}", tk)
                and not tk.startswith(("S:", "R:"))
            ):
                main_sys_by_name[tnm].append(tk)

        # 2) Profile Messages1/Info.db -> CONVERSATION
        p_info = os.path.join(self.dec, "profile", "Messages1", "Info.db")
        if os.path.isfile(p_info):
            con = None
            try:
                con = _open_ro(p_info)
                if "CONVERSATION" in _tables(con):
                    ccols = _cols(con, "CONVERSATION")
                    nmc = _pick_col(ccols, ("name", "title"))
                    col_by_upper = {c.upper(): c for c in ccols}
                    id_cols = [
                        col_by_upper[k]
                        for k in ("RID", "CONV_ID", "CONVID", "LID", "ID")
                        if k in col_by_upper
                    ]
                    if id_cols:
                        for row in con.execute('SELECT * FROM "CONVERSATION"'):
                            d = dict(zip(ccols, row))
                            nm = str(d.get(nmc) or "").strip() if nmc else ""
                            ids: List[str] = []
                            for ic in id_cols:
                                raw_v = d.get(ic)
                                if raw_v is None:
                                    continue
                                v = str(raw_v).strip()
                                if v and v != "0" and v not in ids:
                                    ids.append(v)
                            # 按明确优先级 RID -> CONV_ID/CONVID -> LID -> ID 桥接到主库 talker
                            canonical = next((self.num_to_talker[i] for i in ids if i in self.num_to_talker), "")
                            if not canonical:
                                canonical = next((f"Y:{i}" for i in ids if f"Y:{i}" in self.conv_names), "")
                            if not canonical and nm:
                                sys_cands = main_sys_by_name.get(nm, ())
                                if len(sys_cands) == 1:
                                    canonical = sys_cands[0]
                            if not canonical and ids:
                                canonical = ids[0]
                            if canonical:
                                for i in ids:
                                    self._prof_conv_to_talker.setdefault(i, canonical)
                                if nm and (canonical not in self.conv_names or self.conv_names[canonical] == canonical):
                                    self.conv_names[canonical] = nm
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取会话库失败 (%s): %s" % (p_info, exc))
            finally:
                if con is not None:
                    con.close()

        # 用 hints 再补一轮仍未命名的会话
        for tok, hname in hints.items():
            tk = self.num_to_talker.get(tok) or self._prof_conv_to_talker.get(tok, tok)
            if hname and (tk not in self.conv_names or self.conv_names[tk] == tk):
                self.conv_names[tk] = hname

    def _resolve_talker_name(self, cid: str, raw_name: str, hints: Dict[str, str]) -> str:
        if raw_name and raw_name.lower() != "null":
            return raw_name
        tokens = [t for t in re.split(r"[^0-9A-Za-z]+", cid) if t]
        for t in tokens:
            if t != self.account.vid and t in hints:
                return hints[t]
        for t in tokens:
            if t != self.account.vid and t in self.users:
                return self.users[t]
        return self.conv_names.get(cid, cid)

    def _display_sender(self, sender_id: str) -> str:
        if not sender_id:
            return "系统"
        if self.account.is_me(sender_id):
            return "我"
        if sender_id in self.users:
            return self.users[sender_id]
        if sender_id.isdigit() and 0 < int(sender_id) < 1_000_000:
            return "系统应用(%s)" % sender_id
        return sender_id

    # ---------------------------------------------------------------- 语音转文字库
    def _scan_voice_records_db(self, db_path: str, *, only_aux_tables: bool = False) -> None:
        if not media_mod._is_safe_regular_file(db_path, self.dec):
            return
        con = None
        try:
            uri = Path(db_path).resolve().as_uri() + "?mode=ro&immutable=1"
            con = sqlite3.connect(uri, uri=True)
            con.text_factory = bytes
            master_rows = con.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table'"
            ).fetchall()
        except (sqlite3.Error, OSError) as exc:
            self._warn("读取语音转文字库失败 (%s): %s" % (db_path, exc))
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
            return

        def _dec_meta(v: Any) -> str:
            if isinstance(v, (bytes, bytearray)):
                return bytes(v).decode("utf-8", "replace")
            return str(v) if isinstance(v, str) else ""

        try:
            virtual_tables: Set[str] = set()
            decoded_master: List[Tuple[str, str]] = []
            for raw_name, raw_sql in master_rows:
                name = _dec_meta(raw_name)
                sql = _dec_meta(raw_sql)
                decoded_master.append((name, sql))
                if name and sql and sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                    virtual_tables.add(name)

            tables: List[str] = []
            for name, sql in decoded_master:
                if not name or name.startswith("sqlite_"):
                    continue
                if name in virtual_tables:
                    continue
                if not sql or sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                    continue
                if any(
                    name.startswith(vt) and name[len(vt):] in _FTS_SHADOW_SUFFIXES
                    for vt in virtual_tables
                ):
                    continue
                if only_aux_tables:
                    nl = name.lower()
                    if "message" in nl or not any(tok in nl for tok in _VR_INFO_AUX_TOKENS):
                        continue
                tables.append(name)

            for tbl in tables:
                try:
                    cur = con.execute(
                        "SELECT * FROM %s LIMIT ?" % _quote_ident(tbl),
                        (_VOICE_RECORDS_MAX_ROWS_PER_TABLE,),
                    )
                    col_names = [
                        (d[0] or "").strip().lower() if d else ""
                        for d in (cur.description or ())
                    ]
                    key_idxs = [
                        i for i, c in enumerate(col_names)
                        if c and c not in _VR_IGNORED_KEY_COLS and (
                            c in _VR_KEY_COLS
                            or c.endswith(("_id", "msgid", "svrid", "voiceid", "fileid", "_md5", "_hash", "_key"))
                        )
                    ]
                    has_non_id_key_col = any(col_names[i] != "id" for i in key_idxs)
                    text_idxs = [
                        i for i, c in enumerate(col_names)
                        if c and i not in key_idxs and c not in _VR_IGNORED_VALUE_COLS and (
                            c in _VR_TEXT_COLS
                            or any(
                                k in c
                                for k in (
                                    "trans", "text", "content", "result", "asr", "recog",
                                    "wording", "value", "data", "info", "pb", "blob",
                                    "body", "record", "detail", "ext",
                                )
                            )
                        )
                    ]
                    if not text_idxs:
                        text_idxs = [
                            i for i, c in enumerate(col_names)
                            if i not in key_idxs
                            and c not in _VR_IGNORED_VALUE_COLS
                            and c not in _VR_IGNORED_KEY_COLS
                        ]
                    if not text_idxs:
                        continue

                    while True:
                        batch = cur.fetchmany(2000)
                        if not batch:
                            break
                        for row in batch:
                            best_text = ""
                            for ti in text_idxs:
                                cand = _extract_vr_transcript(row[ti])
                                if cand and len(cand) > len(best_text):
                                    best_text = cand
                            if not best_text:
                                continue

                            row_keys: List[str] = []
                            for ki in key_idxs:
                                allow_int = not (col_names[ki] == "id" and has_non_id_key_col)
                                row_keys.extend(
                                    _vr_extract_keys_from_value(
                                        row[ki], allow_int=allow_int, include_exact=True
                                    )
                                )
                            # 同步从值负载（如 Protobuf/JSON/二进制）中提取 32/64 位 hex、3068... fileid 与音频词干
                            for ti in text_idxs:
                                row_keys.extend(
                                    _vr_extract_keys_from_value(
                                        row[ti], allow_int=False, include_exact=False
                                    )
                                )
                            # 若仍无键，兜底扫描其余列中的 32/64 位 hex、fileid 与音频词干
                            if not row_keys:
                                for idx_c, kv in enumerate(row):
                                    if idx_c in key_idxs or idx_c in text_idxs:
                                        continue
                                    row_keys.extend(
                                        _vr_extract_keys_from_value(
                                            kv, allow_int=False, include_exact=False
                                        )
                                    )

                            for rk in dict.fromkeys(row_keys):
                                prev = self._voice_transcripts.get(rk, "")
                                if len(best_text) > len(prev):
                                    self._voice_transcripts[rk] = best_text
                except (sqlite3.Error, ValueError):
                    continue
        finally:
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass

    def load_voice_records(self) -> None:
        """只读无损扫描 voice_records.db 与 Info.db 语音辅助表，提取全格式语音转文字映射。"""
        vr_db = os.path.join(self.dec, "profile", "VOICE_RECORDS", "voice_records.db")
        self._scan_voice_records_db(vr_db, only_aux_tables=False)
        info_db = os.path.join(self.dec, "profile", "Messages1", "Info.db")
        self._scan_voice_records_db(info_db, only_aux_tables=True)

    def _apply_voice_transcript(
        self,
        info: Dict[str, Any],
        svrid: str = "",
        msgid: str = "",
        client_id: str = "",
        raw_extra: Any = None,
    ) -> None:
        if info.get("kind") != "voice" or not self._voice_transcripts:
            return
        cand_keys: List[str] = []
        if svrid:
            cand_keys.append(svrid)
        if msgid:
            cand_keys.append(msgid)
        if client_id:
            cand_keys.extend(_vr_extract_keys_from_value(client_id, allow_int=True, include_exact=True))
        for m in info.get("media_items") or ():
            if not isinstance(m, dict):
                continue
            mname = m.get("name")
            if isinstance(mname, str) and mname.strip():
                _vr_add_audio_name_keys(cand_keys, mname.strip())
                cand_keys.append(mname.strip())
            for h in m.get("hashes") or ():
                if isinstance(h, str) and h:
                    cand_keys.append(h.lower())
            for lk in m.get("lookup_keys") or ():
                if isinstance(lk, str) and lk:
                    cand_keys.extend(_vr_extract_keys_from_value(lk, allow_int=False, include_exact=True))
        if raw_extra is not None:
            items = raw_extra if isinstance(raw_extra, (list, tuple)) else (raw_extra,)
            for item in items:
                if item is None:
                    continue
                cand_keys.extend(_vr_extract_keys_from_value(item, allow_int=False, include_exact=False))
                if isinstance(item, (bytes, bytearray)):
                    rb = bytes(item)
                    if len(rb) in (16, 32):
                        cand_keys.append(rb.hex().lower())
        for k in dict.fromkeys(cand_keys):
            trans = self._voice_transcripts.get(k)
            if trans:
                info["text"] = wecom_parser._merge_voice_transcript(info.get("text") or "[语音]", trans)
                return

    # ---------------------------------------------------------------- 媒体保存
    def _is_safe_archive_media(self, rel_path: Any) -> bool:
        return archive_mod._is_safe_archive_media(rel_path, self.out_dir)

    def _resolve_media_source(
        self,
        meta: Dict[str, Any],
        ts: int,
        extra_lookup_keys: Tuple[str, ...] = (),
        forced_kind: str = "",
    ) -> str:
        req_kind = (forced_kind or meta.get("kind") or "").strip().lower()
        keys: List[str] = []
        for k in (meta.get("lookup_keys") or ()):
            if isinstance(k, str) and k.strip() and k.strip() not in keys:
                keys.append(k.strip())
        for k in extra_lookup_keys:
            if isinstance(k, str) and k.strip() and k.strip() not in keys:
                keys.append(k.strip())
        src = self.media_index.resolve(
            size=int(meta.get("size") or 0),
            hashes=meta.get("hashes") or [],
            name=meta.get("name") or "",
            ts=ts,
            kind=req_kind,
            lookup_keys=keys or None,
        )
        if not src or not os.path.isfile(src):
            return ""
        if req_kind == "video" and not _is_valid_video_file(src):
            return ""
        if req_kind == "voice" and not _is_playable_audio_file(src):
            return ""
        return src

    def _copy_resolved_media(
        self,
        uid_tag: str,
        src: str,
        meta: Dict[str, Any],
        forced_kind: str = "",
    ) -> Tuple[str, str]:
        if not src or not os.path.isfile(src):
            return "", ""
        req_kind = (forced_kind or meta.get("kind") or "").strip().lower()
        sz = _safe_file_size(src)
        if self.max_media_bytes > 0 and sz > self.max_media_bytes:
            self.stats["media_skipped"] += 1
            return "", src
        out_name = wecom_media.normalize_target_filename(src, meta.get("name") or "", uid_tag)
        out_ext = os.path.splitext(out_name)[1].lower()
        if req_kind == "video" and out_ext not in wecom_media.VIDEO_EXTS:
            return "", ""
        if req_kind == "voice" and out_ext not in _PLAYABLE_AUDIO_EXTS:
            return "", ""
        dig = archive_mod._sha256_regular_file(src)
        sha_hint = ""
        if dig is not None:
            sha_hint = dig[1]
            reused = self._media_dedup.find_existing(dig[0], dig[1], out_ext)
            if reused:
                return reused, src
        out_name = archive_mod._resolve_non_colliding_media_name(
            self.media_dir, out_name, sha256=sha_hint
        )
        try:
            dst = wecom_media.copy_media_file(src, self.media_dir, out_name)
        except (OSError, ValueError) as exc:
            self._warn("复制企业微信媒体失败 (%s -> %s): %s" % (src, out_name, exc))
            return "", ""
        rel_p = os.path.relpath(dst, self.out_dir)
        if dig is not None:
            self._media_dedup.register(rel_p, size=dig[0], sha256=dig[1])
        else:
            self._media_dedup.register(rel_p)
        return rel_p, src

    def _save_media_meta(
        self,
        uid_tag: str,
        meta: Dict[str, Any],
        ts: int,
        extra_lookup_keys: Tuple[str, ...] = (),
        forced_kind: str = "",
    ) -> Tuple[str, str]:
        src = self._resolve_media_source(meta, ts, extra_lookup_keys=extra_lookup_keys, forced_kind=forced_kind)
        if not src:
            return "", ""
        return self._copy_resolved_media(uid_tag, src, meta, forced_kind=forced_kind)

    def _is_better_image(self, cand_src: str, old_rel_path: str) -> bool:
        if not cand_src or not os.path.isfile(cand_src):
            return False
        if not old_rel_path or not self._is_safe_archive_media(old_rel_path):
            return True
        old_abs = os.path.join(self.out_dir, old_rel_path)
        cand_size = _safe_file_size(cand_src)
        old_size = _safe_file_size(old_abs)
        if cand_size <= 0:
            return False
        if cand_size == old_size and _file_md5(cand_src) == _file_md5(old_abs):
            return False
        parent_u = os.path.basename(os.path.dirname(cand_src)).upper()
        fname_u = os.path.basename(cand_src).upper()
        cand_is_hd = (
            self.media_index._path_prio.get(cand_src) == 0
            or parent_u.endswith("_HD")
            or "_HD" in fname_u
        )
        if cand_is_hd and cand_size > old_size:
            return True
        if cand_size > old_size and (cand_size >= int(old_size * 1.15) or (cand_size - old_size) >= 4096):
            return True
        return False

    def _resolve_record_tree_media(
        self,
        uid: str,
        ts: int,
        rec: Any,
        prefix: str = "",
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[int]] = None,
        extra_lookup_keys: Tuple[str, ...] = (),
        msgid: str = "",
    ) -> None:
        if depth >= max_depth or not isinstance(rec, dict):
            return
        rec_id = id(rec)
        if _seen is None:
            _seen = set()
        if rec_id in _seen:
            return
        next_seen = _seen | {rec_id}
        items = rec.get("items")
        if not isinstance(items, list):
            return
        for idx, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            if it.get("url"):
                it["url"] = wecom_parser._clean_public_url(it.get("url") or "")
            idx_key = "%s%d" % (prefix, idx)
            if it.get("kind") == "record" and it.get("record"):
                self._resolve_record_tree_media(
                    uid,
                    ts,
                    it["record"],
                    prefix="%s_" % idx_key,
                    depth=depth + 1,
                    max_depth=max_depth,
                    _seen=next_seen,
                    extra_lookup_keys=extra_lookup_keys,
                )
            meta = it.pop("media_meta", None)
            if meta:
                item_kind = str(it.get("kind") or meta.get("kind") or "")
                item_extra_keys = _record_item_lookup_keys(extra_lookup_keys, depth, msgid, meta, idx)
                rel_p, _src = self._save_media_meta(
                    "%s_r%s" % (_uid_tag(uid), idx_key),
                    meta,
                    ts,
                    extra_lookup_keys=item_extra_keys,
                    forced_kind=item_kind,
                )
                if rel_p:
                    it["media_path"] = rel_p
                    self.stats["media_ok"] += 1
                elif item_kind in _REQUIRED_MEDIA_KINDS:
                    self.stats["media_miss"] += 1

    def _merge_record_media_heal(
        self,
        uid: str,
        ts: int,
        new_rec: Any,
        old_rec: Any,
        prefix: str = "",
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[Tuple[int, int]]] = None,
        extra_lookup_keys: Tuple[str, ...] = (),
        msgid: str = "",
    ) -> None:
        """存量合并转发自愈：保留健康旧子项媒体、回填缺失媒体、升级高清图片、纠偏视频首帧污染并清洗内部 CDN URL。"""
        if depth >= max_depth or not isinstance(new_rec, dict):
            return
        old_dict = old_rec if isinstance(old_rec, dict) else {}
        pair_id = (id(new_rec), id(old_dict))
        if _seen is None:
            _seen = set()
        if pair_id in _seen:
            return
        next_seen = _seen | {pair_id}
        new_items = new_rec.get("items")
        old_items = old_dict.get("items") if isinstance(old_dict.get("items"), list) else []
        if not isinstance(new_items, list):
            return

        for idx, new_it in enumerate(new_items):
            if not isinstance(new_it, dict):
                continue
            if new_it.get("url"):
                new_it["url"] = wecom_parser._clean_public_url(new_it.get("url") or "")
            idx_key = "%s%d" % (prefix, idx)
            old_it = old_items[idx] if (idx < len(old_items) and isinstance(old_items[idx], dict)) else {}
            same_kind = bool(old_it and old_it.get("kind") == new_it.get("kind"))
            reuse_file_from_misclassified = bool(
                old_it
                and old_it.get("kind") in ("voice", "video")
                and new_it.get("kind") == "file"
            )

            if new_it.get("kind") == "record" and isinstance(new_it.get("record"), dict):
                self._merge_record_media_heal(
                    uid,
                    ts,
                    new_it["record"],
                    old_it.get("record") if same_kind else None,
                    prefix="%s_" % idx_key,
                    depth=depth + 1,
                    max_depth=max_depth,
                    _seen=next_seen,
                    extra_lookup_keys=extra_lookup_keys,
                )
                continue

            meta = new_it.pop("media_meta", None)
            item_kind = str(new_it.get("kind") or (meta.get("kind") if isinstance(meta, dict) else "") or "")
            item_extra_keys = _record_item_lookup_keys(extra_lookup_keys, depth, msgid, meta, idx)
            old_mp = (
                str(old_it.get("media_path") or "").strip()
                if (same_kind or reuse_file_from_misclassified)
                else ""
            )
            old_safe = bool(old_mp and self._is_safe_archive_media(old_mp))
            if item_kind == "video":
                old_healthy = old_safe and _is_valid_video_file(os.path.join(self.out_dir, old_mp))
            elif item_kind == "voice":
                old_healthy = old_safe and _is_playable_audio_file(os.path.join(self.out_dir, old_mp))
            else:
                old_healthy = old_safe

            if not old_healthy:
                if old_mp:
                    self._orphan_media_candidates.add(old_mp)
                if isinstance(meta, dict):
                    rel_p, _src = self._save_media_meta(
                        "%s_r%s" % (_uid_tag(uid), idx_key),
                        meta,
                        ts,
                        extra_lookup_keys=item_extra_keys,
                        forced_kind=item_kind,
                    )
                    if rel_p:
                        new_it["media_path"] = rel_p
                        self.stats["media_ok"] += 1
            else:
                if item_kind == "image" and isinstance(meta, dict):
                    cand_src = self._resolve_media_source(
                        meta, ts, extra_lookup_keys=item_extra_keys, forced_kind="image"
                    )
                    if cand_src and self._is_better_image(cand_src, old_mp):
                        rel_p, _src = self._copy_resolved_media(
                            "%s_r%s" % (_uid_tag(uid), idx_key),
                            cand_src,
                            meta,
                            forced_kind="image",
                        )
                        if rel_p:
                            if rel_p != old_mp:
                                self._orphan_media_candidates.add(old_mp)
                            new_it["media_path"] = rel_p
                            self.stats["media_ok"] += 1
                            continue
                new_it["media_path"] = old_mp

    def _merge_record_media(
        self,
        new_rec: Any,
        old_rec: Any,
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[Tuple[int, int]]] = None,
    ) -> bool:
        if depth >= max_depth or not isinstance(new_rec, dict) or not isinstance(old_rec, dict):
            return False
        pair_id = (id(new_rec), id(old_rec))
        if _seen is None:
            _seen = set()
        if pair_id in _seen:
            return False
        next_seen = _seen | {pair_id}
        new_items = new_rec.get("items")
        old_items = old_rec.get("items")
        if not isinstance(new_items, list) or not isinstance(old_items, list):
            return False
        changed = False
        for new_it, old_it in zip(new_items, old_items):
            if not isinstance(new_it, dict) or not isinstance(old_it, dict):
                continue
            if new_it.get("kind") != old_it.get("kind"):
                continue
            if new_it.get("kind") == "record":
                if self._merge_record_media(
                    new_it.get("record"),
                    old_it.get("record"),
                    depth=depth + 1,
                    max_depth=max_depth,
                    _seen=next_seen,
                ):
                    changed = True
            else:
                new_mp = str(new_it.get("media_path") or "").strip()
                old_mp = str(old_it.get("media_path") or "").strip()
                if not new_mp and old_mp and self._is_safe_archive_media(old_mp):
                    new_it["media_path"] = old_mp
                    changed = True
        return changed

    def _find_existing_uid(self, uid: str, legacy_uid: str = "") -> str:
        if self.cur.execute("SELECT 1 FROM messages WHERE uid=?", (uid,)).fetchone():
            return uid
        if legacy_uid and legacy_uid != uid and legacy_uid not in self._claimed_legacy_uids:
            if self.cur.execute("SELECT 1 FROM messages WHERE uid=?", (legacy_uid,)).fetchone():
                self._claimed_legacy_uids.add(legacy_uid)
                return legacy_uid
        return ""

    def _process_new_or_upgrade_row(
        self,
        source_tag: str,
        tbl: str,
        talker: str,
        talker_name: str,
        sender_id: str,
        ts: int,
        ctype: int,
        svrid: str,
        uid: str,
        raw_content: Any,
        raw_extra: Any,
        parsed_info: Optional[Dict[str, Any]] = None,
        parsed_fp: Optional[Tuple] = None,
        msgid: str = "",
        client_id: str = "",
    ) -> int:
        info = parsed_info if parsed_info is not None else wecom_parser.parse_message(ctype, raw_content, raw_extra)
        self._apply_voice_transcript(
            info, svrid=svrid, msgid=msgid, client_id=client_id, raw_extra=raw_extra
        )
        fp = (
            parsed_fp
            if parsed_fp is not None
            else _msg_fingerprint(
                talker, sender_id, ts, info["kind"],
                info["text"], info["quoted"], info["url"],
            )
        )

        upgrade_uid = ""
        if not svrid:
            bad_cands = self._bad_svr_uid_by_fp.get(fp)
            if bad_cands:
                upgrade_uid = bad_cands.pop(0)
        elif source_tag == "data":
            prof_cands = self._prof_uid_by_fp.get(fp)
            if prof_cands:
                upgrade_uid = prof_cands.pop(0)
            else:
                bad_cands = self._bad_svr_uid_by_fp.get(fp)
                if bad_cands:
                    upgrade_uid = bad_cands.pop(0)

        is_self = 1 if self.account.is_me(sender_id) else 0
        sname = self._display_sender(sender_id)
        record_extra_keys = tuple(k for k in (svrid, msgid) if k)
        top_extra_keys = _top_media_lookup_keys(svrid, msgid)

        is_required_media = info["kind"] in _REQUIRED_MEDIA_KINDS
        media_path, media_src = "", ""
        extra_json = ""
        if info["kind"] == "record" and info.get("record"):
            self._resolve_record_tree_media(
                uid, ts, info["record"], extra_lookup_keys=record_extra_keys, msgid=msgid
            )
            extra_json = json.dumps(info["record"], ensure_ascii=False)
        elif info.get("media_items"):
            forced_kind = "image" if info["kind"] == "emoji" else info["kind"]
            for m_item in info["media_items"]:
                mp, ms = self._save_media_meta(
                    _uid_tag(uid), m_item, ts, extra_lookup_keys=top_extra_keys, forced_kind=forced_kind
                )
                if mp:
                    media_path, media_src = mp, ms
                    break
                if ms and not media_src:
                    media_src = ms

        kept_old_media = False
        if upgrade_uid:
            old_row = self.cur.execute(
                "SELECT media_path, media_kind, extra FROM messages WHERE uid=?",
                (upgrade_uid,),
            ).fetchone()
            if old_row:
                old_mp = str(old_row[0] or "").strip()
                if not media_path and old_mp and self._is_safe_archive_media(old_mp):
                    old_abs = os.path.join(self.out_dir, old_mp)
                    ok_keep = True
                    if info["kind"] == "video" and not _is_valid_video_file(old_abs):
                        ok_keep = False
                    elif info["kind"] == "voice" and not _is_playable_audio_file(old_abs):
                        ok_keep = False
                    if ok_keep:
                        media_path = old_mp
                        kept_old_media = True
                    else:
                        self._orphan_media_candidates.add(old_mp)
                elif media_path and old_mp and old_mp != media_path:
                    self._orphan_media_candidates.add(old_mp)
                old_rec_paths: Set[str] = set()
                old_rec = None
                if old_row[2]:
                    try:
                        parsed_old = json.loads(old_row[2])
                        if isinstance(parsed_old, dict):
                            old_rec = parsed_old
                            self._collect_record_media_paths(old_rec, old_rec_paths)
                    except (TypeError, ValueError, RecursionError):
                        old_rec = None
                if info["kind"] == "record" and isinstance(info.get("record"), dict):
                    if old_rec is not None and self._merge_record_media(info["record"], old_rec):
                        extra_json = json.dumps(info["record"], ensure_ascii=False)
                    new_rec_paths: Set[str] = set()
                    self._collect_record_media_paths(info["record"], new_rec_paths)
                    for rp in old_rec_paths - new_rec_paths:
                        self._orphan_media_candidates.add(rp)
                elif old_rec_paths:
                    self._orphan_media_candidates.update(old_rec_paths)

        media_kind = info["kind"] if (media_path or is_required_media) else ""
        fts_text = (info["text"] or "") + ("\n" + info["quoted"] if info.get("quoted") else "")

        if upgrade_uid:
            msg_rowid_row = self.cur.execute(
                "SELECT rowid FROM messages WHERE uid=?", (upgrade_uid,)
            ).fetchone()
            self.cur.execute(
                "UPDATE messages SET uid=?, talker_name=?, sender_name=?, local_type=?,"
                " kind=?, text=?, url=?, quoted=?, media_path=?, media_kind=?,"
                " src_table=?, extra=? WHERE uid=?",
                (
                    uid, talker_name, sname, ctype,
                    info["kind"], info["text"], info["url"], info["quoted"],
                    media_path, media_kind, "%s:%s" % (source_tag, tbl),
                    extra_json, upgrade_uid,
                ),
            )
            if msg_rowid_row:
                self._update_fts_row(int(msg_rowid_row[0]), upgrade_uid, uid, fts_text, talker_name)
            if kept_old_media:
                old_m = self.cur.execute(
                    "SELECT src, out, size, name FROM media WHERE uid=?",
                    (upgrade_uid,),
                ).fetchone()
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (upgrade_uid, upgrade_uid))
                abs_mp = os.path.join(self.out_dir, media_path)
                m_name = (old_m[3] if old_m and old_m[3] else os.path.basename(media_path))
                m_src = (old_m[0] if old_m else "")
                m_size = (
                    old_m[2] if old_m and old_m[2]
                    else _safe_file_size(abs_mp)
                )
                self.cur.execute(
                    "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (uid, uid, info["kind"], m_name, m_src, media_path, m_size, "ok"),
                )
            else:
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (upgrade_uid, upgrade_uid))
                if is_required_media or media_path:
                    self._record_media_status(uid, info, media_path, media_src)
        else:
            self.cur.execute(
                "INSERT OR REPLACE INTO messages("
                "uid, talker, talker_name, sender, sender_name, is_self, ts, local_type,"
                "kind, text, url, quoted, media_path, media_kind, src_table, extra"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    uid, talker, talker_name, sender_id, sname, is_self, ts, ctype,
                    info["kind"], info["text"], info["url"], info["quoted"],
                    media_path, media_kind, "%s:%s" % (source_tag, tbl), extra_json,
                ),
            )
            msg_rowid = self.cur.lastrowid
            self.cur.execute(
                "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
                (msg_rowid, fts_text, talker_name, uid),
            )
            if is_required_media or media_path:
                self._record_media_status(uid, info, media_path, media_src)

        if upgrade_uid:
            self._missing_media_uids.discard(upgrade_uid)
            self._heal_candidate_uids.discard(upgrade_uid)
            self._run_media_miss_uids.discard(upgrade_uid)
        if is_required_media and not media_path:
            self._missing_media_uids.add(uid)
        if info["kind"] in ("image", "video", "file", "voice", "emoji", "record"):
            self._heal_candidate_uids.add(uid)
        if source_tag != "prof":
            self._data_fp_total[fp] += 1
            self._prof_dedup_budget[fp] += 1
        if svrid:
            svr_key = (talker, svrid)
            self._seen_server_ids.add(svr_key)
            self._svrid_to_uid[svr_key] = uid
        if upgrade_uid:
            self._changed = True
            self.stats["upgraded"] += 1
            return 0
        self._changed = True
        self.stats["new"] += 1
        return 1

    # ---------------------------------------------------------------- 消息表扫描与入库
    def _ingest_db(self, db_path: str, source_tag: str, hints: Dict[str, str]) -> int:
        if not os.path.isfile(db_path):
            return 0
        if source_tag == "prof":
            self._prof_scanned = True
        shadow_suffixes = ("_content", "_segdir", "_segments", "_docsize", "_idx", "_data", "_config", "_stat")
        added = 0
        deferred_prof_rows: List[Tuple[str, str, str, str, int, int, str, str, str, Any, Any, str, str]] = []
        con = _open_ro(db_path)
        try:
            for tbl in _tables(con):
                if tbl.startswith("sqlite_") or any(tbl.endswith(s) for s in shadow_suffixes):
                    continue
                try:
                    sql_def = _table_sql(con, tbl)
                    if sql_def.upper().lstrip().startswith("CREATE VIRTUAL"):
                        continue
                    tcols = _cols(con, tbl)
                    conv_c = _pick_col(tcols, ("conversation_id", "conv_id", "session_id", "talker_id", "chat_id"))
                    sender_c = _pick_col(tcols, ("sender_id", "from_user", "sender", "talker"))
                    time_c = _pick_col(tcols, ("send_time", "create_time", "msg_time", "timestamp"))
                    content_c = _pick_col(tcols, ("content", "msg_content", "message_content", "body"))
                    if not (conv_c and sender_c and time_c and content_c):
                        continue
                    # 排除会话表（如 CONVERSATION 虽有 time 但无独立消息序列；确保表名含 message/msg）
                    if "message" not in tbl.lower() and tbl.upper() != "MESSAGE":
                        continue

                    msgid_c = _pick_col(tcols, ("message_id", "msg_id", "msgid", "local_id", "lid", "id"))
                    svrid_c = _pick_col(tcols, ("server_id", "svrid", "remote_id", "rid"))
                    client_id_c = _pick_col(tcols, ("client_id", "cli_id"))
                    ctype_c = _pick_col(tcols, ("content_type", "msg_type", "message_type", "type"))
                    low_cols = {c.lower(): c for c in tcols}
                    extra_col_cands = (
                        "extra_content",
                        "local_extra_content",
                        "local_extra_content_translate_info",
                        "extras",
                        "extracontent",
                        "extra",
                    )
                    extra_cols: List[str] = []
                    for cand in extra_col_cands:
                        orig = low_cols.get(cand)
                        if orig and orig not in extra_cols:
                            extra_cols.append(orig)
                    if not extra_cols:
                        fb_extra = _pick_col(tcols, extra_col_cands)
                        if fb_extra:
                            extra_cols.append(fb_extra)
                    tbl_tag = _table_tag(tbl)

                    select_cols = [
                        "rowid AS _rowid",
                        "%s AS _conv" % _quote_ident(conv_c),
                        "%s AS _sender" % _quote_ident(sender_c),
                        "%s AS _ts" % _quote_ident(time_c),
                        "%s AS _content" % _quote_ident(content_c),
                        ("%s AS _msgid" % _quote_ident(msgid_c)) if msgid_c else "rowid AS _msgid",
                        ("%s AS _svrid" % _quote_ident(svrid_c)) if svrid_c else "'' AS _svrid",
                        ("%s AS _client_id" % _quote_ident(client_id_c)) if client_id_c else "'' AS _client_id",
                        ("%s AS _ctype" % _quote_ident(ctype_c)) if ctype_c else "0 AS _ctype",
                    ]
                    for idx_e, ec in enumerate(extra_cols):
                        select_cols.append("%s AS _extra_%d" % (_quote_ident(ec), idx_e))
                    query = "SELECT %s FROM %s ORDER BY %s ASC, rowid ASC" % (
                        ", ".join(select_cols), _quote_ident(tbl), _quote_ident(time_c)
                    )
                    src_cur = con.execute(query)
                except (sqlite3.Error, ValueError) as exc:
                    self._warn("扫描消息表失败 (%s / %s): %s" % (db_path, tbl, exc))
                    continue

                while True:
                    try:
                        row = src_cur.fetchone()
                    except sqlite3.Error as exc:
                        self._warn("读取消息表失败 (%s / %s): %s" % (db_path, tbl, exc))
                        break
                    if row is None:
                        break
                    raw_conv = str(row["_conv"] or "").strip()
                    if not raw_conv:
                        continue
                    sender_id = str(row["_sender"] or "").strip()
                    ts = _normalize_wecom_ts(row["_ts"])
                    if ts <= 0:
                        continue

                    try:
                        ctype = int(row["_ctype"] or 0)
                    except (TypeError, ValueError):
                        ctype = 0

                    svrid = _valid_server_id(row["_svrid"])
                    if source_tag == "prof":
                        talker = (
                            self._prof_conv_to_talker.get(raw_conv)
                            or self.num_to_talker.get(raw_conv, raw_conv)
                        )
                        if svrid and (talker, svrid) not in self._seen_server_ids:
                            main_talker = self._data_svr_sig_to_talker.get((svrid, sender_id, ts))
                            if main_talker:
                                talker = main_talker
                    else:
                        talker = self.num_to_talker.get(raw_conv, raw_conv)
                        if svrid:
                            self._record_data_svr_sig(svrid, sender_id, ts, talker)

                    self._register_talker_tokens(talker)
                    talker_name = self.conv_names.get(talker) or self._resolve_talker_name(talker, "", hints)
                    self.conv_names[talker] = talker_name
                    valid_msgid = _valid_server_id(row["_msgid"])
                    raw_cid = row["_client_id"]
                    if isinstance(raw_cid, (bytes, bytearray)):
                        client_id = bytes(raw_cid).decode("utf-8", "replace").strip()
                    else:
                        client_id = str(raw_cid or "").strip()
                    if client_id in ("0", "-1"):
                        client_id = ""
                    msgid_part = valid_msgid if valid_msgid else ("r%s" % row["_rowid"])
                    extra_vals = tuple(
                        row["_extra_%d" % idx_e]
                        for idx_e in range(len(extra_cols))
                        if row["_extra_%d" % idx_e] is not None
                        and row["_extra_%d" % idx_e] != ""
                        and row["_extra_%d" % idx_e] != b""
                    )
                    raw_extra: Any = extra_vals if extra_vals else None

                    uid = (
                        "wecom:%s:svr:%s" % (talker, svrid)
                        if svrid
                        else "wecom:%s:%s:%s:%s" % (source_tag, tbl_tag, talker, msgid_part)
                    )
                    legacy_uid = (
                        ""
                        if svrid
                        else "wecom:%s:%s:%s" % (source_tag, talker, str(row["_msgid"] or row["_rowid"]))
                    )
                    svr_key = (talker, svrid)

                    if svrid and svr_key in self._seen_server_ids:
                        target_uid = self._svrid_to_uid.get(svr_key, uid)
                        need_heal = (
                            target_uid in self._missing_media_uids
                            or target_uid in self._heal_candidate_uids
                        )
                        if source_tag == "prof" or need_heal:
                            info = wecom_parser.parse_message(ctype, row["_content"], raw_extra)
                            self._apply_voice_transcript(
                                info, svrid=svrid, msgid=valid_msgid,
                                client_id=client_id, raw_extra=raw_extra,
                            )
                            if source_tag == "prof":
                                fp = _msg_fingerprint(
                                    talker, sender_id, ts, info["kind"],
                                    info["text"], info["quoted"], info["url"],
                                )
                                self._prof_fp_counts[fp] += 1
                                if not target_uid.startswith("wecom:prof:") and self._prof_dedup_budget[fp] > 0:
                                    self._prof_dedup_budget[fp] -= 1
                            if need_heal:
                                self._heal_existing_message(target_uid, info, ts, svrid=svrid, msgid=valid_msgid)
                        self.stats["dup"] += 1
                        continue

                    existing_uid = self._find_existing_uid(uid, legacy_uid)
                    if existing_uid:
                        need_heal = (
                            existing_uid in self._missing_media_uids
                            or existing_uid in self._heal_candidate_uids
                        )
                        if source_tag == "prof" or need_heal:
                            info = wecom_parser.parse_message(ctype, row["_content"], raw_extra)
                            self._apply_voice_transcript(
                                info, svrid=svrid, msgid=valid_msgid,
                                client_id=client_id, raw_extra=raw_extra,
                            )
                            if source_tag == "prof":
                                fp = _msg_fingerprint(
                                    talker, sender_id, ts, info["kind"],
                                    info["text"], info["quoted"], info["url"],
                                )
                                self._prof_fp_counts[fp] += 1
                                if not existing_uid.startswith("wecom:prof:") and self._prof_dedup_budget[fp] > 0:
                                    self._prof_dedup_budget[fp] -= 1
                            if need_heal:
                                self._heal_existing_message(existing_uid, info, ts, svrid=svrid, msgid=valid_msgid)
                        if svrid:
                            self._seen_server_ids.add(svr_key)
                            self._svrid_to_uid.setdefault(svr_key, existing_uid)
                        self.stats["dup"] += 1
                        continue

                    if source_tag == "prof":
                        deferred_prof_rows.append((
                            tbl, talker, talker_name, sender_id, ts, ctype,
                            svrid, uid, legacy_uid, row["_content"], raw_extra, valid_msgid, client_id,
                        ))
                        continue

                    added += self._process_new_or_upgrade_row(
                        source_tag, tbl, talker, talker_name, sender_id, ts, ctype,
                        svrid, uid, row["_content"], raw_extra, msgid=valid_msgid, client_id=client_id,
                    )

            # prof 第二阶段：确定性命中已扣完主库预算后，再对剩余行按指纹预算去重并入库
            for (
                tbl, talker, talker_name, sender_id, ts, ctype,
                svrid, uid, legacy_uid, raw_content, raw_extra, valid_msgid, client_id,
            ) in deferred_prof_rows:
                svr_key = (talker, svrid)
                if svrid and svr_key in self._seen_server_ids:
                    target_uid = self._svrid_to_uid.get(svr_key, uid)
                    need_heal = (
                        target_uid in self._missing_media_uids
                        or target_uid in self._heal_candidate_uids
                    )
                    info = wecom_parser.parse_message(ctype, raw_content, raw_extra)
                    self._apply_voice_transcript(
                        info, svrid=svrid, msgid=valid_msgid,
                        client_id=client_id, raw_extra=raw_extra,
                    )
                    fp = _msg_fingerprint(
                        talker, sender_id, ts, info["kind"],
                        info["text"], info["quoted"], info["url"],
                    )
                    self._prof_fp_counts[fp] += 1
                    if need_heal:
                        self._heal_existing_message(target_uid, info, ts, svrid=svrid, msgid=valid_msgid)
                    self.stats["dup"] += 1
                    continue

                existing_uid = self._find_existing_uid(uid, legacy_uid)
                if existing_uid:
                    need_heal = (
                        existing_uid in self._missing_media_uids
                        or existing_uid in self._heal_candidate_uids
                    )
                    info = wecom_parser.parse_message(ctype, raw_content, raw_extra)
                    self._apply_voice_transcript(
                        info, svrid=svrid, msgid=valid_msgid,
                        client_id=client_id, raw_extra=raw_extra,
                    )
                    fp = _msg_fingerprint(
                        talker, sender_id, ts, info["kind"],
                        info["text"], info["quoted"], info["url"],
                    )
                    self._prof_fp_counts[fp] += 1
                    if need_heal:
                        self._heal_existing_message(existing_uid, info, ts, svrid=svrid, msgid=valid_msgid)
                    if svrid:
                        self._seen_server_ids.add(svr_key)
                        self._svrid_to_uid.setdefault(svr_key, existing_uid)
                    self.stats["dup"] += 1
                    continue

                info = wecom_parser.parse_message(ctype, raw_content, raw_extra)
                self._apply_voice_transcript(
                    info, svrid=svrid, msgid=valid_msgid,
                    client_id=client_id, raw_extra=raw_extra,
                )
                # Info.db 无 svrid 语音行携带转文字时，若主库已存在同 (talker, sender_id, ts, 'voice') 记录，原地自愈合并
                if not svrid and info["kind"] == "voice":
                    _vhdr, vtrans = wecom_parser._split_voice_text(info.get("text") or "")
                    if vtrans:
                        main_voice_rows = self.cur.execute(
                            "SELECT uid, text FROM messages"
                            " WHERE talker=? AND sender=? AND ts=? AND kind='voice'"
                            " AND uid NOT LIKE 'wecom:prof:%'"
                            " ORDER BY rowid ASC",
                            (talker, sender_id, ts),
                        ).fetchall()
                        if main_voice_rows:
                            target_v_uid = str(main_voice_rows[0][0])
                            for mv_uid, mv_text in main_voice_rows:
                                if vtrans not in str(mv_text or ""):
                                    target_v_uid = str(mv_uid)
                                    break
                            self._heal_existing_message(target_v_uid, info, ts, svrid="", msgid=valid_msgid)
                            self.stats["dup"] += 1
                            continue

                fp = _msg_fingerprint(
                    talker, sender_id, ts, info["kind"],
                    info["text"], info["quoted"], info["url"],
                )
                self._prof_fp_counts[fp] += 1
                if self._prof_dedup_budget[fp] > 0:
                    self._prof_dedup_budget[fp] -= 1
                    self.stats["dup"] += 1
                    continue

                added += self._process_new_or_upgrade_row(
                    source_tag, tbl, talker, talker_name, sender_id, ts, ctype,
                    svrid, uid, raw_content, raw_extra, parsed_info=info, parsed_fp=fp,
                    msgid=valid_msgid, client_id=client_id,
                )
        finally:
            con.close()
        return added

    def _migrate_data_fp(
        self,
        target_uid: str,
        old_talker: str,
        old_sender: str,
        old_ts: int,
        old_kind: str,
        old_text: str,
        old_quoted: str,
        old_url: str,
        new_kind: str,
        new_text: str,
    ) -> None:
        if target_uid.startswith("wecom:prof:"):
            return
        old_fp = _msg_fingerprint(
            old_talker, old_sender, old_ts, old_kind, old_text, old_quoted, old_url,
        )
        new_fp = _msg_fingerprint(
            old_talker, old_sender, old_ts, new_kind, new_text, old_quoted, old_url,
        )
        if new_fp != old_fp:
            if self._data_fp_total[old_fp] > 0:
                self._data_fp_total[old_fp] -= 1
                self._data_fp_total[new_fp] += 1
            if self._prof_dedup_budget[old_fp] > 0:
                self._prof_dedup_budget[old_fp] -= 1
                self._prof_dedup_budget[new_fp] += 1

    def _try_backfill_media(self, target_uid: str, info: Dict[str, Any], ts: int) -> None:
        self._heal_existing_message(target_uid, info, ts)

    def _heal_existing_message(
        self,
        target_uid: str,
        info: Dict[str, Any],
        ts: int,
        svrid: str = "",
        msgid: str = "",
    ) -> None:
        """存量 archive.db 四类全自动增量自愈：record 子树回填/升级、image 高清升级、video 首帧纠偏、voice/emoji 清理与转文字补全。"""
        row = self.cur.execute(
            "SELECT rowid, talker, talker_name, sender, ts, kind, text, quoted, url, media_path, media_kind, extra"
            " FROM messages WHERE uid=?",
            (target_uid,),
        ).fetchone()
        if not row:
            return
        self._healed_uids.add(target_uid)
        msg_rowid = int(row[0])
        old_talker = str(row[1] or "").strip()
        talker_name = str(row[2] or "")
        old_sender = str(row[3] or "")
        old_ts = int(row[4] or 0)
        old_kind = str(row[5] or "")
        old_text = str(row[6] or "")
        old_quoted = str(row[7] or "")
        old_url = str(row[8] or "")
        old_mp = str(row[9] or "").strip()
        old_mkind = str(row[10] or "").strip()
        old_extra = str(row[11] or "")

        kind = str(info.get("kind") or old_kind)
        record_extra_keys = tuple(k for k in (svrid, msgid) if k)
        extra_keys = _top_media_lookup_keys(svrid, msgid)

        # 0) 清洗存量顶层内部 CDN 长链
        if old_url and wecom_parser._is_cdn_url(old_url):
            self.cur.execute("UPDATE messages SET url='' WHERE uid=?", (target_uid,))
            self._changed = True

        # 1) 存量 record（合并转发）自愈
        if kind == "record" and isinstance(info.get("record"), dict):
            old_rec = None
            if old_extra:
                try:
                    parsed_old = json.loads(old_extra)
                    if isinstance(parsed_old, dict):
                        old_rec = parsed_old
                except (TypeError, ValueError, RecursionError):
                    old_rec = None
            self._merge_record_media_heal(
                target_uid, ts, info["record"], old_rec,
                extra_lookup_keys=record_extra_keys, msgid=msgid,
            )
            new_extra = json.dumps(info["record"], ensure_ascii=False)
            new_text = str(info.get("text") or old_text)
            if new_extra != old_extra or new_text != old_text:
                self.cur.execute(
                    "UPDATE messages SET text=?, extra=? WHERE uid=?",
                    (new_text, new_extra, target_uid),
                )
                self._changed = True
            if new_text != old_text:
                fts_text = new_text + ("\n" + old_quoted if old_quoted else "")
                self._update_fts_row(msg_rowid, target_uid, target_uid, fts_text, talker_name)
                self._migrate_data_fp(
                    target_uid, old_talker, old_sender, old_ts,
                    old_kind, old_text, old_quoted, old_url,
                    old_kind, new_text,
                )
            return

        # 2) 存量 image 自愈与 _HD 高清升级
        if kind == "image":
            media_items = info.get("media_items") or []
            old_safe = bool(old_mp and self._is_safe_archive_media(old_mp))
            if not old_safe:
                if old_mp:
                    self._orphan_media_candidates.add(old_mp)
                media_path, media_src = "", ""
                for m_item in media_items:
                    mp, ms = self._save_media_meta(
                        _uid_tag(target_uid), m_item, ts, extra_lookup_keys=extra_keys, forced_kind="image"
                    )
                    if mp:
                        media_path, media_src = mp, ms
                        break
                    if ms and not media_src:
                        media_src = ms
                if media_path:
                    self.cur.execute(
                        "UPDATE messages SET media_path=?, media_kind='image' WHERE uid=?",
                        (media_path, target_uid),
                    )
                    self._record_media_status(target_uid, info, media_path, media_src)
                    self._changed = True
                    self._missing_media_uids.discard(target_uid)
                    if target_uid in self._run_media_miss_uids:
                        self._run_media_miss_uids.discard(target_uid)
                        self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
                elif media_src:
                    old_m = self.cur.execute("SELECT status FROM media WHERE uid=?", (target_uid,)).fetchone()
                    if not old_m or old_m[0] != "skipped":
                        self._record_media_status(target_uid, info, "", media_src)
                        self._changed = True
                    if target_uid in self._run_media_miss_uids:
                        self._run_media_miss_uids.discard(target_uid)
                        self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
            else:
                # 已有合法图片，检测是否命中更高清原图（如 _HD 或明显更大直显原图）
                for m_item in media_items:
                    cand_src = self._resolve_media_source(
                        m_item, ts, extra_lookup_keys=extra_keys, forced_kind="image"
                    )
                    if cand_src and self._is_better_image(cand_src, old_mp):
                        new_mp, new_src = self._copy_resolved_media(
                            _uid_tag(target_uid), cand_src, m_item, forced_kind="image"
                        )
                        if new_mp:
                            if new_mp != old_mp:
                                self._orphan_media_candidates.add(old_mp)
                            self.cur.execute(
                                "UPDATE messages SET media_path=?, media_kind='image' WHERE uid=?",
                                (new_mp, target_uid),
                            )
                            self._record_media_status(target_uid, info, new_mp, new_src)
                            self._changed = True
                            self._missing_media_uids.discard(target_uid)
                            break
            return

        # 3) 存量 video 缺失回填与首帧图污染纠偏
        if kind == "video":
            old_safe = bool(old_mp and self._is_safe_archive_media(old_mp))
            old_valid_video = old_safe and _is_valid_video_file(os.path.join(self.out_dir, old_mp))
            if old_valid_video:
                return
            media_items = info.get("media_items") or []
            media_path, media_src = "", ""
            for m_item in media_items:
                mp, ms = self._save_media_meta(
                    _uid_tag(target_uid), m_item, ts, extra_lookup_keys=extra_keys, forced_kind="video"
                )
                if mp:
                    media_path, media_src = mp, ms
                    break
                if ms and not media_src:
                    media_src = ms
            if media_path:
                if old_mp and old_mp != media_path:
                    self._orphan_media_candidates.add(old_mp)
                self.cur.execute(
                    "UPDATE messages SET media_path=?, media_kind='video' WHERE uid=?",
                    (media_path, target_uid),
                )
                self._record_media_status(target_uid, info, media_path, media_src)
                self._changed = True
                self._missing_media_uids.discard(target_uid)
                if target_uid in self._run_media_miss_uids:
                    self._run_media_miss_uids.discard(target_uid)
                    self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
            elif media_src:
                if old_mp:
                    self._orphan_media_candidates.add(old_mp)
                    self.cur.execute(
                        "UPDATE messages SET media_path='', media_kind='video' WHERE uid=?",
                        (target_uid,),
                    )
                    self._changed = True
                old_m = self.cur.execute("SELECT status FROM media WHERE uid=?", (target_uid,)).fetchone()
                if not old_m or old_m[0] != "skipped":
                    self._record_media_status(target_uid, info, "", media_src)
                    self._changed = True
                if target_uid in self._run_media_miss_uids:
                    self._run_media_miss_uids.discard(target_uid)
                    self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
            elif old_mp:
                # 存量首帧图污染或坏文件：清空 media_path（保留 media_kind='video'），恢复 missing 状态
                self._orphan_media_candidates.add(old_mp)
                self.cur.execute(
                    "UPDATE messages SET media_path='', media_kind='video' WHERE uid=?",
                    (target_uid,),
                )
                self.cur.execute(
                    "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (target_uid, target_uid, "video", info.get("title") or "", "", "", 0, "missing"),
                )
                self._changed = True
                self._missing_media_uids.add(target_uid)
            return

        # 4) 存量 file 缺失回填与误判类型/文本原地纠偏
        if kind == "file":
            new_text = str(info.get("text") or old_text)
            meta_changed = (old_kind != "file") or (old_text != new_text) or (old_mkind != "file")
            old_safe = bool(old_mp and self._is_safe_archive_media(old_mp))
            if old_safe:
                if meta_changed:
                    self.cur.execute(
                        "UPDATE messages SET kind='file', text=?, media_kind='file' WHERE uid=?",
                        (new_text, target_uid),
                    )
                    if new_text != old_text:
                        fts_text = new_text + ("\n" + old_quoted if old_quoted else "")
                        self._update_fts_row(msg_rowid, target_uid, target_uid, fts_text, talker_name)
                    old_m = self.cur.execute(
                        "SELECT name, src, out, size FROM media WHERE uid=?",
                        (target_uid,),
                    ).fetchone()
                    abs_mp = os.path.join(self.out_dir, old_mp)
                    m_name = (old_m[0] if old_m and old_m[0] else os.path.basename(old_mp))
                    m_src = (old_m[1] if old_m else "")
                    m_size = (old_m[3] if old_m and old_m[3] else _safe_file_size(abs_mp))
                    self.cur.execute(
                        "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                        " VALUES(?,?,?,?,?,?,?,?)",
                        (target_uid, target_uid, "file", m_name, m_src, old_mp, m_size, "ok"),
                    )
                    self._changed = True
                    self._missing_media_uids.discard(target_uid)
                    if old_kind != "file" or new_text != old_text:
                        self._migrate_data_fp(
                            target_uid, old_talker, old_sender, old_ts,
                            old_kind, old_text, old_quoted, old_url,
                            "file", new_text,
                        )
                return

            media_items = info.get("media_items") or []
            media_path, media_src = "", ""
            for m_item in media_items:
                mp, ms = self._save_media_meta(
                    _uid_tag(target_uid), m_item, ts, extra_lookup_keys=extra_keys, forced_kind="file"
                )
                if mp:
                    media_path, media_src = mp, ms
                    break
                if ms and not media_src:
                    media_src = ms
            if media_path:
                if old_mp and old_mp != media_path:
                    self._orphan_media_candidates.add(old_mp)
                self.cur.execute(
                    "UPDATE messages SET kind='file', text=?, media_path=?, media_kind='file' WHERE uid=?",
                    (new_text, media_path, target_uid),
                )
                self._record_media_status(target_uid, info, media_path, media_src)
                self._changed = True
                self._missing_media_uids.discard(target_uid)
                if target_uid in self._run_media_miss_uids:
                    self._run_media_miss_uids.discard(target_uid)
                    self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
            elif media_src:
                if meta_changed or old_mp:
                    if old_mp:
                        self._orphan_media_candidates.add(old_mp)
                    self.cur.execute(
                        "UPDATE messages SET kind='file', text=?, media_path='', media_kind='file' WHERE uid=?",
                        (new_text, target_uid),
                    )
                    self._changed = True
                old_m = self.cur.execute("SELECT status FROM media WHERE uid=?", (target_uid,)).fetchone()
                if not old_m or old_m[0] != "skipped" or meta_changed:
                    self._record_media_status(target_uid, info, "", media_src)
                    self._changed = True
                if target_uid in self._run_media_miss_uids:
                    self._run_media_miss_uids.discard(target_uid)
                    self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
            elif meta_changed or old_mp:
                if old_mp:
                    self._orphan_media_candidates.add(old_mp)
                self.cur.execute(
                    "UPDATE messages SET kind='file', text=?, media_path='', media_kind='file' WHERE uid=?",
                    (new_text, target_uid),
                )
                self.cur.execute(
                    "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (target_uid, target_uid, "file", info.get("title") or "", "", "", 0, "missing"),
                )
                self._changed = True
                self._missing_media_uids.add(target_uid)
            if new_text != old_text:
                fts_text = new_text + ("\n" + old_quoted if old_quoted else "")
                self._update_fts_row(msg_rowid, target_uid, target_uid, fts_text, talker_name)
                self._changed = True
            if old_kind != "file" or new_text != old_text:
                self._migrate_data_fp(
                    target_uid, old_talker, old_sender, old_ts,
                    old_kind, old_text, old_quoted, old_url,
                    "file", new_text,
                )
            return

        # 5) 存量 voice 脏状态清理 + 可播音频回填 + 语音转文字增量补全
        if kind == "voice":
            old_safe = bool(old_mp and self._is_safe_archive_media(old_mp))
            old_playable = old_safe and _is_playable_audio_file(os.path.join(self.out_dir, old_mp))
            if old_mp and not old_playable:
                self._orphan_media_candidates.add(old_mp)
                self.cur.execute("UPDATE messages SET media_path='', media_kind='' WHERE uid=?", (target_uid,))
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (target_uid, target_uid))
                self._changed = True
                old_mp = ""
                old_mkind = ""
            if not old_mp:
                media_path, media_src = "", ""
                for m_item in (info.get("media_items") or ()):
                    mp, ms = self._save_media_meta(
                        _uid_tag(target_uid), m_item, ts, extra_lookup_keys=extra_keys, forced_kind="voice"
                    )
                    if mp:
                        media_path, media_src = mp, ms
                        break
                if media_path:
                    self.cur.execute(
                        "UPDATE messages SET media_path=?, media_kind='voice' WHERE uid=?",
                        (media_path, target_uid),
                    )
                    self._record_media_status(target_uid, info, media_path, media_src)
                    self._changed = True
                else:
                    if old_mkind:
                        self.cur.execute("UPDATE messages SET media_kind='' WHERE uid=?", (target_uid,))
                        self._changed = True
                    del_cur = self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (target_uid, target_uid))
                    if del_cur.rowcount > 0:
                        self._changed = True

            # 语音时长与转文字增量补全
            new_text = str(info.get("text") or "").strip()
            if new_text and new_text != "[语音]":
                merged_text = wecom_parser._merge_voice_text(old_text or "[语音]", new_text)
                if merged_text != old_text:
                    self.cur.execute("UPDATE messages SET text=? WHERE uid=?", (merged_text, target_uid))
                    fts_text = merged_text + ("\n" + old_quoted if old_quoted else "")
                    self._update_fts_row(msg_rowid, target_uid, target_uid, fts_text, talker_name)
                    self._changed = True
                    self._migrate_data_fp(
                        target_uid, old_talker, old_sender, old_ts,
                        old_kind, old_text, old_quoted, old_url,
                        old_kind, merged_text,
                    )
            return

        # 6) 存量 emoji 脏状态清理 + 缓存图片回填
        if kind == "emoji":
            old_safe = bool(old_mp and self._is_safe_archive_media(old_mp))
            if old_mp and not old_safe:
                self._orphan_media_candidates.add(old_mp)
                self.cur.execute("UPDATE messages SET media_path='', media_kind='' WHERE uid=?", (target_uid,))
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (target_uid, target_uid))
                self._changed = True
                old_mp = ""
                old_mkind = ""
            if not old_mp:
                media_path, media_src = "", ""
                for m_item in (info.get("media_items") or ()):
                    mp, ms = self._save_media_meta(
                        _uid_tag(target_uid), m_item, ts, extra_lookup_keys=extra_keys, forced_kind="image"
                    )
                    if mp:
                        media_path, media_src = mp, ms
                        break
                if media_path:
                    self.cur.execute(
                        "UPDATE messages SET media_path=?, media_kind='emoji' WHERE uid=?",
                        (media_path, target_uid),
                    )
                    self._record_media_status(target_uid, info, media_path, media_src)
                    self._changed = True
                else:
                    if old_mkind:
                        self.cur.execute("UPDATE messages SET media_kind='' WHERE uid=?", (target_uid,))
                        self._changed = True
                    del_cur = self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (target_uid, target_uid))
                    if del_cur.rowcount > 0:
                        self._changed = True
            return

    def _sanitize_orphan_record_tree(
        self,
        rec: Any,
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[int]] = None,
    ) -> bool:
        if depth >= max_depth or not isinstance(rec, dict):
            return False
        rec_id = id(rec)
        if _seen is None:
            _seen = set()
        if rec_id in _seen:
            return False
        next_seen = _seen | {rec_id}
        items = rec.get("items")
        if not isinstance(items, list):
            return False
        changed = False
        for it in items:
            if not isinstance(it, dict):
                continue
            raw_u = str(it.get("url") or "")
            if raw_u and wecom_parser._is_cdn_url(raw_u):
                it["url"] = ""
                changed = True
            ik = str(it.get("kind") or "")
            mp = str(it.get("media_path") or "").strip()
            if ik == "video" and mp:
                abs_mp = os.path.join(self.out_dir, mp)
                if not self._is_safe_archive_media(mp) or not _is_valid_video_file(abs_mp):
                    self._orphan_media_candidates.add(mp)
                    it.pop("media_path", None)
                    changed = True
            elif ik == "voice" and mp:
                abs_mp = os.path.join(self.out_dir, mp)
                if not self._is_safe_archive_media(mp) or not _is_playable_audio_file(abs_mp):
                    self._orphan_media_candidates.add(mp)
                    it.pop("media_path", None)
                    changed = True
            if ik == "record" and isinstance(it.get("record"), dict):
                if self._sanitize_orphan_record_tree(it["record"], depth + 1, max_depth=max_depth, _seen=next_seen):
                    changed = True
        return changed

    def _heal_orphan_db_states(self) -> None:
        """兜底清理存量 archive.db 中未在本次源库扫描到的脏状态（脏视频首帧、脏语音/表情、残留内部 CDN URL）。"""
        rows = self.cur.execute(
            "SELECT uid, kind, url, media_path, media_kind, extra FROM messages"
            " WHERE kind IN ('video', 'voice', 'emoji', 'record') OR (url IS NOT NULL AND url != '')"
        ).fetchall()
        for uid, kind, url, mpath, mkind, extra in rows:
            uid_s = str(uid or "")
            kind_s = str(kind or "")
            url_s = str(url or "")
            mp_s = str(mpath or "").strip()
            mk_s = str(mkind or "").strip()

            if url_s and wecom_parser._is_cdn_url(url_s):
                self.cur.execute("UPDATE messages SET url='' WHERE uid=?", (uid_s,))
                self._changed = True

            if uid_s in self._healed_uids:
                continue

            if kind_s == "video" and mp_s:
                abs_mp = os.path.join(self.out_dir, mp_s)
                if not self._is_safe_archive_media(mp_s) or not _is_valid_video_file(abs_mp):
                    self._orphan_media_candidates.add(mp_s)
                    self.cur.execute(
                        "UPDATE messages SET media_path='', media_kind='video' WHERE uid=?",
                        (uid_s,),
                    )
                    self.cur.execute(
                        "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                        " VALUES(?,?,?,?,?,?,?,?)",
                        (uid_s, uid_s, "video", "", "", "", 0, "missing"),
                    )
                    self._changed = True
            elif kind_s == "voice":
                if mp_s:
                    abs_mp = os.path.join(self.out_dir, mp_s)
                    if not self._is_safe_archive_media(mp_s) or not _is_playable_audio_file(abs_mp):
                        self._orphan_media_candidates.add(mp_s)
                        self.cur.execute("UPDATE messages SET media_path='', media_kind='' WHERE uid=?", (uid_s,))
                        self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (uid_s, uid_s))
                        self._changed = True
                else:
                    if mk_s:
                        self.cur.execute("UPDATE messages SET media_kind='' WHERE uid=?", (uid_s,))
                        self._changed = True
                    del_cur = self.cur.execute(
                        "DELETE FROM media WHERE (uid=? OR id=?) AND status!='ok'", (uid_s, uid_s)
                    )
                    if del_cur.rowcount > 0:
                        self._changed = True
            elif kind_s == "emoji" and not mp_s:
                if mk_s:
                    self.cur.execute("UPDATE messages SET media_kind='' WHERE uid=?", (uid_s,))
                    self._changed = True
                del_cur = self.cur.execute(
                    "DELETE FROM media WHERE (uid=? OR id=?) AND status!='ok'", (uid_s, uid_s)
                )
                if del_cur.rowcount > 0:
                    self._changed = True
            elif kind_s == "record" and extra:
                try:
                    rec = json.loads(extra)
                except (TypeError, ValueError, RecursionError):
                    rec = None
                if isinstance(rec, dict) and self._sanitize_orphan_record_tree(rec):
                    self.cur.execute(
                        "UPDATE messages SET extra=? WHERE uid=?",
                        (json.dumps(rec, ensure_ascii=False), uid_s),
                    )
                    self._changed = True

    def _collect_record_media_paths(
        self,
        rec: Any,
        out: Set[str],
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[int]] = None,
    ) -> None:
        if depth >= max_depth or not isinstance(rec, dict):
            return
        rec_id = id(rec)
        if _seen is None:
            _seen = set()
        if rec_id in _seen:
            return
        next_seen = _seen | {rec_id}
        items = rec.get("items")
        if not isinstance(items, list):
            return
        for it in items:
            if not isinstance(it, dict):
                continue
            mp = str(it.get("media_path") or "").strip()
            if mp:
                out.add(mp)
            if it.get("kind") == "record" and isinstance(it.get("record"), dict):
                self._collect_record_media_paths(it["record"], out, depth + 1, max_depth=max_depth, _seen=next_seen)

    def _cleanup_orphan_media(self) -> None:
        """在事务 commit() 成功后，按全表活跃引用及物理 (st_dev, st_ino) 核验清理孤儿及零引用残留。"""
        archive_mod._cleanup_orphan_and_unreferenced_media(
            self.cur, self.out_dir, self._orphan_media_candidates
        )
        self._orphan_media_candidates.clear()

    def _record_media_status(self, uid: str, info: Dict[str, Any],
                             media_path: str, media_src: str) -> None:
        if media_path:
            self.stats["media_ok"] += 1
            m_status = "ok"
            m_name = os.path.basename(media_path)
            m_out = media_path
            abs_mp = os.path.join(self.out_dir, media_path)
            m_size = _safe_file_size(abs_mp)
        elif media_src:
            m_status = "skipped"
            m_name = os.path.basename(media_src)
            m_out = ""
            m_size = _safe_file_size(media_src)
        else:
            self.stats["media_miss"] += 1
            self._run_media_miss_uids.add(uid)
            m_status = "missing"
            m_name = info.get("title") or ""
            m_out = ""
            m_size = 0
        self.cur.execute(
            "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (uid, uid, info["kind"], m_name, media_src, m_out, m_size, m_status),
        )

    def _delete_fts_row(self, msg_rowid: int, uid: str) -> None:
        row = self.cur.execute(
            "SELECT uid FROM msg_fts WHERE rowid=?", (msg_rowid,)
        ).fetchone()
        if row and row[0] == uid:
            self.cur.execute("DELETE FROM msg_fts WHERE rowid=?", (msg_rowid,))
        else:
            self.cur.execute("DELETE FROM msg_fts WHERE uid=?", (uid,))

    def _update_fts_row(self, msg_rowid: int, old_uid: str, new_uid: str,
                        fts_text: str, talker_name: str) -> None:
        row = self.cur.execute(
            "SELECT uid FROM msg_fts WHERE rowid=?", (msg_rowid,)
        ).fetchone()
        if row:
            self.cur.execute("DELETE FROM msg_fts WHERE rowid=?", (msg_rowid,))
        if not row or row[0] != old_uid:
            self.cur.execute("DELETE FROM msg_fts WHERE uid=?", (old_uid,))
            if new_uid != old_uid:
                self.cur.execute("DELETE FROM msg_fts WHERE uid=?", (new_uid,))
        self.cur.execute(
            "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
            (msg_rowid, fts_text, talker_name, new_uid),
        )

    def _heal_legacy_prof_duplicates(self) -> None:
        """清理存量 archive.db 中已被正式 svr 记录覆盖的孤立 wecom:prof:* 重复行。"""
        if not self._prof_scanned:
            return
        prof_rows = self.cur.execute(
            "SELECT rowid, uid, talker, sender, ts, kind, text, quoted, url, media_path, media_kind, extra"
            " FROM messages WHERE uid LIKE 'wecom:prof:%' ORDER BY ts ASC, rowid ASC"
        ).fetchall()
        if not prof_rows:
            return

        svr_by_fp: Dict[Tuple, List[Tuple[str, str, str, str]]] = defaultdict(list)
        for s_uid, talker, sender, ts, kind, text, quoted, url, s_mpath, s_mkind, s_extra in self.cur.execute(
            "SELECT uid, talker, sender, ts, kind, text, quoted, url, media_path, media_kind, extra"
            " FROM messages WHERE uid LIKE 'wecom:%:svr:%' ORDER BY ts ASC, rowid ASC"
        ):
            s_uid_s = str(s_uid or "")
            if ":svr:" not in s_uid_s or not _valid_server_id(s_uid_s.split(":svr:", 1)[1]):
                continue
            fp = _msg_fingerprint(talker, sender, int(ts or 0), kind, text, quoted, url)
            svr_by_fp[fp].append((s_uid_s, str(s_mpath or ""), str(s_mkind or ""), str(s_extra or "")))

        prof_by_fp: Dict[Tuple, List[Tuple]] = defaultdict(list)
        for row in prof_rows:
            fp = _msg_fingerprint(row[2], row[3], int(row[4] or 0), row[5], row[6], row[7], row[8])
            prof_by_fp[fp].append(row)

        for fp, p_list in prof_by_fp.items():
            matches = svr_by_fp.get(fp)
            if not matches:
                continue
            expected_prof = max(0, self._prof_fp_counts[fp] - self._data_fp_total[fp])
            excess = len(p_list) - expected_prof
            if excess <= 0:
                continue
            for p_rowid, p_uid, talker, sender, ts, kind, text, quoted, url, p_mpath, p_mkind, p_extra in p_list[:excess]:
                if not matches:
                    break
                s_uid, s_mpath, s_mkind, s_extra = matches.pop(0)
                if not s_mpath and p_mpath and self._is_safe_archive_media(p_mpath):
                    new_mkind = s_mkind or p_mkind or kind
                    self.cur.execute(
                        "UPDATE messages SET media_path=?, media_kind=? WHERE uid=?",
                        (p_mpath, new_mkind, s_uid),
                    )
                    old_m = self.cur.execute(
                        "SELECT name, src, out, size FROM media WHERE uid=?", (p_uid,)
                    ).fetchone()
                    abs_mp = os.path.join(self.out_dir, p_mpath)
                    m_name = old_m[0] if old_m and old_m[0] else os.path.basename(p_mpath)
                    m_src = old_m[1] if old_m else ""
                    m_size = (
                        old_m[3] if old_m and old_m[3]
                        else _safe_file_size(abs_mp)
                    )
                    self.cur.execute(
                        "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                        " VALUES(?,?,?,?,?,?,?,?)",
                        (s_uid, s_uid, kind, m_name, m_src, p_mpath, m_size, "ok"),
                    )
                elif p_mpath and p_mpath != s_mpath:
                    self._orphan_media_candidates.add(p_mpath)
                p_rec_paths: Set[str] = set()
                p_rec = None
                if p_extra:
                    try:
                        parsed_p = json.loads(p_extra)
                        if isinstance(parsed_p, dict):
                            p_rec = parsed_p
                            self._collect_record_media_paths(p_rec, p_rec_paths)
                    except (TypeError, ValueError, RecursionError):
                        p_rec = None
                if kind == "record" and p_rec is not None and s_extra:
                    try:
                        s_rec = json.loads(s_extra)
                    except (TypeError, ValueError, RecursionError):
                        s_rec = None
                    if isinstance(s_rec, dict):
                        if self._merge_record_media(s_rec, p_rec):
                            self.cur.execute(
                                "UPDATE messages SET extra=? WHERE uid=?",
                                (json.dumps(s_rec, ensure_ascii=False), s_uid),
                            )
                        s_rec_paths: Set[str] = set()
                        self._collect_record_media_paths(s_rec, s_rec_paths)
                        for rp in p_rec_paths - s_rec_paths:
                            self._orphan_media_candidates.add(rp)
                    elif p_rec_paths:
                        self._orphan_media_candidates.update(p_rec_paths)
                elif p_rec_paths:
                    self._orphan_media_candidates.update(p_rec_paths)
                self.cur.execute("DELETE FROM messages WHERE rowid=?", (int(p_rowid),))
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (p_uid, p_uid))
                self._delete_fts_row(int(p_rowid), str(p_uid))
                self._changed = True

    def _sync_talker_names(self) -> bool:
        """会话名更新或回填时，同步刷新 messages 与 msg_fts 中的 talker_name。"""
        changed = False
        for tk, nm in self.conv_names.items():
            if not nm or nm == tk:
                continue
            rows = self.cur.execute(
                "SELECT rowid, uid, text, quoted FROM messages"
                " WHERE talker=? AND (talker_name IS NULL OR talker_name != ?)",
                (tk, nm),
            ).fetchall()
            if not rows:
                continue
            for msg_rowid, uid, mtext, mquoted in rows:
                fts_text = (mtext or "") + ("\n" + mquoted if mquoted else "")
                self._update_fts_row(int(msg_rowid), str(uid), str(uid), fts_text, nm)
            self.cur.execute(
                "UPDATE messages SET talker_name=?"
                " WHERE talker=? AND (talker_name IS NULL OR talker_name != ?)",
                (nm, tk, nm),
            )
            changed = True
        if changed:
            self._changed = True
        return changed

    def _rebuild_sessions(self) -> bool:
        latest_names: Dict[str, str] = {}
        for tk, tname in self.cur.execute(
            "SELECT talker, talker_name FROM messages"
            " WHERE talker_name IS NOT NULL AND talker_name != '' AND talker_name != talker"
            " ORDER BY ts DESC, rowid DESC"
        ):
            if tk not in latest_names:
                latest_names[tk] = tname

        agg = self.cur.execute(
            "SELECT talker, COUNT(*),"
            " COALESCE(MIN(CASE WHEN ts > 0 THEN ts END), 0),"
            " COALESCE(MAX(CASE WHEN ts > 0 THEN ts END), 0)"
            " FROM messages GROUP BY talker"
        ).fetchall()
        existing_sessions = {
            tk: (name or "", int(cnt or 0), int(first_ts or 0), int(last_ts or 0))
            for tk, name, cnt, first_ts, last_ts in self.cur.execute(
                "SELECT talker, name, msg_count, first_ts, last_ts FROM sessions"
            )
        }
        new_sessions: Dict[str, Tuple[str, int, int, int]] = {}
        for tk, cnt, first_ts, last_ts in agg:
            conv_nm = self.conv_names.get(tk, "")
            sname = conv_nm if (conv_nm and conv_nm != tk) else (latest_names.get(tk) or tk)
            new_sessions[tk] = (sname, int(cnt or 0), int(first_ts or 0), int(last_ts or 0))
        if new_sessions == existing_sessions:
            return False
        for removed_tk in existing_sessions.keys() - new_sessions.keys():
            self.cur.execute("DELETE FROM sessions WHERE talker=?", (removed_tk,))
        for tk, row_val in new_sessions.items():
            if existing_sessions.get(tk) != row_val:
                self.cur.execute(
                    "INSERT OR REPLACE INTO sessions(talker, name, msg_count, first_ts, last_ts)"
                    " VALUES(?,?,?,?,?)",
                    (tk, row_val[0], row_val[1], row_val[2], row_val[3]),
                )
        self._changed = True
        return True

    def _set_meta_if_changed(self, key: str, value: str) -> bool:
        row = self.cur.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        if row is not None and row[0] == value:
            return False
        self.cur.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (key, value))
        self._changed = True
        return True

    @staticmethod
    def _decode_corp_info_cell(val: Any) -> Tuple[str, Dict[int, List[Any]]]:
        if isinstance(val, (bytes, bytearray)):
            raw = bytes(val)
            if raw:
                fmap = wecom_paths._parse_pb_prefix_fields(raw)
                name = wecom_paths._extract_corp_name_from_fmap(fmap)
                if name:
                    return name, fmap
                raw_b64_pb = wecom_paths._decode_corp_info_b64_to_pb(raw.strip(), truncated=False)
                if raw_b64_pb:
                    fmap2 = wecom_paths._parse_pb_prefix_fields(raw_b64_pb)
                    name2 = wecom_paths._extract_corp_name_from_fmap(fmap2)
                    if name2:
                        return name2, fmap2
        elif isinstance(val, str):
            s = val.strip()
            if s:
                try:
                    raw_b64_pb = wecom_paths._decode_corp_info_b64_to_pb(s.encode("ascii"), truncated=False)
                except UnicodeEncodeError:
                    raw_b64_pb = b""
                if raw_b64_pb:
                    fmap2 = wecom_paths._parse_pb_prefix_fields(raw_b64_pb)
                    name2 = wecom_paths._extract_corp_name_from_fmap(fmap2)
                    if name2:
                        return name2, fmap2
        return "", {}

    @staticmethod
    def _row_matches_account(row: Tuple[Any, ...], fmap: Dict[int, List[Any]], vid: str) -> bool:
        vid_s = str(vid or "").strip()
        if not vid_s:
            return False
        vid_int = int(vid_s) if vid_s.isdigit() else None
        vid_bytes_re = (
            re.compile(rb"(?<!\d)" + re.escape(vid_s.encode("ascii")) + rb"(?!\d)")
            if vid_s.isascii()
            else None
        )
        for val in row:
            if val is None or isinstance(val, bool):
                continue
            if isinstance(val, int):
                if vid_int is not None and val == vid_int:
                    return True
            elif isinstance(val, str):
                if val.strip() == vid_s:
                    return True
            elif isinstance(val, (bytes, bytearray)):
                if vid_bytes_re is not None and vid_bytes_re.search(bytes(val)) is not None:
                    return True
        if fmap:
            for vals in fmap.values():
                for v in vals:
                    if isinstance(v, int) and not isinstance(v, bool) and vid_int is not None and v == vid_int:
                        return True
                    if isinstance(v, (bytes, bytearray)):
                        if vid_bytes_re is not None and vid_bytes_re.search(bytes(v)) is not None:
                            return True
        return False

    @staticmethod
    def _clean_corp_text_cell(val: Any) -> str:
        if val is None or isinstance(val, (int, float, bool)):
            return ""
        raw_bytes = val.encode("utf-8", "replace") if isinstance(val, str) else bytes(val)
        cleaned = wecom_paths._clean_corp_name_candidate(raw_bytes, strict_non_noise=True)
        if (
            cleaned
            and cleaned.lower() not in ("null", "none")
            and not wecom_parser._is_noise_string(cleaned)
        ):
            return cleaned
        return ""

    def _list_safe_regular_tables(self, db_path: str) -> Tuple[Optional[sqlite3.Connection], List[str]]:
        if not media_mod._is_safe_regular_file(db_path, self.dec):
            return None, []
        con = None
        try:
            uri = Path(db_path).resolve().as_uri() + "?mode=ro&immutable=1"
            con = sqlite3.connect(uri, uri=True)
            con.text_factory = lambda b: b.decode("utf-8", "replace")
            master_rows = con.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table'"
            ).fetchall()
        except (sqlite3.Error, OSError):
            if con is not None:
                try:
                    con.close()
                except sqlite3.Error:
                    pass
            return None, []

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
        return con, tables

    def _scan_company_db_corp_name(self, db_path: str) -> str:
        con, tables = self._list_safe_regular_tables(db_path)
        if con is None:
            return ""
        vid = str(getattr(self.account, "vid", "") or "").strip()
        try:
            self_tables: List[str] = []
            other_tables: List[str] = []
            for name in tables:
                nl = name.lower()
                if "self_corp" in nl or "self_company" in nl:
                    self_tables.append(name)
                elif ("corp" in nl or "company" in nl) and "external" not in nl:
                    other_tables.append(name)

            for tbl in self_tables + other_tables:
                try:
                    tcols = _cols(con, tbl)
                except (sqlite3.Error, ValueError):
                    continue
                low_map = {c.lower(): c for c in tcols}
                col_idx = {c: i for i, c in enumerate(tcols)}

                blob_cols: List[str] = []
                for cand_col in _CORP_INFO_BLOB_COL_CANDS:
                    orig = low_map.get(cand_col)
                    if orig and orig not in blob_cols:
                        blob_cols.append(orig)
                for c in tcols:
                    cl = c.lower()
                    if c not in blob_cols and (cl.endswith("corp_info") or cl.endswith("company_info")):
                        blob_cols.append(c)

                text_cols: List[str] = []
                for cand_col in _CORP_NAME_COL_CANDS:
                    orig = low_map.get(cand_col)
                    if orig and orig not in blob_cols and orig not in text_cols:
                        text_cols.append(orig)
                for c in tcols:
                    cl = c.lower()
                    if c in blob_cols or c in text_cols:
                        continue
                    if "name" in cl and not any(bad in cl for bad in ("id", "url", "logo", "icon", "avatar", "path", "file")):
                        text_cols.append(c)

                if not blob_cols and not text_cols:
                    continue

                try:
                    rows = con.execute(
                        "SELECT * FROM %s LIMIT ?" % _quote_ident(tbl),
                        (_CORP_TABLE_MAX_ROWS,),
                    ).fetchall()
                except (sqlite3.Error, ValueError):
                    continue
                if not rows:
                    continue

                candidates: List[str] = []
                for row in rows:
                    cand = ""
                    matched_fmap: Dict[int, List[Any]] = {}
                    for bc in blob_cols:
                        idx = col_idx[bc]
                        if idx < len(row):
                            cand, matched_fmap = self._decode_corp_info_cell(row[idx])
                            if cand:
                                break
                    if not cand:
                        for tc in text_cols:
                            idx = col_idx[tc]
                            if idx < len(row):
                                cand = self._clean_corp_text_cell(row[idx])
                                if cand:
                                    break
                    if not cand:
                        continue
                    if self._row_matches_account(row, matched_fmap, vid):
                        return cand
                    candidates.append(cand)

                if len(rows) == 1 and len(candidates) == 1:
                    return candidates[0]
                if candidates and len(set(candidates)) == 1:
                    return candidates[0]
        finally:
            try:
                con.close()
            except sqlite3.Error:
                pass
        return ""

    def _scan_user_db_corp_name(self, db_path: str) -> str:
        con, tables = self._list_safe_regular_tables(db_path)
        if con is None:
            return ""
        try:
            corp_tables = [name for name in tables if "corp" in name.lower()]
            for tbl in corp_tables:
                try:
                    tcols = _cols(con, tbl)
                except (sqlite3.Error, ValueError):
                    continue
                low_map = {c.lower(): c for c in tcols}
                picked_cols: List[str] = []
                for cand_col in _CORP_NAME_COL_CANDS:
                    orig = low_map.get(cand_col)
                    if orig and orig not in picked_cols:
                        picked_cols.append(orig)
                for c in tcols:
                    cl = c.lower()
                    if c in picked_cols:
                        continue
                    if "name" in cl and not any(bad in cl for bad in ("id", "url", "logo", "icon", "avatar", "path", "file")):
                        picked_cols.append(c)
                if not picked_cols:
                    continue
                sel = ", ".join(_quote_ident(c) for c in picked_cols)
                try:
                    rows = con.execute(
                        "SELECT %s FROM %s LIMIT ?" % (sel, _quote_ident(tbl)),
                        (_CORP_TABLE_MAX_ROWS,),
                    ).fetchall()
                except (sqlite3.Error, ValueError):
                    continue
                for row in rows:
                    for val in row:
                        cleaned = self._clean_corp_text_cell(val)
                        if cleaned:
                            return cleaned
        finally:
            try:
                con.close()
            except sqlite3.Error:
                pass
        return ""

    def _resolve_corp_name(self) -> str:
        """优先从 account.corp_name() 获取企业名称，缺失时依次只读扫描 decrypted/data/company.db 与 user.db 兜底。"""
        corp_fn = getattr(self.account, "corp_name", None)
        if callable(corp_fn):
            try:
                cand = str(corp_fn() or "").strip()
            except Exception:  # noqa: BLE001
                cand = ""
            if cand:
                return cand

        c_db = os.path.join(self.dec, "data", "company.db")
        cand = self._scan_company_db_corp_name(c_db)
        if cand:
            return cand

        u_db = os.path.join(self.dec, "data", "user.db")
        return self._scan_user_db_corp_name(u_db)

    def run(self) -> Dict[str, Any]:
        data_msg = os.path.join(self.dec, "data", "message.db")
        prof_msg = os.path.join(self.dec, "profile", "Messages1", "Info.db")
        if not os.path.isfile(data_msg) and not os.path.isfile(prof_msg):
            raise SystemExit("找不到解密后的企业微信消息库（%s 或 %s）" % (data_msg, prof_msg))

        self._changed = False
        self._existing_contacts = None
        self._pending_contacts.clear()
        try:
            self.load_contacts()
            self.load_sessions()
            self.load_voice_records()
            if archive_mod.ensure_fts_aligned(self.cur):
                self._changed = True
            self._media_dedup.reset_and_preload(archive_mod._collect_db_referenced_media(self.cur))
            hints = self.account.conv_name_hints()

            # 先入主库 data/message.db，再用 profile/Messages1/Info.db 补齐最新未落主库的消息
            self._ingest_db(data_msg, "data", hints)
            self._ingest_db(prof_msg, "prof", hints)

            self._heal_legacy_prof_duplicates()
            self._heal_orphan_db_states()
            before_dedup = self.con.total_changes
            dedup_retired = archive_mod._dedup_archive_db_media(
                self.cur, self.out_dir, self._media_dedup
            )
            if dedup_retired or self.con.total_changes != before_dedup:
                self._changed = True
            for dup_rel, _dup_key in dedup_retired:
                self._orphan_media_candidates.add(dup_rel)
            self._sync_talker_names()
            self._rebuild_sessions()
            self._set_meta_if_changed("platform", "wecom")
            self._set_meta_if_changed("wxid", self.account.vid)
            self._set_meta_if_changed("profile_id", self.account.profile_id)
            corp_name = self._resolve_corp_name()
            if corp_name:
                self._set_meta_if_changed("corp_name", corp_name)
            if not self._changed:
                built_row = self.cur.execute("SELECT v FROM meta WHERE k='built_at'").fetchone()
                if built_row is None or not built_row[0]:
                    self._changed = True
            if self._changed:
                self.cur.execute(
                    "INSERT OR REPLACE INTO meta(k, v) VALUES('built_at', ?)",
                    (datetime.datetime.now().isoformat(timespec="seconds"),),
                )
                self.con.commit()
            elif self.con.in_transaction:
                self.con.rollback()
            self._cleanup_orphan_media()
            self.stats["changed"] = self._changed
            return self.stats
        except BaseException:
            self.con.rollback()
            self._orphan_media_candidates.clear()
            raise

    def export_jsonl(self, path: str, limit: int = 0) -> int:
        return archive_mod.Builder.export_jsonl(self, path, limit=limit)  # type: ignore[arg-type]

    def export_markdown(self, path: str) -> int:
        sessions = list(self.con.execute(
            "SELECT talker, name, msg_count, first_ts, last_ts FROM sessions ORDER BY last_ts DESC"
        ))
        with archive_mod.atomic_write_file(path, mode=0o600) as f:
            f.write("# 企业微信聊天归档（账号 %s）\n\n" % self.account.vid)
            f.write("导出时间：%s\n\n" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
            for talker, name, cnt, first, last in sessions:
                f.write("\n## %s（%d 条）\n\n" % (md_single_line(name or talker), cnt))
                f.write("时间范围：%s ~ %s\n\n" % (
                    archive_mod._safe_fmt_ts(first, "%Y-%m-%d", fallback="未知"),
                    archive_mod._safe_fmt_ts(last, "%Y-%m-%d", fallback="未知"),
                ))
                prev_day = None
                for ts, sender, is_self, _kind, text, url, quoted, mpath in self.con.execute(
                        "SELECT ts, sender_name, is_self, kind, text, url, quoted, media_path"
                        " FROM messages WHERE talker=? ORDER BY ts", (talker,)):
                    day = archive_mod._safe_fmt_ts(ts, "%Y-%m-%d", fallback="未知")
                    if day != prev_day:
                        f.write("\n### %s\n\n" % day)
                        prev_day = day
                    when = archive_mod._safe_fmt_ts(ts, "%H:%M", fallback="未知")
                    who = md_single_line("我" if is_self else (sender or "对方"))
                    text_safe = md_single_line(text)
                    line = "- `%s` **%s**：%s" % (when, who, text_safe)
                    if quoted:
                        line += "（引用：%s）" % md_single_line(quoted)
                    safe_url = md_safe_url(url)
                    if safe_url and safe_url not in text_safe:
                        line += " <%s>" % safe_url
                    if mpath and archive_mod._is_safe_archive_media(mpath, self.out_dir):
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
