"""企业微信（macOS 5.x）消息体解析器。

支持将 ``message.db`` / ``Info.db`` 中的混合编码（UTF-8 文本、XML、多层 Protobuf、内嵌 JSON 卡片）
统一解析为与个人微信 ``wxarchive.parser`` 兼容的归一化结构，其中：
- 合并转发聊天记录（``ct=4`` 及任意层嵌套子转发卡片）与多图混排（``ct=123``）直接还原为
  树形 ``record`` 对象（``{"title": ..., "items": [...]}``），无缝驱动前端多层弹窗与 Markdown 导出；
- 图片/文件/视频/语音提取原始文件名、字节大小与全部 32 位 MD5 hash，交由 ``WeComMediaIndex`` 精准定位。
"""
from __future__ import annotations

import datetime
import hashlib
import html
import json
import math
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Set, Tuple
from xml.parsers import expat

from . import pb
from .media import AUDIO_EXTS, IMAGE_EXTS, VIDEO_EXTS
from ..parser import sanitize_http_url

VOICE_EXTS = frozenset({".silk", ".amr"})

URL_RE = re.compile(
    r"https?://[^\x00-\x20\x7f\s\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\u2014\u2018-\u201d\u2026<>\"'`]+",
    re.I,
)
_ASCII_URL_BYTES_RE = re.compile(
    rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]+",
    re.I,
)
HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}\Z")
HEX32_FIND_RE = re.compile(r"[0-9a-fA-F]{32}")
_ASCII_HEX_BYTES_RE = re.compile(rb"^[0-9a-fA-F]+\Z")
NAME_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,12}\Z")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_NOISE_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}\Z")
_NOISE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_\-]{28,}\Z")
_NOISE_NUM_LIST_RE = re.compile(r"^[0-9]{12,25}(?:[;,]\s*[0-9]{12,25})*\Z")
_GROUP_UID_LIST_RE = re.compile(r"^[0-9]+(?:;[0-9]+){2,}\Z")
_LONG_UID_LIST_RE = re.compile(r"^[0-9]{8,}(?:;[0-9]{8,}){2,}\Z")
_XML_TAG_STRIP_RE = re.compile(r"<[^<>]+>")
_XML_ROOT_WHITELIST_RE = re.compile(
    r"^(?:<\?xml\b|<(?:msg|appmsg|sysmsg|revokemsg|img|video|voice|emoji|location|recordinfo)\b)",
    re.I,
)
_XML_KNOWN_ROOT_TAG_RE = re.compile(
    r"^<(msg|appmsg|sysmsg|revokemsg|img|video|voice|emoji|location|recordinfo)\b",
    re.I,
)

CARD_CTYPES = {
    10, 21, 22, 31, 35, 81, 105, 145, 221,
    516, 561, 565, 570, 573, 579, 580, 581, 582,
}
SYSTEM_CTYPES = {
    38, 501, 503, 671, 132,
    1001, 1002, 1004, 1006, 1011, 1017, 1018, 1022, 1051, 1052, 1055, 1073,
}
_SUB_CT_DEFAULT_KIND = {
    14: "image", 101: "image",
    15: "file", 20: "file", 102: "file",
    23: "video", 103: "video",
    16: "voice", 7: "voice",
}
_CDN_URL_HINTS = (
    "wwcdn.weixin",
    "qlogo.cn",
    "qpic.cn",
    "imunion.weixin.qq.com",
    "/tpdownloadmedia",
    "/mmae-bin/",
    "/mmbiz_",
)
_LOOKUP_KEY_RE = re.compile(r"^[A-Za-z0-9+/=_\-.:]{16,4096}\Z")
_VOICE_LABEL_RE = re.compile(r"^\[语音(?:\s+(\d+)″)?\]")
_DIGITS_ONLY_RE = re.compile(r"^[0-9]+\Z")
_JSON_URL_KEYS = (
    "url", "jump_url", "link_url", "doc_url", "page_url", "href",
    "web_url", "share_url", "target_url", "redirect_url", "pc_url", "mobile_url",
)

_FWD_TEXT_FIELDS = (101, 102, 105, 107)
_MAX_CARD_DEPTH = 8
_MAX_RECORD_SUMMARY_DEPTH = 16
_PB_NODE_BUDGET = 2000
_JSON_MAX_STARTS = 64
_JSON_MAX_TOTAL_BYTES = 512 * 1024
_JSON_SINGLE_WINDOW = 256 * 1024
_JSON_MAX_DEPTH = 64
_MAX_XML_LEN = 512 * 1024


class _XmlSecurityError(Exception):
    """XML 安全校验失败（如包含 DTD/ENTITY 或超限）。"""


def _sanitize_surrogates(s: object) -> str:
    """将非字符串兜底为空串，并把孤立 UTF-16 代理对替换为 U+FFFD。"""
    if not isinstance(s, str) or not s:
        return ""
    return _SURROGATE_RE.sub("\ufffd", s)


def _sanitize_json_obj(obj: Any, depth: int = 0) -> Any:
    """递归清洗 JSON 对象中的孤立 UTF-16 代理对，防止下游 sqlite3 写盘失败。"""
    if depth > _JSON_MAX_DEPTH:
        return None
    if isinstance(obj, str):
        return _sanitize_surrogates(obj)
    if isinstance(obj, list):
        return [_sanitize_json_obj(x, depth + 1) for x in obj]
    if isinstance(obj, dict):
        return {
            _sanitize_surrogates(k) if isinstance(k, str) else k: _sanitize_json_obj(v, depth + 1)
            for k, v in obj.items()
        }
    return obj


def _is_cdn_url(url: str) -> bool:
    low = (url or "").lower()
    return any(x in low for x in _CDN_URL_HINTS)


def _clean_public_url(url: str) -> str:
    u = sanitize_http_url(url)
    if not u or _is_cdn_url(u):
        return ""
    return u


def extract_urls(text: str, skip_cdn: bool = True) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    for raw_u in URL_RE.findall(text):
        u = sanitize_http_url(raw_u.rstrip(").,;!?]\"'"))
        if not u:
            continue
        if skip_cdn and _is_cdn_url(u):
            continue
        if u not in out:
            out.append(u)
    return out


def _first_url_in_bytes(raw: bytes) -> str:
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return ""
    for m in _ASCII_URL_BYTES_RE.finditer(raw):
        cand = m.group(0).decode("ascii", "ignore").rstrip(").,;!?]\"'")
        u = sanitize_http_url(cand)
        if not u:
            continue
        if _is_cdn_url(u):
            continue
        return u
    return ""


def _extract_url_from_json(jobj: Optional[Dict[str, Any]], depth: int = 0) -> str:
    """从卡片 JSON 常见 URL 字段提取首个合法 http/https 非 CDN URL。"""
    if not isinstance(jobj, dict) or depth > 4:
        return ""
    for k in _JSON_URL_KEYS:
        v = jobj.get(k)
        if isinstance(v, str):
            u = sanitize_http_url(v)
            if u and not _is_cdn_url(u):
                return u
    for v in jobj.values():
        if isinstance(v, dict):
            u = _extract_url_from_json(v, depth + 1)
            if u:
                return u
    return ""


def _clean_filename(name: str) -> str:
    text = _sanitize_surrogates(name or "").strip()
    for left, right in (("[", "]"), ("【", "】"), ("<", ">"), ('"', '"'), ("'", "'")):
        if len(text) > 2 and text.startswith(left) and text.endswith(right):
            text = text[1:-1].strip()
            break
    return re.sub(r"[\x00-\x1f]", "", text).strip()


def _is_media_filename(text: str) -> bool:
    if not text or len(text) > 200 or "/" in text or "\\" in text:
        return False
    if text.lower().startswith(("http://", "https://")):
        return False
    if not NAME_EXT_RE.search(text):
        return False
    stem = text.rsplit(".", 1)[0]
    if not stem or re.fullmatch(r"[0-9a-fA-F]{32,}\Z", stem):
        return False
    return True


def _is_sandbox_path(text: str) -> bool:
    s = (text or "").strip()
    if not s:
        return True
    if s.startswith((
        "/var/", "/private/", "file://", "/Users/", "~/Library/Containers/",
        "/storage/emulated/", "/sdcard/", "/data/data/", "/data/user/",
    )):
        return True
    if "Containers/Data/Application" in s or "Library/Containers/" in s:
        return True
    if s.startswith(("/", "~/")) and "\n" not in s and "\r" not in s:
        seg = s.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if _is_media_filename(seg):
            return True
    return False


def _extract_media_filename_from_path(text: str) -> str:
    s = (text or "").strip()
    if not s or "\n" in s or "\r" in s:
        return ""
    seg = s.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if _is_media_filename(seg):
        return _clean_filename(seg)
    return ""


def _is_noise_string(text: str) -> bool:
    """过滤 Protobuf 中的内部 ID 串、CDN 图片链接、长 Base64/Hex 令牌，保留短数字聊天正文。"""
    s = (text or "").strip()
    if not s:
        return True
    if s.startswith(("http://", "https://")) and _is_cdn_url(s):
        return True
    if _NOISE_HEX_RE.fullmatch(s):
        return True
    if _NOISE_TOKEN_RE.fullmatch(s) and not re.search(r"[\u4e00-\u9fff]", s):
        return True
    if _NOISE_NUM_LIST_RE.fullmatch(s):
        return True
    if _is_sandbox_path(s):
        return True
    return False


def _clean_ctrl(s: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", _sanitize_surrogates(s)).strip()


# ------------------------------------------------------------------ 媒体 Payload 提取

def _append_unique(dst: List[str], val: str) -> None:
    if val and val not in dst:
        dst.append(val)


def _extract_raw_urls_in_bytes(raw: bytes) -> List[str]:
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return []
    out: List[str] = []
    for m in _ASCII_URL_BYTES_RE.finditer(raw):
        cand = m.group(0).decode("ascii", "ignore").rstrip(").,;!?]\"'")
        u = sanitize_http_url(cand)
        if u and u not in out:
            out.append(u)
    return out


def _is_image_or_thumb_media(item: Dict[str, Any]) -> bool:
    nm = (item.get("name") or "").strip().lower()
    ext = os.path.splitext(nm)[1].lower() if nm else ""
    if item.get("kind") == "image" or ext in IMAGE_EXTS:
        return True
    if "thumb" in nm and ext not in VIDEO_EXTS:
        return True
    return False


def _filter_video_media_items(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not items:
        return items
    non_img = [it for it in items if not _is_image_or_thumb_media(it)]
    if non_img:
        return non_img
    # 若全部被判为缩略图/图片，剔除明确图片后缀项，避免封面图冒充视频
    out: List[Dict[str, Any]] = []
    for it in items:
        nm = (it.get("name") or "").strip().lower()
        ext = os.path.splitext(nm)[1].lower() if nm else ""
        if ext in IMAGE_EXTS:
            continue
        it_copy = dict(it)
        it_copy["kind"] = "video"
        out.append(it_copy)
    return out


def _parse_media_payload(
    blob: bytes,
    default_kind: str = "",
    fmap: Optional[Dict[int, List[Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """从单层媒体 Protobuf 块提取 {name, kind, size, hashes, url, lookup_keys}。"""
    if fmap is None:
        fmap = pb.safe_fields_map(blob)
    if not fmap:
        return None

    fname = ""
    for fno in (2, 44, 1, 3):
        for v in fmap.get(fno, []):
            s = pb.decode_utf8(v)
            if s and _is_media_filename(s.strip()):
                fname = _clean_filename(s.strip())
                break
        if fname:
            break
    if not fname:
        for fno in (2, 44, 1, 3, 202):
            for v in fmap.get(fno, []):
                s = pb.decode_utf8(v)
                if not s:
                    continue
                st = _clean_ctrl(s)
                if st and _is_sandbox_path(st):
                    seg_fn = _extract_media_filename_from_path(st)
                    if seg_fn:
                        fname = seg_fn
                        break
            if fname:
                break

    ext = os.path.splitext(fname)[1].lower() if fname else ""
    is_video = (default_kind == "video") or (default_kind != "file" and ext in VIDEO_EXTS)

    size_fnos = (3, 204, 4, 19) if is_video else (4, 19, 5)
    size_cands: List[int] = []
    for fno in size_fnos:
        v = pb.first_int(fmap, fno)
        if 0 < v <= 20 * 1024 * 1024 * 1024:
            size_cands.append(v)
    if is_video:
        size = next((v for v in size_cands if v >= 4096), 0)
        if not size:
            size = next((v for v in size_cands if v >= 256), 0)
    else:
        size = size_cands[0] if size_cands else 0

    hashes: List[str] = []
    lookup_keys: List[str] = []
    url = ""

    priority_hash_fnos = (9, 10, 30, 31, 8, 12) if is_video else (10, 8, 30, 31, 9, 12)
    other_fnos = [fno for fno in sorted(fmap) if fno not in priority_hash_fnos]

    # 1) 优先从常见哈希字段收集完整 32 位 hex，再扫当前层全部其余字段
    for fno in (*priority_hash_fnos, *other_fnos):
        for v in fmap.get(fno, []):
            s = pb.decode_utf8(v)
            if not s:
                continue
            st = s.strip()
            if HEX32_RE.fullmatch(st):
                _append_unique(hashes, st.lower())

    # 2) 收集原始媒体 URL（含内部 CDN/imunion 供 lookup_keys 反查）、fileid/aeskey 及沙盒路径末段
    priority_url_fnos = (3, 26, 7)
    other_url_fnos = [fno for fno in sorted(fmap) if fno not in priority_url_fnos]
    for fno in (*priority_url_fnos, *other_url_fnos):
        for v in fmap.get(fno, []):
            s = pb.decode_utf8(v)
            if not s:
                continue
            st = _clean_ctrl(s)
            if not st:
                continue
            s_url = sanitize_http_url(st)
            if s_url:
                _append_unique(lookup_keys, s_url)
                if not url and not _is_cdn_url(s_url):
                    url = s_url
                continue
            if _is_sandbox_path(st):
                if not fname:
                    seg_fn = _extract_media_filename_from_path(st)
                    if seg_fn:
                        fname = seg_fn
                if st.startswith(("/", "~/")) and len(st) <= 4096:
                    _append_unique(lookup_keys, st)
                for m in HEX32_FIND_RE.findall(st):
                    _append_unique(hashes, m.lower())
                seg = st.replace("\\", "/").rsplit("/", 1)[-1].strip()
                if seg and seg not in ("0", "1", ".", "..") and len(seg) >= 4 and not _DIGITS_ONLY_RE.fullmatch(seg):
                    _append_unique(lookup_keys, seg)
                continue
            if HEX32_RE.fullmatch(st):
                continue
            if len(st) <= 2048 and not re.search(r"[\u4e00-\u9fff]", st):
                for m in HEX32_FIND_RE.findall(st):
                    _append_unique(hashes, m.lower())
            if (
                not _is_media_filename(st)
                and not _DIGITS_ONLY_RE.fullmatch(st)
                and _LOOKUP_KEY_RE.fullmatch(st)
            ):
                _append_unique(lookup_keys, st)

    ext = os.path.splitext(fname)[1].lower() if fname else ""

    has_key = bool(hashes or lookup_keys)
    if not (
        (size > 0 and (fname or has_key))
        or (fname and has_key)
        or (default_kind in ("image", "video", "file", "voice") and has_key)
    ):
        return None

    if default_kind == "file":
        kind = "file"
    elif default_kind == "voice" and (not ext or ext in AUDIO_EXTS):
        kind = "voice"
    elif ext in IMAGE_EXTS:
        kind = "image"
    elif ext in VIDEO_EXTS:
        kind = "video"
    elif ext in VOICE_EXTS:
        kind = "voice"
    elif fname:
        kind = "file"
    else:
        kind = default_kind or "image"

    return {
        "name": fname,
        "kind": kind,
        "size": int(size),
        "hashes": hashes,
        "url": url,
        "lookup_keys": lookup_keys,
    }


def extract_media_list(raw: bytes, default_kind: str = "") -> List[Dict[str, Any]]:
    """递归扫描一条非卡片消息中的全部媒体描述符。"""
    out: List[Dict[str, Any]] = []
    seen: Set[Tuple[int, Tuple[str, ...], str, Tuple[str, ...]]] = set()
    budget = [_PB_NODE_BUDGET]

    def _walk(blob: bytes, depth: int) -> None:
        if depth > 7 or not blob or len(blob) > 2_000_000 or budget[0] <= 0:
            return
        budget[0] -= 1
        fmap = pb.safe_fields_map(blob)
        if not fmap:
            return
        item = _parse_media_payload(blob, default_kind=default_kind, fmap=fmap)
        if item:
            sig = (item["size"], tuple(item["hashes"]), item["name"], tuple(item.get("lookup_keys") or ()))
            if sig not in seen:
                seen.add(sig)
                out.append(item)
        for fno in sorted(fmap):
            for v in fmap[fno]:
                if budget[0] <= 0:
                    return
                if isinstance(v, (bytes, bytearray)) and len(v) >= 16:
                    _walk(bytes(v), depth + 1)

    _walk(raw, 0)

    if default_kind == "video" and out:
        out = _filter_video_media_items(out)

    # 全文 32 位 hex 与原始媒体 URL 兜底融合（避免有 fname+size 但 hashes=[] 时漏扫）
    if default_kind in ("image", "video", "file", "voice") or out:
        raw_hashes = list(dict.fromkeys(
            m.lower() for m in HEX32_FIND_RE.findall(raw.decode("latin-1", "ignore"))
        ))
        raw_urls = _extract_raw_urls_in_bytes(raw)
        if not out and default_kind in ("image", "video", "file", "voice"):
            if raw_hashes or raw_urls:
                pub_url = next((u for u in raw_urls if not _is_cdn_url(u)), "")
                out.append({
                    "name": "",
                    "kind": default_kind,
                    "size": 0,
                    "hashes": raw_hashes,
                    "url": pub_url,
                    "lookup_keys": raw_urls,
                })
        elif out and (raw_hashes or raw_urls):
            covered_h = {h for it in out for h in (it.get("hashes") or ())}
            covered_k = {k for it in out for k in (it.get("lookup_keys") or ())}
            extra_h = [h for h in raw_hashes if h not in covered_h]
            extra_u = [u for u in raw_urls if u not in covered_k]
            for it in out:
                if not it.get("hashes") and raw_hashes:
                    it["hashes"] = list(raw_hashes)
                if not it.get("lookup_keys") and raw_urls:
                    it["lookup_keys"] = list(raw_urls)
            if extra_h or extra_u:
                target = out[0]
                for h in extra_h:
                    _append_unique(target["hashes"], h)
                target.setdefault("lookup_keys", [])
                for u in extra_u:
                    _append_unique(target["lookup_keys"], u)
    return out


# ------------------------------------------------------------------ 文本与多层合并转发

def _extract_layered_text(payload: bytes) -> str:
    """按企微文本 Protobuf 常见层级 f1 -> f2 -> f1[] 优先下钻提取，避免带出 tag 长度前缀字节。"""
    segments: List[str] = []
    l1 = pb.safe_fields_map(payload)
    outers = [v for v in l1.get(1, []) if isinstance(v, (bytes, bytearray))] or [payload]
    for outer in outers:
        l2 = pb.safe_fields_map(outer)
        if not l2:
            continue
        middles = [v for v in (l2.get(2, []) or l2.get(1, [])) if isinstance(v, (bytes, bytearray))]
        for mid in middles:
            l3 = pb.safe_fields_map(mid)
            cands: List[bytes] = []
            if l3:
                for fno in (1, 2):
                    cands.extend(bytes(v) for v in l3.get(fno, []) if isinstance(v, (bytes, bytearray)))
            else:
                cands = [bytes(mid)]
            for c in cands:
                s = pb.decode_utf8(c)
                if s:
                    cleaned = _clean_ctrl(s)
                    if cleaned and not _is_sandbox_path(cleaned):
                        segments.append(cleaned)

    if segments:
        return "\n".join(dict.fromkeys(segments))
    return "\n".join(_deep_pb_strings(payload))


def _deep_pb_strings(
    blob: bytes,
    depth: int = 0,
    _budget: Optional[List[int]] = None,
) -> List[str]:
    if _budget is None:
        _budget = [_PB_NODE_BUDGET]
    if depth > 6 or not blob or len(blob) > 512_000 or _budget[0] <= 0:
        return []
    _budget[0] -= 1
    fmap = pb.safe_fields_map(blob)
    if not fmap:
        s = pb.decode_utf8(blob)
        if s:
            cs = _clean_ctrl(s)
            if cs and not _is_noise_string(cs):
                return [cs]
        return []

    out: List[str] = []
    for fno in sorted(fmap):
        for v in fmap[fno]:
            if _budget[0] <= 0:
                return list(dict.fromkeys(out))
            if not isinstance(v, (bytes, bytearray)) or not v:
                continue
            vb = bytes(v)
            # 若还能合法解析为嵌套消息，且包含子 bytes 字段，优先下钻去壳并禁止回退解壳或重复递归
            sub_map = pb.safe_fields_map(vb) if (vb[0] < 0x20 or not pb.decode_utf8(vb)) else {}
            if sub_map and any(isinstance(sv, (bytes, bytearray)) for vals in sub_map.values() for sv in vals):
                sub_strs = _deep_pb_strings(vb, depth + 1, _budget=_budget)
                if sub_strs:
                    out.extend(sub_strs)
                continue
            s = pb.decode_utf8(vb)
            if s:
                cs = _clean_ctrl(s)
                if cs and not _is_noise_string(cs):
                    out.append(cs)
            elif len(vb) > 3 and not sub_map:
                out.extend(_deep_pb_strings(vb, depth + 1, _budget=_budget))

    return list(dict.fromkeys(out))


def _normalize_ts_seconds(ts: Any) -> int:
    """将秒/毫秒/微秒/纳秒时间戳归一化为秒，异常/非有限值返回 0。"""
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return 0
    if not math.isfinite(ts) or ts <= 0:
        return 0
    val = int(ts)
    if val > 10 ** 19:
        return 0
    for _ in range(3):
        if val <= 10 ** 11:
            break
        val //= 1000
    return val


def _fmt_ts(ts: Any) -> str:
    sec = _normalize_ts_seconds(ts)
    if sec <= 0 or sec > 4_102_444_800:
        return ""
    try:
        return datetime.datetime.fromtimestamp(sec).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError, TypeError):
        return ""


def _is_forward_card_blob(blob: bytes) -> bool:
    """判定一段字节是否为合并转发 / 图文混排卡片（>=1 条带 f2 时间或 f5 类型的 f1 子消息，且总数>=2 或明确含标题+子项）。"""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 40:
        return False
    fmap = pb.safe_fields_map(blob)
    subs = [v for v in fmap.get(1, []) if isinstance(v, (bytes, bytearray)) and len(v) > 10]
    if not subs:
        return False
    valid = 0
    for sub in subs:
        sf = pb.safe_fields_map(sub)
        has_ts_or_type = (2 in sf and isinstance(sf[2][0], int)) and (5 in sf and isinstance(sf[5][0], int))
        if has_ts_or_type:
            valid += 1
    if len(subs) >= 2 and valid >= 2:
        return True
    # 单条子消息的合并转发：必须同时有合法时间戳范围 + f2 卡片标题
    if len(subs) == 1 and valid == 1 and pb.first_str(fmap, 2):
        sf0 = pb.safe_fields_map(subs[0])
        ts0 = _normalize_ts_seconds(pb.first_int(sf0, 2))
        return 1_350_000_000 < ts0 < 2_600_000_000
    return False


def _parse_forward_tree(blob: bytes, fallback_title: str = "聊天记录",
                        depth: int = 0, seen: Optional[Set[bytes]] = None) -> Optional[Dict[str, Any]]:
    """将企微合并转发 / 图文卡片递归解析为与 viewer.py 100% 兼容的树形 record 结构。"""
    if depth >= _MAX_CARD_DEPTH or not _is_forward_card_blob(blob):
        return None
    if seen is None:
        seen = set()
    sig = hashlib.blake2b(blob, digest_size=16).digest()
    if sig in seen:
        return None
    next_seen = seen | {sig}

    root = pb.safe_fields_map(blob)
    title = ""
    for fno in (2, 3):
        cand = pb.first_str(root, fno)
        if cand and not _is_noise_string(cand):
            title = _clean_ctrl(cand)
            break
    title = title or fallback_title or "聊天记录"

    subs_raw = [bytes(v) for v in root.get(1, []) if isinstance(v, (bytes, bytearray)) and len(v) > 8]
    indexed_items: List[Tuple[int, int, Dict[str, Any]]] = []

    for idx, sub_b in enumerate(subs_raw):
        sf = pb.safe_fields_map(sub_b)
        if not sf:
            continue
        raw_ts = _normalize_ts_seconds(pb.first_int(sf, 2))
        ts = raw_ts if 1_300_000_000 < raw_ts < 2_600_000_000 else 0
        time_str = _fmt_ts(ts)
        sub_ct = pb.first_int(sf, 5)
        sub_default_kind = _SUB_CT_DEFAULT_KIND.get(sub_ct, "")

        sender = ""
        for fno in (11, 6):
            cand = pb.first_str(sf, fno)
            if cand and not _is_noise_string(cand):
                sender = _clean_ctrl(cand)
                break

        # 1) 检查是否包含嵌套的二级/多级合并转发卡片
        nested_records: List[Dict[str, Any]] = []
        skip_fnos: Set[int] = set()
        for fno in sorted(sf):
            for val in sf[fno]:
                if isinstance(val, (bytes, bytearray)) and _is_forward_card_blob(bytes(val)):
                    sub_rec = _parse_forward_tree(bytes(val), fallback_title="聊天记录",
                                                  depth=depth + 1, seen=next_seen)
                    if sub_rec and sub_rec.get("items"):
                        nested_records.append(sub_rec)
                        skip_fnos.add(fno)

        # 2) 提取子消息中的媒体附件（递归扫描深层 PB，避免多层包裹漏提）
        sub_medias: List[Dict[str, Any]] = []
        seen_m: Set[Tuple[int, Tuple[str, ...], str, Tuple[str, ...]]] = set()
        for fno in sorted(sf):
            if fno in skip_fnos:
                continue
            for val in sf[fno]:
                if isinstance(val, (bytes, bytearray)) and len(val) >= 16:
                    for m in extract_media_list(bytes(val), default_kind=sub_default_kind):
                        msig = (m["size"], tuple(m["hashes"]), m["name"], tuple(m.get("lookup_keys") or ()))
                        if msig not in seen_m:
                            seen_m.add(msig)
                            sub_medias.append(m)
        if not sub_medias and sub_ct in _SUB_CT_DEFAULT_KIND and not nested_records:
            for m in extract_media_list(sub_b, default_kind=sub_default_kind):
                msig = (m["size"], tuple(m["hashes"]), m["name"], tuple(m.get("lookup_keys") or ()))
                if msig not in seen_m:
                    seen_m.add(msig)
                    sub_medias.append(m)
        if sub_default_kind == "video" and sub_medias:
            sub_medias = _filter_video_media_items(sub_medias)

        # 3) 提取子消息文本
        text_parts: List[str] = []
        for fno in _FWD_TEXT_FIELDS:
            if fno in skip_fnos:
                continue
            for val in sf.get(fno, []):
                if isinstance(val, (bytes, bytearray)):
                    t = _extract_layered_text(bytes(val)).strip()
                    if t:
                        text_parts.append(t)
        if not text_parts and not sub_medias and not nested_records:
            for fno in sorted(sf):
                if fno in skip_fnos or fno in (6, 8, 11, 12):
                    continue
                for val in sf[fno]:
                    if isinstance(val, (bytes, bytearray)) and 2 <= len(val) <= 4000:
                        t = _extract_layered_text(bytes(val)).strip()
                        if t:
                            text_parts.append(t)
        body_text = "\n".join(dict.fromkeys(text_parts)).strip()

        # 生成标准 record items（若一条子消息含多个附件或嵌套卡片，依次拆成清晰的子项）
        if nested_records:
            for nrec in nested_records:
                indexed_items.append((ts, idx, {
                    "sender": sender,
                    "time": time_str,
                    "kind": "record",
                    "title": nrec["title"],
                    "text": "[聊天记录] %s（%d 条）" % (nrec["title"], len(nrec["items"])),
                    "url": "",
                    "record": nrec,
                }))
        voice_secs = 0
        if sub_default_kind == "voice" or any(m.get("kind") == "voice" for m in sub_medias):
            for fno in sorted(sf):
                if fno in skip_fnos or fno in (6, 11):
                    continue
                for val in sf[fno]:
                    if isinstance(val, (bytes, bytearray)) and len(val) >= 2:
                        cand_secs = _extract_voice_duration_secs(bytes(val))
                        if cand_secs > 0:
                            voice_secs = cand_secs
                            break
                if voice_secs > 0:
                    break
            if voice_secs <= 0 and sub_ct in (16, 7):
                v7 = pb.first_int(sf, 7)
                if 0 < v7 <= 86400:
                    voice_secs = int(v7)

        if sub_medias:
            for m_idx, m in enumerate(sub_medias):
                mk = m["kind"]
                mtitle = m["name"] or ""
                if mk == "file":
                    disp = "[文件] " + (mtitle or "未命名文件")
                elif mk == "video":
                    disp = "[视频]" + ((" " + mtitle) if mtitle else "")
                elif mk == "voice":
                    disp = _format_voice_label(voice_secs) + ((" " + mtitle) if mtitle else "")
                else:
                    disp = "[图片]"
                if m_idx == 0 and body_text and body_text != mtitle:
                    disp = body_text if mk == "image" else (disp + "\n" + body_text)
                meta_item = dict(m)
                if depth == 0:
                    meta_item["file_index"] = idx
                indexed_items.append((ts, idx, {
                    "sender": sender,
                    "time": time_str,
                    "kind": mk,
                    "title": mtitle,
                    "text": disp,
                    "url": _clean_public_url(m.get("url") or ""),
                    "media_meta": meta_item,
                }))
        elif sub_ct in (16, 7) and not nested_records and (voice_secs > 0 or body_text):
            v_label = _format_voice_label(voice_secs)
            v_disp = ("%s\n%s" % (v_label, body_text)) if body_text else v_label
            indexed_items.append((ts, idx, {
                "sender": sender,
                "time": time_str,
                "kind": "voice",
                "title": "",
                "text": v_disp,
                "url": "",
            }))
        elif body_text:
            urls = extract_urls(body_text)
            indexed_items.append((ts, idx, {
                "sender": sender,
                "time": time_str,
                "kind": "link" if (sub_ct == 13 and urls) else "text",
                "title": "",
                "text": body_text,
                "url": urls[0] if urls else "",
            }))

    if not indexed_items:
        return None
    indexed_items.sort(key=lambda t: (t[0] or 0, t[1]))
    return {"title": title, "items": [it for _, _, it in indexed_items]}


def format_record_summary(
    rec: Dict[str, Any],
    indent: int = 0,
    max_depth: int = _MAX_RECORD_SUMMARY_DEPTH,
    _seen: Optional[Set[int]] = None,
) -> str:
    """将树形 record 格式化为可读检索摘要（写入 messages.text 供 FTS5 全文搜索）。"""
    if not isinstance(rec, dict):
        return ""
    if _seen is None:
        _seen = set()
    pad = "  " * indent
    rec_id = id(rec)
    if indent >= max_depth or rec_id in _seen:
        return "%s[聊天记录] ..." % pad
    next_seen = _seen | {rec_id}
    title = _sanitize_surrogates(rec.get("title") or "聊天记录")
    items = rec.get("items") or []
    lines = ["%s[聊天记录] %s（共 %d 条）" % (pad, title, len(items))]
    for it in items:
        if not isinstance(it, dict):
            continue
        who = _sanitize_surrogates(it.get("sender") or "")
        head = ("%s  %s" % (pad, who)) if who else (pad + "  ")
        if it.get("kind") == "record" and isinstance(it.get("record"), dict):
            lines.append(head + "：")
            lines.append(format_record_summary(it["record"], indent + 1, max_depth=max_depth, _seen=next_seen))
        else:
            body = _sanitize_surrogates(it.get("text") or "").replace("\n", " ")
            lines.append(("%s：%s" % (head, body)) if who else ("%s%s" % (head, body)))
    return "\n".join(lines)


# ------------------------------------------------------------------ XML / JSON 卡片解析

def _extract_embedded_json(blob: bytes) -> Optional[Dict[str, Any]]:
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        return None
    total_scanned = 0
    starts = 0
    n = len(blob)
    idx = blob.find(b"{")
    while idx != -1 and starts < _JSON_MAX_STARTS and total_scanned < _JSON_MAX_TOTAL_BYTES:
        starts += 1
        depth = 0
        in_str = False
        esc = False
        remaining = _JSON_MAX_TOTAL_BYTES - total_scanned
        limit = min(n, idx + _JSON_SINGLE_WINDOW, idx + remaining)
        for j in range(idx, limit):
            total_scanned += 1
            c = blob[j]
            if esc:
                esc = False
                continue
            if in_str:
                if c == 0x5C:
                    esc = True
                elif c == 0x22:
                    in_str = False
                continue
            if c == 0x22:
                in_str = True
            elif c == 0x7B:
                depth += 1
                if depth > _JSON_MAX_DEPTH:
                    break
            elif c == 0x7D:
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(blob[idx:j + 1].decode("utf-8", "replace"))
                        if isinstance(obj, dict):
                            return _sanitize_json_obj(obj)
                    except Exception:  # noqa: BLE001
                        break
                    break
        idx = blob.find(b"{", idx + 1)
    return None


def _strip_xml_decl(s: str) -> str:
    """严格 O(N) 线性剥离 <?xml ... ?> 声明。"""
    if not s or "<?" not in s:
        return s or ""
    low = s.lower()
    parts: List[str] = []
    pos = 0
    n = len(s)
    while pos < n:
        start = low.find("<?xml", pos)
        if start == -1:
            parts.append(s[pos:])
            break
        end = s.find("?>", start + 5)
        if end == -1:
            parts.append(s[pos:])
            break
        parts.append(s[pos:start])
        pos = end + 2
    return "".join(parts)


def _expand_cdata(s: str) -> str:
    """严格 O(N) 线性展开 <![CDATA[...]]> 并保留内部原文。"""
    if not s or "<![CDATA[" not in s:
        return s or ""
    parts: List[str] = []
    pos = 0
    n = len(s)
    while pos < n:
        start = s.find("<![CDATA[", pos)
        if start == -1:
            parts.append(s[pos:])
            break
        end = s.find("]]>", start + 9)
        if end == -1:
            parts.append(s[pos:])
            break
        parts.append(s[pos:start])
        parts.append(s[start + 9:end])
        pos = end + 3
    return "".join(parts)


def _extract_xml_tags_linear(s: str, tags: Tuple[str, ...]) -> List[Tuple[str, str]]:
    """严格 O(N) 线性扫描提取指定标签内容，替代易 ReDoS 的正则回退。"""
    out: List[Tuple[str, str]] = []
    if not s:
        return out
    low = s.lower()
    n = len(s)
    for tag in tags:
        open_pat = "<" + tag
        close_pat = "</" + tag + ">"
        pos = 0
        while pos < n:
            start = low.find(open_pat, pos)
            if start == -1:
                break
            after = start + len(open_pat)
            if after >= n or low[after] not in (">", " ", "\t", "\r", "\n", "/"):
                pos = after
                continue
            gt = s.find(">", after)
            if gt == -1:
                break
            if gt > after and s[gt - 1] == "/":
                pos = gt + 1
                continue
            end = low.find(close_pat, gt + 1)
            if end == -1:
                break
            out.append((tag, s[gt + 1:end]))
            pos = end + len(close_pat)
    return out


def _extract_xml_attr_linear(s: str, tag: str, attr: str) -> str:
    """严格 O(N) 线性提取指定标签中的单个属性值。"""
    low = s.lower()
    open_pat = "<" + tag.lower()
    pos = 0
    n = len(s)
    while pos < n:
        start = low.find(open_pat, pos)
        if start == -1:
            return ""
        after = start + len(open_pat)
        if after >= n or low[after] not in (" ", "\t", "\r", "\n", ">", "/"):
            pos = after
            continue
        gt = s.find(">", after)
        if gt == -1:
            return ""
        head = s[after:gt]
        head_low = low[after:gt]
        key = attr.lower() + "="
        a_pos = head_low.find(key)
        if a_pos != -1:
            v_start = a_pos + len(key)
            if v_start < len(head) and head[v_start] in ('"', "'"):
                q = head[v_start]
                v_end = head.find(q, v_start + 1)
                if v_end != -1:
                    return _clean_ctrl(html.unescape(head[v_start + 1:v_end]))
        pos = gt + 1
    return ""


def _safe_xml_fromstring(xml_text: str) -> ET.Element:
    """基于 Expat + TreeBuilder 的无 DTD/ENTITY 安全 XML 解析器。"""
    if len(xml_text) > _MAX_XML_LEN:
        raise _XmlSecurityError("XML 输入超限")
    builder = ET.TreeBuilder()
    p = expat.ParserCreate()
    p.buffer_text = True

    def _forbid(*_args: Any, **_kwargs: Any) -> None:
        raise _XmlSecurityError("DTD/ENTITY declarations are forbidden")

    p.StartDoctypeDeclHandler = _forbid
    p.EntityDeclHandler = _forbid
    p.UnparsedEntityDeclHandler = _forbid
    p.NotationDeclHandler = _forbid
    p.ExternalEntityRefHandler = lambda *_a: 0
    p.StartElementHandler = builder.start
    p.EndElementHandler = builder.end
    p.CharacterDataHandler = builder.data
    p.Parse(xml_text, True)
    return builder.close()


def _looks_like_xml_message(stripped: str, strict_for_text: bool = False) -> bool:
    """严格判定文本是否为企微/微信 XML 消息，避免误吞含尖括号的普通聊天文本。"""
    if not stripped or not stripped.startswith("<") or ">" not in stripped:
        return False
    if not _XML_ROOT_WHITELIST_RE.match(stripped):
        return False
    if not strict_for_text:
        return True
    cleaned = _strip_xml_decl(stripped).strip()
    if not cleaned or not cleaned.startswith("<"):
        return False
    try:
        _safe_xml_fromstring(cleaned)
        return True
    except _XmlSecurityError:
        return True
    except (expat.ExpatError, ET.ParseError):
        pass
    m = _XML_KNOWN_ROOT_TAG_RE.match(cleaned)
    if not m:
        return False
    tag = m.group(1).lower()
    gt = cleaned.find(">")
    if gt != -1 and gt > 1 and cleaned[gt - 1] == "/":
        return True
    return ("</" + tag + ">") in cleaned.lower()


def _is_strict_xml_doc(data: bytes) -> bool:
    s = pb.decode_utf8(data, min_ratio=0.95)
    if not s:
        return False
    return _looks_like_xml_message(s.strip(), strict_for_text=True)


def _is_plausible_pb(data: bytes) -> bool:
    """判定 hex 解包后的非文本字节是否为合理 Protobuf 结构。"""
    fmap = pb.safe_fields_map(data)
    if not fmap:
        return False
    if any(1 <= fno <= 200 for fno in fmap):
        return True
    for vals in fmap.values():
        for v in vals:
            if isinstance(v, (bytes, bytearray)) and v:
                if pb.decode_utf8(v) or pb.safe_fields_map(v):
                    return True
    return False


def _parse_pos_int(val: Any) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    if isinstance(val, int):
        return val if 0 < val <= 20 * 1024 * 1024 * 1024 else 0
    s = str(val).strip()
    if not s or not _DIGITS_ONLY_RE.fullmatch(s):
        return 0
    v = int(s)
    return v if 0 < v <= 20 * 1024 * 1024 * 1024 else 0


def _collect_xml_media_fields(
    root: Optional[ET.Element],
    cleaned: str,
    kind: str,
) -> Dict[str, Any]:
    """从 XML 属性与子节点提取媒体哈希、lookup_keys、体积与文件名。"""
    vals: Dict[str, List[str]] = {}

    def _put(k: str, v: Any) -> None:
        kl = (k or "").strip().lower()
        if not kl or v is None:
            return
        sv = _clean_ctrl(html.unescape(str(v)))
        if not sv:
            return
        lst = vals.setdefault(kl, [])
        if sv not in lst:
            lst.append(sv)

    wanted_keys = (
        "hdmd5", "videomd5", "md5", "thumbmd5", "cdnthumbmd5",
        "cdnbigimgurl", "cdnmidimgurl", "cdnvideourl", "cdnattachurl", "cdnurl",
        "fileid", "aeskey", "cdnthumbaeskey",
        "hdlength", "length", "totallen", "title", "filename", "fileext", "type",
    )

    if root is not None:
        for elem in root.iter():
            tag_l = (elem.tag or "").split("}")[-1].lower()
            if tag_l in wanted_keys and elem.text and elem.text.strip():
                _put(tag_l, elem.text)
            for ak, av in elem.attrib.items():
                ak_l = (ak or "").split("}")[-1].lower()
                if ak_l in wanted_keys and av and av.strip():
                    _put(ak_l, av)
    else:
        for tag, val in _extract_xml_tags_linear(cleaned, wanted_keys):
            val_clean = _clean_ctrl(html.unescape(_XML_TAG_STRIP_RE.sub("", _expand_cdata(val))))
            if val_clean:
                _put(tag, val_clean)
        for tag_name in ("img", "video", "voice", "emoji", "appattach", "appmsg"):
            for attr_name in wanted_keys:
                av = _extract_xml_attr_linear(cleaned, tag_name, attr_name)
                if av:
                    _put(attr_name, av)

    hashes: List[str] = []
    hash_keys = (
        ("videomd5", "md5")
        if kind == "video"
        else ("hdmd5", "md5", "videomd5", "thumbmd5", "cdnthumbmd5")
    )
    for hk in hash_keys:
        for sv in vals.get(hk, ()):
            if HEX32_RE.fullmatch(sv):
                _append_unique(hashes, sv.lower())
            else:
                for m in HEX32_FIND_RE.findall(sv):
                    _append_unique(hashes, m.lower())

    lookup_keys: List[str] = []
    lk_keys = (
        ("cdnvideourl", "cdnurl", "fileid", "aeskey")
        if kind == "video"
        else ("cdnbigimgurl", "cdnmidimgurl", "cdnvideourl", "cdnattachurl", "cdnurl", "fileid", "aeskey")
    )
    for lk in lk_keys:
        for sv in vals.get(lk, ()):
            _append_unique(lookup_keys, sv)

    size = 0
    for sk in ("hdlength", "length", "totallen"):
        for sv in vals.get(sk, ()):
            v = _parse_pos_int(sv)
            if v > 0:
                if kind == "video" and v < 256:
                    continue
                size = v
                break
        if size > 0:
            break

    fname = ""
    for nk in ("filename", "title"):
        for sv in vals.get(nk, ()):
            if _is_media_filename(sv):
                fname = _clean_filename(sv)
                break
            elif kind == "file" and not fname:
                fname = _clean_filename(sv)
        if fname:
            break
    if fname and kind == "file" and not os.path.splitext(fname)[1]:
        fext = (vals.get("fileext") or [""])[0].strip().lstrip(".")
        if fext and re.fullmatch(r"[A-Za-z0-9]{1,12}", fext):
            fname = "%s.%s" % (fname, fext)

    if not (hashes or lookup_keys or size > 0 or fname):
        return {}
    return {
        "name": fname,
        "kind": kind if kind in ("image", "video", "file", "voice") else "image",
        "size": size,
        "hashes": hashes,
        "url": "",
        "lookup_keys": lookup_keys,
    }


def _parse_xml_message_full(xml_str: str) -> Tuple[str, str, str, str, List[Dict[str, Any]]]:
    """解析 XML 消息，返回 (kind, text, url, title, media_items)，绝不把原始 XML 标签泄漏进正文。"""
    if not xml_str or len(xml_str) > _MAX_XML_LEN:
        return "text", "[消息]", "", "", []
    cleaned = _strip_xml_decl(_sanitize_surrogates(xml_str)).strip()
    if not cleaned:
        return "text", "[消息]", "", "", []

    title, desc, url, app_type = "", "", "", ""
    root: Optional[ET.Element] = None
    try:
        root = _safe_xml_fromstring(cleaned)
    except _XmlSecurityError:
        return "text", "[消息]", "", "", []
    except (expat.ExpatError, ET.ParseError):
        root = None

    if root is not None:
        for t_tag in ("title", "nickname", "displayname"):
            node = root.find(".//" + t_tag)
            if node is not None and node.text and node.text.strip():
                title = _clean_ctrl(html.unescape(node.text.strip()))
                break
        for d_tag in ("des", "desc", "content", "text"):
            node = root.find(".//" + d_tag)
            if node is not None and node.text and node.text.strip():
                desc = _clean_ctrl(html.unescape(node.text.strip()))
                break
        u_node = root.find(".//url")
        if u_node is not None and u_node.text and u_node.text.strip():
            url = _clean_ctrl(html.unescape(u_node.text.strip()))
        type_node = root.find(".//appmsg/type")
        if type_node is None and root.tag.lower() == "appmsg":
            type_node = root.find("type")
        if type_node is not None and type_node.text and type_node.text.strip():
            app_type = type_node.text.strip()
    else:
        for tag, val in _extract_xml_tags_linear(cleaned, ("title", "des", "content", "url", "type")):
            val_clean = _clean_ctrl(html.unescape(_XML_TAG_STRIP_RE.sub("", _expand_cdata(val))))
            if tag == "title" and not title:
                title = val_clean
            elif tag in ("des", "content") and not desc:
                desc = val_clean
            elif tag == "url" and not url:
                url = val_clean
            elif tag == "type" and not app_type:
                app_type = val_clean

    url = _clean_public_url(url)

    if root is not None:
        rtag = root.tag.lower()
        ctags = {c.tag.lower() for c in root}
        is_sys = rtag in ("sysmsg", "revokemsg") or "sysmsg" in ctags or "revokemsg" in ctags or root.find(".//revokemsg") is not None
        is_appmsg = rtag == "appmsg" or "appmsg" in ctags or root.find(".//appmsg") is not None
        is_img = rtag == "img" or "img" in ctags
        is_video = rtag == "video" or "video" in ctags
        is_voice = rtag == "voice" or "voice" in ctags
        is_emoji = rtag == "emoji" or "emoji" in ctags
        is_location = rtag == "location" or "location" in ctags or root.find(".//location") is not None
    else:
        low = cleaned.lower()
        is_sys = bool(re.search(r"<(?:sysmsg|revokemsg|revoke)\b", low))
        is_appmsg = bool(re.search(r"<appmsg\b", low))
        is_img = bool(re.search(r"<img\b", low))
        is_video = bool(re.search(r"<video\b", low))
        is_voice = bool(re.search(r"<voice\b", low))
        is_emoji = bool(re.search(r"<emoji\b", low))
        is_location = bool(re.search(r"<location\b", low))

    if is_sys:
        body = desc or title or _XML_TAG_STRIP_RE.sub(" ", _expand_cdata(cleaned)).strip()
        body = _clean_ctrl(html.unescape(re.sub(r"\s+", " ", body)))
        return "system", body[:300] or "[系统消息]", "", "", []
    if is_appmsg:
        if app_type == "6":
            m_item = _collect_xml_media_fields(root, cleaned, "file")
            fname = (m_item.get("name") if m_item else "") or title or "未命名文件"
            if m_item and not m_item.get("name"):
                m_item["name"] = fname
            return "file", "[文件] " + fname, url, fname, ([m_item] if m_item else [])
        body = ("[链接] " if url else "[卡片] ") + (title or desc or "应用消息")
        if title and desc and desc != title and "<" not in desc:
            body += "\n" + desc[:300]
        return ("link" if url else "app"), body.strip(), url, title, []
    if is_img:
        m_item = _collect_xml_media_fields(root, cleaned, "image")
        return "image", "[图片]", "", (m_item.get("name", "") if m_item else ""), ([m_item] if m_item else [])
    if is_video:
        m_item = _collect_xml_media_fields(root, cleaned, "video")
        return "video", "[视频]", "", (m_item.get("name", "") if m_item else ""), ([m_item] if m_item else [])
    if is_voice:
        m_item = _collect_xml_media_fields(root, cleaned, "voice")
        return "voice", "[语音]", "", (m_item.get("name", "") if m_item else ""), ([m_item] if m_item else [])
    if is_emoji:
        m_item = _collect_xml_media_fields(root, cleaned, "image")
        return "emoji", "[表情]", "", (m_item.get("name", "") if m_item else ""), ([m_item] if m_item else [])
    if is_location:
        loc_parts: List[str] = []
        if root is not None:
            loc_node = root if root.tag.lower() == "location" else root.find(".//location")
            if loc_node is not None:
                for attr in ("poiname", "label"):
                    av = _clean_ctrl(html.unescape(loc_node.attrib.get(attr) or ""))
                    if av and av not in loc_parts:
                        loc_parts.append(av)
        else:
            for attr in ("poiname", "label"):
                av = _extract_xml_attr_linear(cleaned, "location", attr)
                if av and av not in loc_parts:
                    loc_parts.append(av)
        for p in (title, desc):
            if p and p not in loc_parts:
                loc_parts.append(p)
        loc_text = ("[位置] " + " ".join(loc_parts)) if loc_parts else "[位置]"
        return "location", loc_text, "", "", []
    if url:
        body = "[链接] " + (title or desc or "应用消息")
        if title and desc and desc != title and "<" not in desc:
            body += "\n" + desc[:300]
        return "link", body.strip(), url, title, []
    plain = _XML_TAG_STRIP_RE.sub(" ", _expand_cdata(cleaned))
    plain = _clean_ctrl(html.unescape(re.sub(r"\s+", " ", plain)))
    return "text", (plain[:1000] if plain else "[消息]"), url, title, []


def _parse_xml_message(xml_str: str) -> Tuple[str, str, str]:
    """解析 XML 消息，返回 (kind, text, url)，绝不把原始 XML 标签泄漏进正文。"""
    kind, text, url, _title, _medias = _parse_xml_message_full(xml_str)
    return kind, text, url


_EXTRA_VOICE_JSON_KEYS = (
    "voice_text", "voicetext", "trans_text", "transtext", "transcript",
    "translate", "asr_text", "asrtext", "recognition", "text", "content", "result",
)
_EXTRA_HASH_JSON_KEYS = ("hdmd5", "videomd5", "md5", "file_md5", "filemd5", "audio_md5")
_EXTRA_LOOKUP_JSON_KEYS = (
    "url", "download_url", "cdn_url", "cdnbigimgurl", "cdnmidimgurl", "cdnvideourl",
    "fileid", "file_id", "aeskey", "aes_key", "media_id", "mediaid", "cache_key",
)
_EXTRA_NAME_JSON_KEYS = ("file_name", "filename", "name", "title")
_EXTRA_SIZE_JSON_KEYS = ("hdlength", "file_size", "filesize", "size", "length", "totallen")


def _extract_from_extra_json(
    obj: Any,
    kind: str,
    hashes: List[str],
    lookup_keys: List[str],
    names: List[str],
    sizes: List[int],
    transcripts: List[str],
    depth: int = 0,
) -> None:
    if depth > 8:
        return
    if isinstance(obj, list):
        for item in obj[:64]:
            _extract_from_extra_json(item, kind, hashes, lookup_keys, names, sizes, transcripts, depth + 1)
        return
    if not isinstance(obj, dict):
        return
    for raw_k, v in obj.items():
        kl = str(raw_k or "").strip().lower()
        if isinstance(v, (dict, list)):
            _extract_from_extra_json(v, kind, hashes, lookup_keys, names, sizes, transcripts, depth + 1)
            continue
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            if kl in _EXTRA_SIZE_JSON_KEYS:
                iv = _parse_pos_int(int(v))
                if iv > 0 and not (kind == "video" and iv < 256):
                    sizes.append(iv)
            continue
        if not isinstance(v, str):
            continue
        sv = _clean_ctrl(v)
        if not sv:
            continue
        if kl in _EXTRA_HASH_JSON_KEYS:
            for m in HEX32_FIND_RE.findall(sv):
                _append_unique(hashes, m.lower())
        elif kl in _EXTRA_LOOKUP_JSON_KEYS:
            _append_unique(lookup_keys, sv)
            for m in HEX32_FIND_RE.findall(sv):
                _append_unique(hashes, m.lower())
        elif kl in _EXTRA_NAME_JSON_KEYS:
            if _is_media_filename(sv):
                _append_unique(names, _clean_filename(sv))
        elif kl in _EXTRA_SIZE_JSON_KEYS:
            iv = _parse_pos_int(sv)
            if iv > 0 and not (kind == "video" and iv < 256):
                sizes.append(iv)
        if kind == "voice" and kl in _EXTRA_VOICE_JSON_KEYS:
            if not _is_noise_string(sv) and not _is_media_filename(sv) and not _DIGITS_ONLY_RE.fullmatch(sv):
                _append_unique(transcripts, sv)


def _extract_voice_duration_secs(blob: bytes, _depth: int = 0) -> int:
    """从语音消息 Protobuf 的 f7 字段提取合理秒级时长（0 < secs <= 86400）。"""
    if _depth > 4 or not isinstance(blob, (bytes, bytearray)) or not blob:
        return 0
    fmap = pb.safe_fields_map(blob)
    if not fmap:
        return 0
    v = pb.first_int(fmap, 7)
    if 0 < v <= 86400:
        return int(v)
    for fno in sorted(fmap):
        for val in fmap[fno]:
            if isinstance(val, (bytes, bytearray)) and len(val) >= 2:
                sub_v = _extract_voice_duration_secs(bytes(val), _depth + 1)
                if 0 < sub_v <= 86400:
                    return sub_v
    return 0


def _format_voice_label(secs: int) -> str:
    return ("[语音 %d″]" % secs) if (0 < secs <= 86400) else "[语音]"


def _split_voice_text(text: str) -> Tuple[str, str]:
    cur = (text or "").strip()
    if not cur:
        return "", ""
    m = _VOICE_LABEL_RE.match(cur)
    if not m:
        return "", cur
    secs_s = m.group(1)
    hdr = _format_voice_label(int(secs_s)) if secs_s else "[语音]"
    return hdr, cur[m.end():].strip()


def _merge_voice_transcript(current_text: str, transcript: str) -> str:
    raw_lines = [_clean_ctrl(line) for line in str(transcript or "").splitlines()]
    clean_lines = [
        ln for ln in dict.fromkeys(raw_lines)
        if ln and not _is_noise_string(ln) and not _is_media_filename(ln) and not _DIGITS_ONLY_RE.fullmatch(ln)
    ]
    if not clean_lines:
        return current_text
    cur = (current_text or "").strip()
    hdr, body = _split_voice_text(cur)
    if not cur:
        return "[语音]\n" + "\n".join(clean_lines)
    if hdr:
        existing_lines = [ln.strip() for ln in body.splitlines() if ln.strip()] if body else []
        add_lines = [ln for ln in clean_lines if ln not in existing_lines and ln not in body]
        if not add_lines:
            return ("%s\n%s" % (hdr, body)) if body else hdr
        if body:
            return "%s\n%s\n%s" % (hdr, body, "\n".join(add_lines))
        return "%s\n%s" % (hdr, "\n".join(add_lines))
    existing_lines = [ln.strip() for ln in cur.splitlines() if ln.strip()]
    add_lines = [ln for ln in clean_lines if ln not in existing_lines and ln not in cur]
    if not add_lines:
        return cur
    return "%s\n%s" % (cur, "\n".join(add_lines))


def _merge_voice_text(old_text: str, new_text: str) -> str:
    """合并存量语音文本与新解析的时长/转文字，升级无时长前缀并保留已有内容。"""
    old_cur = (old_text or "").strip()
    new_cur = (new_text or "").strip()
    if not new_cur:
        return old_text
    old_hdr, old_body = _split_voice_text(old_cur)
    new_hdr, new_body = _split_voice_text(new_cur)
    old_has_dur = bool(old_hdr and old_hdr != "[语音]")
    new_has_dur = bool(new_hdr and new_hdr != "[语音]")
    if not new_has_dur and not new_body:
        return old_text
    if new_has_dur and not old_has_dur:
        final_hdr = new_hdr
    elif old_has_dur:
        final_hdr = old_hdr
    else:
        final_hdr = old_hdr or new_hdr or "[语音]"
    base = ("%s\n%s" % (final_hdr, old_body)) if old_body else final_hdr
    if new_body:
        return _merge_voice_transcript(base, new_body)
    return base


_INFO_EXTRAS_META_FNOS = frozenset({1, 2, 3, 4, 5, 57})


def _extract_pb_voice_transcript(raw_bytes: bytes) -> List[str]:
    """从语音消息 Protobuf extra（如 Info.db :: MESSAGE.extras）精准提取转写文本，拦截非转写元数据信封。"""
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        return []
    fmap = pb.safe_fields_map(bytes(raw_bytes))
    if not fmap:
        return []

    # 1) 优先提取结构化转写 f20 -> f7（天然剔除外层 f4 发送者姓名与 f20.f1 任务串）
    if 20 in fmap:
        f20_out: List[str] = []
        for v20 in fmap[20]:
            if not isinstance(v20, (bytes, bytearray)) or not v20:
                continue
            sub20 = pb.safe_fields_map(bytes(v20))
            if not sub20:
                continue
            for v7 in sub20.get(7, []):
                s = pb.decode_utf8(v7)
                if not s:
                    continue
                cs = _clean_ctrl(s)
                if cs and not _is_noise_string(cs) and not _is_media_filename(cs) and not _DIGITS_ONLY_RE.fullmatch(cs):
                    _append_unique(f20_out, cs)
        if f20_out:
            return f20_out
        if (57 in fmap) or (3 in fmap and 4 in fmap and any(isinstance(v, int) for v in fmap[3])):
            return []

    # 2) 拦截非转写元数据信封（Info.db :: MESSAGE.extras 未转写元数据或主库 extra_content 高字段号信封）
    if 20 not in fmap:
        if 57 in fmap:
            return []
        if (
            3 in fmap
            and 4 in fmap
            and any(isinstance(v, int) for v in fmap[3])
            and set(fmap.keys()).issubset(_INFO_EXTRAS_META_FNOS)
        ):
            return []
        if all(fno >= 1000 for fno in fmap):
            return []

    # 3) 其余自定义/单字段转写 Protobuf 回退走 _deep_pb_strings
    out: List[str] = []
    for s in _deep_pb_strings(bytes(raw_bytes)):
        if s and not _is_noise_string(s) and not _is_media_filename(s) and not _DIGITS_ONLY_RE.fullmatch(s):
            _append_unique(out, s)
    return out


def _apply_raw_extra(out: Dict[str, Any], ctype: int, raw_extra: Any) -> None:
    if raw_extra is None:
        return
    if isinstance(raw_extra, (list, tuple)):
        for item in raw_extra:
            if item is not None:
                _apply_raw_extra(out, ctype, item)
        return
    if isinstance(raw_extra, str):
        raw_str = _sanitize_surrogates(raw_extra)
        raw_bytes = raw_str.encode("utf-8", "replace")
    elif isinstance(raw_extra, (bytes, bytearray)):
        raw_bytes = bytes(raw_extra)
        raw_str = pb.decode_utf8(raw_bytes, min_ratio=0.85) or ""
    elif isinstance(raw_extra, memoryview):
        raw_bytes = raw_extra.tobytes()
        raw_str = pb.decode_utf8(raw_bytes, min_ratio=0.85) or ""
    else:
        return

    if not raw_bytes:
        return

    kind = str(out.get("kind") or "")
    is_voice = (ctype in (16, 7)) or (kind == "voice")
    is_media = kind in ("image", "video", "file", "voice", "emoji")
    if not is_voice and not is_media:
        return

    hashes: List[str] = []
    lookup_keys: List[str] = []
    names: List[str] = []
    sizes: List[int] = []
    transcripts: List[str] = []

    stripped = raw_str.strip() if raw_str else ""

    # 1) JSON 形态（纯 JSON 或内嵌 JSON）
    jobj: Optional[Dict[str, Any]] = None
    if stripped.startswith("{") and len(stripped) <= _JSON_MAX_TOTAL_BYTES:
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                jobj = _sanitize_json_obj(parsed)
        except Exception:  # noqa: BLE001
            jobj = None
    if jobj is None and b"{" in raw_bytes:
        jobj = _extract_embedded_json(raw_bytes)
    if jobj is not None:
        _extract_from_extra_json(jobj, "voice" if is_voice else kind, hashes, lookup_keys, names, sizes, transcripts)

    # 2) XML 形态
    if stripped and _looks_like_xml_message(stripped, strict_for_text=False):
        xml_m = _collect_xml_media_fields(None, stripped, "image" if kind == "emoji" else kind)
        if xml_m:
            for h in xml_m.get("hashes") or ():
                _append_unique(hashes, h)
            for lk in xml_m.get("lookup_keys") or ():
                _append_unique(lookup_keys, lk)
            if xml_m.get("name"):
                _append_unique(names, xml_m["name"])
            if xml_m.get("size"):
                sizes.append(int(xml_m["size"]))
        if is_voice:
            for _tag, val in _extract_xml_tags_linear(stripped, ("voicetrans", "translate", "transcript", "text", "content", "result")):
                vc = _clean_ctrl(html.unescape(_XML_TAG_STRIP_RE.sub("", _expand_cdata(val))))
                if vc and not _is_noise_string(vc) and not _is_media_filename(vc) and not _DIGITS_ONLY_RE.fullmatch(vc):
                    _append_unique(transcripts, vc)
    elif raw_bytes:
        # 3) Protobuf / 字节流形态
        if jobj is None and pb.looks_like_pb(raw_bytes):
            pb_medias = extract_media_list(raw_bytes, default_kind="image" if kind == "emoji" else kind)
            for pm in pb_medias:
                for h in pm.get("hashes") or ():
                    _append_unique(hashes, h)
                for lk in pm.get("lookup_keys") or ():
                    _append_unique(lookup_keys, lk)
                if pm.get("name"):
                    _append_unique(names, pm["name"])
                if pm.get("size"):
                    sizes.append(int(pm["size"]))
            if is_voice:
                for s in _extract_pb_voice_transcript(raw_bytes):
                    _append_unique(transcripts, s)
        else:
            # 普通文本或裸字节兜底
            for m in HEX32_FIND_RE.findall(raw_bytes.decode("latin-1", "ignore")):
                _append_unique(hashes, m.lower())
            for u in _extract_raw_urls_in_bytes(raw_bytes):
                _append_unique(lookup_keys, u)
            if is_voice and stripped and jobj is None and not stripped.startswith("<"):
                cs = _clean_ctrl(stripped)
                if cs and not _is_noise_string(cs) and not _is_media_filename(cs) and not _DIGITS_ONLY_RE.fullmatch(cs):
                    _append_unique(transcripts, cs)

    # 合并媒体补充特征
    if is_media and (hashes or lookup_keys or names or sizes):
        media_items = out.setdefault("media_items", [])
        if not media_items:
            media_items.append({
                "name": names[0] if names else "",
                "kind": "image" if kind == "emoji" else kind,
                "size": sizes[0] if sizes else 0,
                "hashes": list(hashes),
                "url": "",
                "lookup_keys": list(lookup_keys),
            })
        else:
            target = media_items[0]
            target.setdefault("hashes", [])
            target.setdefault("lookup_keys", [])
            for h in hashes:
                _append_unique(target["hashes"], h)
            for lk in lookup_keys:
                _append_unique(target["lookup_keys"], lk)
            if not target.get("name") and names:
                target["name"] = names[0]
            if not target.get("size") and sizes:
                target["size"] = sizes[0]
        if not out.get("title") and names:
            out["title"] = names[0]

    # 合并语音转文字
    if is_voice and transcripts:
        out["text"] = _merge_voice_transcript(out.get("text") or "[语音]", "\n".join(transcripts))


def _finalize_result(out: Dict[str, Any], ctype: int = 0, raw_extra: Any = None) -> Dict[str, Any]:
    if raw_extra is not None:
        _apply_raw_extra(out, ctype, raw_extra)
    out["text"] = _sanitize_surrogates(out.get("text") or "")
    out["title"] = _sanitize_surrogates(out.get("title") or "")
    out["quoted"] = _sanitize_surrogates(out.get("quoted") or "")
    out["url"] = _clean_public_url(out.get("url") or "")
    return out


# ------------------------------------------------------------------ 顶层统一入口

def parse_message(ctype: int, raw_content: Any, raw_extra: Any = None) -> Dict[str, Any]:
    """解析单条企业微信消息，输出统一字典结构。"""
    out: Dict[str, Any] = {
        "kind": "other",
        "text": "",
        "url": "",
        "title": "",
        "quoted": "",
        "media_items": [],
        "record": None,
    }
    if raw_content is None:
        out["kind"] = "system"
        return out

    if isinstance(raw_content, str):
        blob = _sanitize_surrogates(raw_content).encode("utf-8", "replace")
    elif isinstance(raw_content, (bytes, bytearray)):
        blob = bytes(raw_content)
    elif isinstance(raw_content, memoryview):
        blob = raw_content.tobytes()
    else:
        out["kind"] = "system"
        return out

    if not blob:
        out["kind"] = "system"
        return out

    # 处理外层被十六进制 ASCII 包裹的情况（仅高置信结构才解包，保护 SHA/MD5/UUID/长数字文本）
    if len(blob) >= 32 and len(blob) % 2 == 0 and _ASCII_HEX_BYTES_RE.fullmatch(blob):
        try:
            decoded = bytes.fromhex(blob.decode("ascii"))
        except ValueError:
            decoded = b""
        if decoded:
            if ctype in (0, 2, 80):
                if _is_forward_card_blob(decoded) or _is_strict_xml_doc(decoded):
                    blob = decoded
            else:
                if _is_forward_card_blob(decoded) or _is_strict_xml_doc(decoded) or _is_plausible_pb(decoded):
                    blob = decoded

    # 1) 合并转发聊天记录 / 图文混排多子项卡片（支持任意层嵌套）
    if ctype in (4, 123) or _is_forward_card_blob(blob):
        fb_title = "图文消息" if ctype == 123 else "聊天记录"
        rec = _parse_forward_tree(blob, fallback_title=fb_title)
        if rec and rec.get("items"):
            items = rec["items"]
            # 特判：ct=123 图文混排若只有单张图 + 文字，直接扁平化为带文字的图片气泡，浏览更直观
            if ctype == 123 and len(items) == 1 and items[0].get("kind") == "image" and items[0].get("media_meta"):
                out["kind"] = "image"
                out["text"] = items[0].get("text") or "[图片]"
                out["title"] = items[0].get("title") or ""
                out["url"] = _clean_public_url(items[0].get("url") or "")
                out["media_items"] = [items[0]["media_meta"]]
                return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)
            out["kind"] = "record"
            out["title"] = rec["title"]
            out["record"] = rec
            out["text"] = format_record_summary(rec)
            return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    # 2) 纯 UTF-8 / XML 形态
    direct_str = pb.decode_utf8(blob, min_ratio=0.95)
    if direct_str is not None and (blob[0] >= 0x20 or direct_str.lstrip().startswith("<")):
        stripped = _sanitize_surrogates(direct_str).strip()
        if _looks_like_xml_message(stripped, strict_for_text=(ctype in (0, 2, 80))):
            kind, txt, url, xml_title, xml_medias = _parse_xml_message_full(stripped)
            out["kind"] = kind
            out["text"] = txt
            out["url"] = _clean_public_url(url)
            if xml_title:
                out["title"] = xml_title
            if xml_medias:
                out["media_items"] = xml_medias
            return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)
        if (
            (ctype in SYSTEM_CTYPES and _GROUP_UID_LIST_RE.fullmatch(stripped))
            or (ctype != 0 and _LONG_UID_LIST_RE.fullmatch(stripped))
        ):
            out["kind"] = "system"
            out["text"] = "[群成员变动]"
            return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)
        is_json_card = (ctype == 13 or ctype in CARD_CTYPES) and stripped.startswith("{")
        if not is_json_card and (ctype in (0, 2, 80) or not pb.looks_like_pb(blob)):
            out["kind"] = "system" if ctype in SYSTEM_CTYPES else "text"
            out["text"] = stripped
            urls = extract_urls(stripped)
            if urls:
                out["url"] = urls[0]
            return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    # 3) 图片 / 文件 / 视频 / 语音 / 表情
    if ctype in (14, 101):
        medias = extract_media_list(blob, default_kind="image")
        out["kind"] = "image"
        out["media_items"] = medias
        out["title"] = medias[0]["name"] if (medias and medias[0].get("name")) else ""
        out["text"] = "[图片]"
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    if ctype in (15, 20, 102):
        medias = extract_media_list(blob, default_kind="file")
        fname = medias[0]["name"] if (medias and medias[0].get("name")) else ""
        if not fname:
            cands = [s for s in _deep_pb_strings(blob) if _is_media_filename(s)]
            fname = _clean_filename(cands[0]) if cands else ""
            if fname and medias and not medias[0].get("name"):
                medias[0]["name"] = fname
        out["kind"] = "file"
        out["title"] = fname or "未命名文件"
        out["text"] = "[文件] " + out["title"]
        out["media_items"] = medias
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    if ctype in (23, 103):
        medias = extract_media_list(blob, default_kind="video")
        out["kind"] = "video"
        out["media_items"] = medias
        out["text"] = "[视频]"
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    if ctype in (16, 7):
        medias = extract_media_list(blob, default_kind="voice")
        strs = [s for s in _deep_pb_strings(blob) if not _is_media_filename(s)]
        trans = "\n".join(strs).strip()
        secs = _extract_voice_duration_secs(blob)
        label = _format_voice_label(secs)
        out["kind"] = "voice"
        out["media_items"] = medias
        out["text"] = ("%s\n%s" % (label, trans)) if trans else label
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    if ctype == 29:
        out["kind"] = "emoji"
        out["text"] = "[表情]"
        out["media_items"] = extract_media_list(blob, default_kind="image")
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    # 4) 引用回复（ct=36）
    if ctype == 36:
        strs = _deep_pb_strings(blob)
        out["kind"] = "quote"
        if len(strs) >= 2:
            # 企微引用消息通常包含被引用摘要与回复正文
            out["quoted"] = "：".join(strs[:-1])[:300]
            out["text"] = strs[-1]
        elif strs:
            out["text"] = strs[0]
        else:
            out["text"] = "[引用回复]"
        urls = extract_urls(out["text"])
        if urls:
            out["url"] = urls[0]
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    # 5) 在线文档链接（ct=13）与各类应用/会议卡片
    if ctype == 13 or ctype in CARD_CTYPES:
        jobj = _extract_embedded_json(blob)
        jtitle = ""
        if jobj:
            for k in ("card_title", "main_title", "title", "doc_title"):
                v = jobj.get(k)
                if isinstance(v, dict) and isinstance(v.get("title"), str) and v["title"].strip():
                    jtitle = _clean_ctrl(v["title"])
                    break
                if isinstance(v, str) and v.strip():
                    jtitle = _clean_ctrl(v)
                    break
        all_pb_strs = _deep_pb_strings(blob)
        strs = [s for s in all_pb_strs if not s.startswith("{")]
        url = _extract_url_from_json(jobj)
        if not url:
            for s in all_pb_strs:
                us = extract_urls(s, skip_cdn=True)
                if us:
                    url = us[0]
                    break
        if not url:
            url = _first_url_in_bytes(blob)
        url = sanitize_http_url(url)

        title = jtitle or (strs[0] if strs else "")
        desc_cands = [
            s for s in strs
            if s != title and not s.lower().startswith(("http://", "https://"))
        ]
        desc = "\n".join(desc_cands[:2])
        tag = "[文档] " if ctype == 13 else ("[链接] " if url else "[卡片] ")
        out["kind"] = "link" if url else "app"
        out["title"] = title[:160]
        out["url"] = url
        body = tag + (title or "应用卡片")
        if desc:
            body += "\n" + desc[:400]
        out["text"] = body.strip()
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    # 6) 位置 / 通话 / 系统与通用 Protobuf 文本兜底
    if ctype == 6:
        strs = _deep_pb_strings(blob)
        if strs and any(k in "".join(strs) for k in ("省", "市", "区", "路", "街", "号")):
            out["kind"] = "location"
            out["text"] = "[位置] " + " ".join(strs[:2])
            return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    if ctype == 40:
        out["kind"] = "system"
        out["text"] = "[音视频通话]"
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    # 检查未知类型里是否实际携带了媒体 payload
    medias = extract_media_list(blob)
    if medias and medias[0].get("name"):
        m0 = medias[0]
        out["kind"] = m0["kind"]
        out["title"] = m0["name"]
        out["media_items"] = medias
        prefix = {"image": "[图片]", "video": "[视频]", "voice": "[语音]"}.get(m0["kind"], "[文件]")
        out["text"] = ("%s %s" % (prefix, m0["name"])).strip()
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    txt = _extract_layered_text(blob).strip()
    if txt:
        out["kind"] = "system" if ctype in SYSTEM_CTYPES else "text"
        out["text"] = txt
        urls = extract_urls(txt)
        if urls:
            out["url"] = urls[0]
        return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)

    out["kind"] = "system" if ctype in SYSTEM_CTYPES else "other"
    out["text"] = "[系统通知]" if ctype in SYSTEM_CTYPES else ("[消息 type=%s]" % ctype)
    return _finalize_result(out, ctype=ctype, raw_extra=raw_extra)
