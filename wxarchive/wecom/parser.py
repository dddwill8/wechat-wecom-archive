"""企业微信（macOS 5.x）消息体解析器。

支持将 ``message.db`` / ``Info.db`` 中的混合编码（UTF-8 文本、XML、多层 Protobuf、内嵌 JSON 卡片）
统一解析为与个人微信 ``wxarchive.parser`` 兼容的归一化结构，其中：
- 合并转发聊天记录（``ct=4`` 及任意层嵌套子转发卡片）与多图混排（``ct=123``）直接还原为
  树形 ``record`` 对象（``{"title": ..., "items": [...]}``），无缝驱动前端多层弹窗与 Markdown 导出；
- 图片/文件/视频/语音提取原始文件名、字节大小与全部 32 位 MD5 hash，交由 ``WeComMediaIndex`` 精准定位。
"""
from __future__ import annotations

import datetime
import html
import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Set, Tuple

from . import pb
from ..parser import sanitize_http_url

URL_RE = re.compile(
    r"https?://[^\s\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\u2014\u2018-\u201d\u2026<>\"'`]+",
    re.I,
)
HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
HEX32_FIND_RE = re.compile(r"[0-9a-fA-F]{32}")
NAME_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,12}$")

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".svg"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".webm", ".avi"}
VOICE_EXTS = {".amr", ".silk", ".mp3", ".wav", ".m4a", ".ogg"}

CARD_CTYPES = {
    10, 21, 22, 31, 35, 81, 105, 145, 221,
    516, 561, 565, 570, 573, 579, 580, 581, 582,
}
SYSTEM_CTYPES = {
    38, 501, 503, 671, 132,
    1001, 1002, 1004, 1006, 1011, 1017, 1018, 1022, 1051, 1052, 1055, 1073,
}

_FWD_TEXT_FIELDS = (101, 102, 105, 107)
_MAX_CARD_DEPTH = 8


def extract_urls(text: str, skip_cdn: bool = True) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    for raw_u in URL_RE.findall(text):
        u = raw_u.rstrip(").,;!?]\"'")
        if skip_cdn and any(x in u.lower() for x in ("wwcdn.weixin", "qlogo.cn", "qpic.cn")):
            continue
        if u and u not in out:
            out.append(u)
    return out


def _first_url_in_bytes(raw: bytes) -> str:
    try:
        s = raw.decode("latin-1", "ignore")
    except Exception:  # noqa: BLE001
        return ""
    urls = extract_urls(s, skip_cdn=True)
    return urls[0] if urls else ""


def _clean_filename(name: str) -> str:
    text = (name or "").strip()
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
    if not stem or re.fullmatch(r"[0-9a-fA-F]{32,}", stem):
        return False
    return True


def _is_noise_string(text: str) -> bool:
    """过滤 Protobuf 中的内部 ID 串、CDN 图片链接、长 Base64/Hex 令牌，保留短数字聊天正文。"""
    s = (text or "").strip()
    if not s:
        return True
    if s.startswith(("http://", "https://")) and any(x in s.lower() for x in ("qlogo.cn", "qpic.cn", "wwcdn.")):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{24,}", s):
        return True
    if re.fullmatch(r"[A-Za-z0-9+/=_\-]{28,}", s) and not re.search(r"[\u4e00-\u9fff]", s):
        return True
    if re.fullmatch(r"\d{12,25}(?:[;,]\s*\d{12,25})*", s):
        return True
    if s.startswith(("/var/", "/private/", "file://")) or "Containers/Data/Application" in s:
        return True
    return False


def _clean_ctrl(s: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s or "").strip()


# ------------------------------------------------------------------ 媒体 Payload 提取

def _parse_media_payload(blob: bytes, default_kind: str = "") -> Optional[Dict[str, Any]]:
    """从单层媒体 Protobuf 块提取 {name, kind, size, hashes, url}。"""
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

    size = pb.first_int(fmap, 4) or pb.first_int(fmap, 19) or pb.first_int(fmap, 5)
    if size < 0 or size > 20 * 1024 * 1024 * 1024:
        size = 0

    hashes: List[str] = []
    for fno in (10, 8, 30, 31, 9, 12):
        for v in fmap.get(fno, []):
            s = pb.decode_utf8(v)
            if s and HEX32_RE.fullmatch(s.strip()):
                h = s.strip().lower()
                if h not in hashes:
                    hashes.append(h)

    url = ""
    for fno in (3, 26, 7):
        for v in fmap.get(fno, []):
            s = pb.decode_utf8(v)
            s_url = sanitize_http_url(s or "")
            if s_url:
                url = s_url
                break
        if url:
            break

    if not ((size > 0 and (fname or hashes)) or (fname and hashes)):
        return None

    ext = os.path.splitext(fname)[1].lower() if fname else ""
    if ext in IMAGE_EXTS:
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
    }


def extract_media_list(raw: bytes, default_kind: str = "") -> List[Dict[str, Any]]:
    """递归扫描一条非卡片消息中的全部媒体描述符。"""
    out: List[Dict[str, Any]] = []
    seen: Set[Tuple[int, Tuple[str, ...], str]] = set()

    def _walk(blob: bytes, depth: int) -> None:
        if depth > 7 or not blob or len(blob) > 2_000_000:
            return
        item = _parse_media_payload(blob, default_kind=default_kind)
        if item:
            sig = (item["size"], tuple(item["hashes"]), item["name"])
            if sig not in seen:
                seen.add(sig)
                out.append(item)
        fmap = pb.safe_fields_map(blob)
        for fno in sorted(fmap):
            for v in fmap[fno]:
                if isinstance(v, (bytes, bytearray)) and len(v) >= 16:
                    _walk(bytes(v), depth + 1)

    _walk(raw, 0)
    # 若未扫到结构化 payload，但本身明确是媒体消息，兜底收集全部 32 位 hex hash
    if not out and default_kind in ("image", "video", "file", "voice"):
        hs = list(dict.fromkeys(
            m.lower() for m in HEX32_FIND_RE.findall(raw.decode("latin-1", "ignore"))
        ))
        if hs:
            out.append({"name": "", "kind": default_kind, "size": 0, "hashes": hs, "url": ""})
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
                    if cleaned and not _is_noise_string(cleaned):
                        segments.append(cleaned)

    if segments:
        return "\n".join(dict.fromkeys(segments))
    return "\n".join(_deep_pb_strings(payload))


def _deep_pb_strings(blob: bytes, depth: int = 0) -> List[str]:
    if depth > 6 or not blob or len(blob) > 512_000:
        return []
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
            if not isinstance(v, (bytes, bytearray)) or not v:
                continue
            vb = bytes(v)
            # 若还能合法解析为嵌套消息，且包含子 bytes 字段，优先下钻去壳
            sub_map = pb.safe_fields_map(vb) if (vb[0] < 0x20 or not pb.decode_utf8(vb)) else {}
            if sub_map and any(isinstance(sv, (bytes, bytearray)) for vals in sub_map.values() for sv in vals):
                sub_strs = _deep_pb_strings(vb, depth + 1)
                if sub_strs:
                    out.extend(sub_strs)
                    continue
            s = pb.decode_utf8(vb)
            if s:
                cs = _clean_ctrl(s)
                if cs and not _is_noise_string(cs):
                    out.append(cs)
            elif len(vb) > 3:
                out.extend(_deep_pb_strings(vb, depth + 1))

    return list(dict.fromkeys(out))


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
        ts0 = pb.first_int(sf0, 2)
        return 1_350_000_000 < ts0 < 2_600_000_000
    return False


def _fmt_ts(ts: int) -> str:
    if ts <= 0:
        return ""
    if ts > 10 ** 12:
        ts //= 1000
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError):
        return ""


def _parse_forward_tree(blob: bytes, fallback_title: str = "聊天记录",
                        depth: int = 0, seen: Optional[Set[bytes]] = None) -> Optional[Dict[str, Any]]:
    """将企微合并转发 / 图文卡片递归解析为与 viewer.py 100% 兼容的树形 record 结构。"""
    if depth >= _MAX_CARD_DEPTH or not _is_forward_card_blob(blob):
        return None
    if seen is None:
        seen = set()
    sig = bytes(blob[:128]) + len(blob).to_bytes(4, "little")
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
        raw_ts = pb.first_int(sf, 2)
        if raw_ts > 10 ** 12:
            raw_ts //= 1000
        ts = raw_ts if 1_300_000_000 < raw_ts < 2_600_000_000 else 0
        time_str = _fmt_ts(ts)
        sub_ct = pb.first_int(sf, 5)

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

        # 2) 提取子消息中的媒体附件
        sub_medias: List[Dict[str, Any]] = []
        seen_m: Set[Tuple[int, Tuple[str, ...], str]] = set()
        for fno in sorted(sf):
            if fno in skip_fnos:
                continue
            for val in sf[fno]:
                if isinstance(val, (bytes, bytearray)) and len(val) >= 16:
                    m = _parse_media_payload(bytes(val))
                    if m:
                        msig = (m["size"], tuple(m["hashes"]), m["name"])
                        if msig not in seen_m:
                            seen_m.add(msig)
                            sub_medias.append(m)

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
        if sub_medias:
            for m_idx, m in enumerate(sub_medias):
                mk = m["kind"]
                mtitle = m["name"] or ""
                if mk == "file":
                    disp = "[文件] " + (mtitle or "未命名文件")
                elif mk == "video":
                    disp = "[视频]" + ((" " + mtitle) if mtitle else "")
                else:
                    disp = "[图片]"
                if m_idx == 0 and body_text and body_text != mtitle:
                    disp = body_text if mk == "image" else (disp + "\n" + body_text)
                indexed_items.append((ts, idx, {
                    "sender": sender,
                    "time": time_str,
                    "kind": mk,
                    "title": mtitle,
                    "text": disp,
                    "url": sanitize_http_url(m.get("url") or ""),
                    "media_meta": m,
                }))
        elif body_text and not nested_records:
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


def format_record_summary(rec: Dict[str, Any], indent: int = 0) -> str:
    """将树形 record 格式化为可读检索摘要（写入 messages.text 供 FTS5 全文搜索）。"""
    pad = "  " * indent
    title = rec.get("title") or "聊天记录"
    items = rec.get("items") or []
    lines = ["%s[聊天记录] %s（共 %d 条）" % (pad, title, len(items))]
    for it in items:
        who = it.get("sender") or ""
        head = ("%s  %s" % (pad, who)) if who else (pad + "  ")
        if it.get("kind") == "record" and it.get("record"):
            lines.append(head + "：")
            lines.append(format_record_summary(it["record"], indent + 1))
        else:
            body = (it.get("text") or "").replace("\n", " ")
            lines.append(("%s：%s" % (head, body)) if who else ("%s%s" % (head, body)))
    return "\n".join(lines)


# ------------------------------------------------------------------ XML / JSON 卡片解析

def _extract_embedded_json(blob: bytes) -> Optional[Dict[str, Any]]:
    idx = blob.find(b"{")
    while idx != -1:
        depth = 0
        in_str = False
        esc = False
        limit = min(len(blob), idx + 32768)
        for j in range(idx, limit):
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
            elif c == 0x7D:
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(blob[idx:j + 1].decode("utf-8", "replace"))
                        if isinstance(obj, dict):
                            return obj
                    except Exception:  # noqa: BLE001
                        break
        idx = blob.find(b"{", idx + 1)
    return None


def _parse_xml_message(xml_str: str) -> Tuple[str, str, str]:
    """解析 XML 消息，返回 (kind, text, url)，绝不把原始 XML 标签泄漏进正文。"""
    cleaned = re.sub(r"<\?xml[^>]*\?>", "", xml_str).strip()
    title, desc, url = "", "", ""
    try:
        root = ET.fromstring(cleaned)
        for t_tag in ("title", "nickname", "displayname"):
            node = root.find(".//" + t_tag)
            if node is not None and node.text and node.text.strip():
                title = html.unescape(node.text.strip())
                break
        for d_tag in ("des", "desc", "content", "text"):
            node = root.find(".//" + d_tag)
            if node is not None and node.text and node.text.strip():
                desc = html.unescape(node.text.strip())
                break
        u_node = root.find(".//url")
        if u_node is not None and u_node.text and u_node.text.strip():
            url = html.unescape(u_node.text.strip())
    except ET.ParseError:
        for tag, val in re.findall(r"<(title|des|content|url)[^>]*>(.*?)</\1>", cleaned, re.S):
            val_clean = html.unescape(re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", val, flags=re.S))
            val_clean = re.sub(r"<[^>]+>", "", val_clean).strip()
            if tag == "title" and not title:
                title = val_clean
            elif tag in ("des", "content") and not desc:
                desc = val_clean
            elif tag == "url" and not url:
                url = val_clean

    url = sanitize_http_url(url)

    low = cleaned.lower()
    if "<img" in low:
        return "image", "[图片]", ""
    if "<video" in low:
        return "video", "[视频]", ""
    if "<voice" in low:
        return "voice", "[语音]", ""
    if "<emoji" in low:
        return "emoji", "[表情]", ""
    if "<location" in low:
        return "location", "[位置] " + " ".join(x for x in (title, desc) if x), ""
    if "<sysmsg" in low or "<revoke" in low:
        body = desc or title or re.sub(r"<[^>]+>", " ", cleaned).strip()
        return "system", re.sub(r"\s+", " ", body)[:300] or "[系统消息]", ""
    if url or "<appmsg" in low:
        body = ("[链接] " if url else "[卡片] ") + (title or desc or "应用消息")
        if title and desc and desc != title and "<" not in desc:
            body += "\n" + desc[:300]
        return ("link" if url else "app"), body.strip(), url
    plain = re.sub(r"<[^>]+>", " ", cleaned)
    plain = html.unescape(re.sub(r"\s+", " ", plain)).strip()
    return "text", (plain[:1000] if plain else "[消息]"), url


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

    blob = raw_content.encode("utf-8", "replace") if isinstance(raw_content, str) else bytes(raw_content)
    if not blob:
        out["kind"] = "system"
        return out

    # 处理外层被十六进制 ASCII 包裹的情况
    if len(blob) >= 32 and len(blob) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", blob):
        try:
            blob = bytes.fromhex(blob.decode("ascii"))
        except ValueError:
            pass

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
                out["media_items"] = [items[0]["media_meta"]]
                return out
            out["kind"] = "record"
            out["title"] = rec["title"]
            out["record"] = rec
            out["text"] = format_record_summary(rec)
            return out

    # 2) 纯 UTF-8 / XML 形态
    direct_str = pb.decode_utf8(blob, min_ratio=0.95)
    if direct_str is not None and (blob[0] >= 0x20 or direct_str.lstrip().startswith("<")):
        stripped = direct_str.strip()
        if stripped.startswith("<") and ">" in stripped:
            kind, txt, url = _parse_xml_message(stripped)
            out["kind"] = kind
            out["text"] = txt
            out["url"] = sanitize_http_url(url)
            return out
        if ctype in (0, 2, 80) or not pb.looks_like_pb(blob):
            if re.fullmatch(r"\d+(?:;\d+){2,}", stripped):
                out["kind"] = "system"
                out["text"] = "[群成员变动]"
                return out
            out["kind"] = "system" if ctype in SYSTEM_CTYPES else "text"
            out["text"] = stripped
            urls = extract_urls(stripped)
            if urls:
                out["url"] = urls[0]
            return out

    # 3) 图片 / 文件 / 视频 / 语音 / 表情
    if ctype in (14, 101):
        medias = extract_media_list(blob, default_kind="image")
        out["kind"] = "image"
        out["media_items"] = medias
        out["title"] = medias[0]["name"] if (medias and medias[0].get("name")) else ""
        out["text"] = "[图片]"
        return out

    if ctype in (15, 20):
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
        return out

    if ctype in (23, 103):
        medias = extract_media_list(blob, default_kind="video")
        out["kind"] = "video"
        out["media_items"] = medias
        out["text"] = "[视频]"
        return out

    if ctype in (16, 7):
        medias = extract_media_list(blob, default_kind="voice")
        strs = [s for s in _deep_pb_strings(blob) if not _is_media_filename(s)]
        trans = "\n".join(strs).strip()
        out["kind"] = "voice"
        out["media_items"] = medias
        out["text"] = ("[语音]\n" + trans) if trans else "[语音]"
        return out

    if ctype == 29:
        out["kind"] = "emoji"
        out["text"] = "[表情]"
        out["media_items"] = extract_media_list(blob, default_kind="image")
        return out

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
        return out

    # 5) 在线文档链接（ct=13）与各类应用/会议卡片
    if ctype == 13 or ctype in CARD_CTYPES:
        jobj = _extract_embedded_json(blob)
        jtitle = ""
        if jobj:
            for k in ("card_title", "main_title", "title", "doc_title"):
                v = jobj.get(k)
                if isinstance(v, dict) and v.get("title"):
                    jtitle = str(v["title"]).strip()
                    break
                if isinstance(v, str) and v.strip():
                    jtitle = v.strip()
                    break
        strs = [s for s in _deep_pb_strings(blob) if not s.startswith("{")]
        url = _first_url_in_bytes(blob)
        title = jtitle or (strs[0] if strs else "")
        desc = "\n".join(s for s in strs[1:3] if s != title and not s.startswith("http"))
        tag = "[文档] " if ctype == 13 else ("[链接] " if url else "[卡片] ")
        out["kind"] = "link" if url else "app"
        out["title"] = title[:160]
        out["url"] = sanitize_http_url(url)
        body = tag + (title or "应用卡片")
        if desc:
            body += "\n" + desc[:400]
        out["text"] = body.strip()
        return out

    # 6) 位置 / 通话 / 系统与通用 Protobuf 文本兜底
    if ctype == 6:
        strs = _deep_pb_strings(blob)
        if strs and any(k in "".join(strs) for k in ("省", "市", "区", "路", "街", "号")):
            out["kind"] = "location"
            out["text"] = "[位置] " + " ".join(strs[:2])
            return out

    if ctype == 40:
        out["kind"] = "system"
        out["text"] = "[音视频通话]"
        return out

    # 检查未知类型里是否实际携带了媒体 payload
    medias = extract_media_list(blob)
    if medias and medias[0].get("name"):
        m0 = medias[0]
        out["kind"] = m0["kind"]
        out["title"] = m0["name"]
        out["media_items"] = medias
        prefix = {"image": "[图片]", "video": "[视频]", "voice": "[语音]"}.get(m0["kind"], "[文件]")
        out["text"] = ("%s %s" % (prefix, m0["name"])).strip()
        return out

    txt = _extract_layered_text(blob).strip()
    if txt:
        out["kind"] = "system" if ctype in SYSTEM_CTYPES else "text"
        out["text"] = txt
        urls = extract_urls(txt)
        if urls:
            out["url"] = urls[0]
        return out

    out["kind"] = "system" if ctype in SYSTEM_CTYPES else "other"
    out["text"] = "[系统通知]" if ctype in SYSTEM_CTYPES else ("[消息 type=%s]" % ctype)
    return out
