"""消息解析：把微信的 local_type + XML 正文，归一化成结构化字段。

微信 4.x 的 local_type 是高 32 位子类型 + 低 32 位主类型，例如
``25769803825 == 0x6_00000031``：主类型 49（appmsg 卡片），子类型 6。
卡片内部还有 <appmsg><type> 区分文件 / 链接 / 小程序 / 引用……

输出统一为 dict，交给 archive 入库；这样以后微信改字段，只需要改这一层。
"""
from __future__ import annotations

import html
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
from xml.parsers import expat

URL_RE = re.compile(
    r"https?://[^\s\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\u2014\u2018-\u201d\u2026<>\"'`]+",
    re.I,
)
_UNSAFE_URL_RE = re.compile(r"[\x00-\x20\x7f\s<>\"'`\\]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BR_RE = re.compile(r"<br\s*/?>", re.I)
_XML_TAG_RE = re.compile(r"<(?:/?[A-Za-z_][^<>]*|\?[^<>]*\?)>")
_WECHAT_INLINE_TAG_RE = re.compile(r"</?(?:a|_wc_custom_link_)\b[^<>]*>", re.I)
_XML_DECL_RE = re.compile(r"<\?xml[^<>?]*\?>", re.I)
_VOICE_LEN_RE = re.compile(r"^[0-9]{1,12}\Z")
_WECHAT_INTERNAL_SENDER_RE = re.compile(
    r"^(?:wxid_[A-Za-z0-9_-]{4,64}|gh_[A-Za-z0-9_-]{4,64}|[A-Za-z0-9._-]{1,64}@openim)\Z"
)
_SENDER_PREFIX_BAD_RE = re.compile(r'[\s:/<>"`]')
_SYSMSG_TMPL_VAR_RE = re.compile(r"\$([A-Za-z0-9_.-]{1,64})\$")
BAD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
BAD_AMP_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);)")

_MAX_RECORD_DEPTH = 10

# 卡片子类型
APP_FILE = "6"
APP_LINK = "5"
APP_RECORD = "19"
APP_QUOTE = "57"
APP_MINIPROG = "33"
APP_CHANNEL = "51"
APP_MUSIC = "3"
APP_REDPACKET = "2001"

MAIN_TEXT = 1
MAIN_IMAGE = 3
MAIN_VOICE = 34
MAIN_CONTACT_CARD = 42
MAIN_VIDEO = 43
MAIN_EMOJI = 47
MAIN_LOCATION = 48
MAIN_APPMSG = 49
MAIN_VOIP = 50
MAIN_SYSTEM = 10000


def _sanitize_surrogates(s: object) -> str:
    """将非字符串兜底为空串，并把孤立 UTF-16 代理对替换为 U+FFFD。"""
    if not isinstance(s, str) or not s:
        return ""
    return _SURROGATE_RE.sub("\ufffd", s)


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


def strip_tags(s: str) -> str:
    """富文本 / 系统消息去标签：先线性展开 CDATA，再以无回溯正则剥离标签。"""
    if not s:
        return ""
    if "<![CDATA[" in s:
        s = _expand_cdata(s)
    if "<" in s:
        s = _BR_RE.sub("\n", s)
        s = _XML_TAG_RE.sub("", s)
    return html.unescape(s).strip()


def _clean_wechat_text(s: str) -> str:
    """纯文本消息清洗：仅剥离微信内联标签（a / _wc_custom_link_ / br），保真泛型/不等式/颜文字与字面实体。"""
    if not s:
        return ""
    if "<" in s:
        s = _BR_RE.sub("\n", s)
        s = _WECHAT_INLINE_TAG_RE.sub("", s)
    return s.strip()


def strip_sender_prefix(
    content: str,
    sender: str = "",
    is_group: bool = False,
    known_users: Optional[Set[str]] = None,
) -> Tuple[str, str]:
    """零误伤剥离微信群聊消息头部的 `<sender>:\n` 发送者前缀，返回 `(prefix_sender, body)`。"""
    if not isinstance(content, str) or not content:
        return "", ""
    nl = content.find("\n", 0, 98)
    if nl <= 0:
        return "", content
    if nl >= 2 and content[nl - 2:nl] == ":\r":
        head = content[:nl - 2]
    elif content[nl - 1] == ":":
        head = content[:nl - 1]
    else:
        return "", content
    if not head or head.endswith("@chatroom") or _SENDER_PREFIX_BAD_RE.search(head):
        return "", content
    if sender and head == sender:
        return head, content[nl + 1:]
    if is_group and (
        (known_users and head in known_users)
        or bool(_WECHAT_INTERNAL_SENDER_RE.match(head))
    ):
        return head, content[nl + 1:]
    return "", content


def sanitize_http_url(url: object) -> str:
    """去首尾空白后严格校验 http/https URL，拒绝危险字符、空 host 与非法端口；保留原串大小写。"""
    if not isinstance(url, str):
        return ""
    u = url.strip()
    if not u:
        return ""
    if _UNSAFE_URL_RE.search(u):
        return ""
    try:
        sp = urlsplit(u)
    except ValueError:
        return ""
    if sp.scheme.lower() not in ("http", "https"):
        return ""
    if not sp.hostname:
        return ""
    try:
        port = sp.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    return u


def extract_urls(text: str) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    for u in URL_RE.findall(text):
        # 句末标点别带进去，再统一过安全 URL 校验
        cleaned = sanitize_http_url(u.rstrip(").,;!?]\"'"))
        if cleaned:
            out.append(cleaned)
    return out


def _normalize_local_type(local_type: object) -> int:
    if isinstance(local_type, bool):
        return 0
    if isinstance(local_type, int):
        return local_type & 0xFFFFFFFF
    try:
        return int(local_type) & 0xFFFFFFFF  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def parse(local_type: int, content: str, packed: bytes = b"") -> Dict:
    """返回 {kind, text, url, title, md5, quoted, appmsg_type}"""
    main = _normalize_local_type(local_type)
    out: Dict = {"kind": "other", "text": "", "url": "", "title": "",
                 "md5": "", "quoted": "", "appmsg_type": ""}
    content = _sanitize_surrogates(content)
    if isinstance(packed, memoryview):
        packed = packed.tobytes()
    elif not isinstance(packed, (bytes, bytearray)):
        packed = b""

    if main == MAIN_TEXT:
        out["kind"] = "text"
        body_raw, ref_xml = _split_refermsg(content)
        out["text"] = _clean_wechat_text(body_raw)
        urls = extract_urls(out["text"])
        if urls:
            out["url"] = urls[0]
        if ref_xml:
            quoted = _parse_refermsg(ref_xml)
            if quoted:
                out["quoted"] = quoted
        if not out["text"] and out["quoted"]:
            out["kind"] = "quote"
            out["text"] = out["quoted"]
        return out

    if main == MAIN_IMAGE:
        out["kind"] = "image"
        root = _parse_xml_lenient(content)
        out["md5"] = _xml_attr(content, "img", "md5", root=root) or ""
        out["hdmd5"] = _xml_attr(content, "img", "hdmd5", root=root) or ""
        out["text"] = "[图片]" + ("" if out["md5"] else "（无 md5）")
        return out

    if main == MAIN_VOICE:
        out["kind"] = "voice"
        root = _parse_xml_lenient(content)
        raw_ms = (_xml_attr(content, "voicemsg", "voicelength", root=root) or "").strip()
        secs = "0"
        if _VOICE_LEN_RE.match(raw_ms):
            try:
                ms = int(raw_ms)
                secs = str((ms + 500) // 1000)
            except (ValueError, OverflowError):
                secs = "0"
        trans = _extract_voice_transcript(packed)
        out["text"] = ("[语音 %s″]\n%s" % (secs, trans)) if trans else ("[语音 %s″]" % secs)
        return out

    if main == MAIN_VIDEO:
        out["kind"] = "video"
        root = _parse_xml_lenient(content)
        out["md5"] = _xml_attr(content, "videomsg", "md5", root=root) or ""
        out["text"] = "[视频]"
        return out

    if main == MAIN_EMOJI:
        out["kind"] = "emoji"
        root = _parse_xml_lenient(content)
        out["md5"] = _xml_attr(content, "emoji", "md5", root=root) or ""
        out["text"] = "[表情]"
        return out

    if main == MAIN_LOCATION:
        out["kind"] = "location"
        root = _parse_xml_lenient(content)
        label = ""
        poiname = ""
        if root is not None:
            loc_el = root if root.tag == "location" else root.find(".//location")
            if loc_el is not None:
                label = (loc_el.attrib.get("label") or "").strip() or _child_text(loc_el, "label")
                poiname = (loc_el.attrib.get("poiname") or "").strip() or _child_text(loc_el, "poiname")
            if not label:
                label = _child_text(root, ".//label")
            if not poiname:
                poiname = _child_text(root, ".//poiname")
        else:
            label = (_xml_attr(content, "location", "label") or _find_safe_linear(content, "label") or "").strip()
            poiname = (_xml_attr(content, "location", "poiname") or _find_safe_linear(content, "poiname") or "").strip()
        parts: List[str] = []
        for p in (label, poiname):
            if p and p not in parts:
                parts.append(p)
        out["text"] = ("[位置] " + " ".join(parts)) if parts else "[位置]"
        return out

    if main == MAIN_CONTACT_CARD:
        out["kind"] = "card"
        root = _parse_xml_lenient(content)
        out["text"] = "[名片] " + (_xml_attr(content, "msg", "nickname", root=root) or "")
        return out

    if main == MAIN_VOIP:
        out["kind"] = "system"
        out["text"] = _parse_voip(content)
        return out

    if main == MAIN_SYSTEM:
        out["kind"] = "system"
        out["text"] = _parse_sysmsg(content)
        return out

    if main == MAIN_APPMSG:
        return _parse_appmsg(content, out)

    out["kind"] = "other"
    out["text"] = strip_tags(content)[:300] or "[type=%d]" % main
    return out


def _parse_sysmsg(content: str) -> str:
    """结构化清洗 `<sysmsg>` 撤回/模板系统消息，剔除控制字段噪声。"""
    if not content:
        return ""
    if "<" not in content:
        return strip_tags(content)[:500]

    def _node_text(el, path: str) -> str:
        node = el.find(path)
        if node is None:
            return ""
        return "".join(node.itertext()).strip()

    root = _parse_xml_lenient(content)
    if root is not None:
        # 1. 撤回消息优先：仅取 <replacemsg>，剔除 <session>/<msgid>/<announcement_id> 等兄弟控制标签
        rep = _node_text(root, "./revokemsg/replacemsg") or _node_text(root, ".//replacemsg")
        if rep:
            cleaned = strip_tags(rep)[:500]
            if cleaned:
                return cleaned

        # 2. 模板系统消息（<content_template>）
        ct = root if root.tag == "content_template" else root.find(".//content_template")
        if ct is not None:
            plain = _node_text(ct, "plain")
            if plain:
                cleaned = strip_tags(plain)[:500]
                if cleaned:
                    return cleaned
            tmpl = _child_text(ct, "template")
            if tmpl:
                links: Dict[str, str] = {}
                for link in ct.findall("./link_list/link"):
                    lname = (link.attrib.get("name") or "").strip()
                    if not lname:
                        continue
                    hidden = (link.attrib.get("hidden") or "").strip().lower()
                    if hidden in ("1", "true"):
                        links[lname] = ""
                        continue
                    members: List[str] = []
                    for m in link.findall("./memberlist/member"):
                        mname = _child_text(m, "nickname") or _child_text(m, "username")
                        if mname:
                            members.append(mname)
                    if members:
                        sep_node = link.find("separator")
                        sep = (
                            sep_node.text
                            if (sep_node is not None and sep_node.text and sep_node.text.strip())
                            else "、"
                        )
                        val = sep.join(members)
                    else:
                        val = (
                            _child_text(link, "title")
                            or _child_text(link, "nickname")
                            or _child_text(link, "content")
                            or _child_text(link, "plain")
                        )
                    links[lname] = val
                rendered = _SYSMSG_TMPL_VAR_RE.sub(lambda m: links.get(m.group(1), ""), tmpl)
                cleaned = strip_tags(rendered)[:500]
                if cleaned:
                    return cleaned

        # 3. 顶层 <plain> 兜底
        top_plain = _node_text(root, "plain") or _node_text(root, ".//plain")
        if top_plain:
            cleaned = strip_tags(top_plain)[:500]
            if cleaned:
                return cleaned

        return strip_tags(content)[:500]

    # 外层 XML 损坏时的线性兜底
    rep_lin = _find_safe_linear(content, "replacemsg")
    if rep_lin:
        return rep_lin[:500]
    plain_lin = _find_safe_linear(content, "plain")
    if plain_lin:
        return plain_lin[:500]
    return strip_tags(content)[:500]


def _parse_voip(content: str) -> str:
    raw = (content or "").strip()
    if not raw:
        return "[音视频通话]"
    low = raw.lower()
    if low == "voip_content_voice":
        return "[语音通话]"
    if low == "voip_content_video":
        return "[视频通话]"

    kind_code = ""
    detail = ""
    root = _parse_xml_lenient(raw)
    if root is not None:
        bubble = root if root.tag == "VoIPBubbleMsg" else root.find(".//VoIPBubbleMsg")
        if bubble is not None:
            detail = _child_text(bubble, "msg")
            kind_code = _child_text(bubble, "room_type")
        if not kind_code:
            invite = root if root.tag == "voipinvitemsg" else root.find(".//voipinvitemsg")
            if invite is not None:
                kind_code = _child_text(invite, "invitetype")
        if not kind_code:
            kind_code = _child_text(root, ".//room_type") or _child_text(root, ".//invitetype")
    else:
        bubble_raw = _extract_tag_linear(raw, "VoIPBubbleMsg")
        if bubble_raw:
            msg_raw = _extract_tag_linear(bubble_raw, "msg")
            if msg_raw:
                detail = _expand_cdata(msg_raw).strip()
            rt_raw = _extract_tag_linear(bubble_raw, "room_type")
            if rt_raw:
                kind_code = _expand_cdata(rt_raw).strip()
        if not kind_code:
            inv_raw = _extract_tag_linear(raw, "voipinvitemsg")
            if inv_raw:
                it_raw = _extract_tag_linear(inv_raw, "invitetype")
                if it_raw:
                    kind_code = _expand_cdata(it_raw).strip()

    if kind_code == "1":
        prefix = "[语音通话]"
    elif kind_code == "0":
        prefix = "[视频通话]"
    else:
        prefix = "[音视频通话]"

    detail = _clean_wechat_text(detail)
    return ("%s %s" % (prefix, detail)) if detail else prefix


def _parse_appmsg(content: str, out: Dict, _depth: int = 0) -> Dict:
    root = _parse_xml_lenient(content)
    app_el = (root if root.tag == "appmsg" else root.find(".//appmsg")) if root is not None else None
    if app_el is not None:
        title = _child_text(app_el, "title")
        des = _child_text(app_el, "des")
        url = sanitize_http_url(_child_text(app_el, "url"))
        app_type = _child_text(app_el, "type")
    elif root is not None:
        title = _child_text(root, ".//title")
        des = _child_text(root, ".//des")
        url = sanitize_http_url(_child_text(root, ".//url"))
        app_type = _child_text(root, ".//type")
    else:
        title = _find_safe_linear(content, "title") or ""
        des = _find_safe_linear(content, "des") or ""
        url = sanitize_http_url(_find_safe_linear(content, "url") or "")
        app_type = _find_safe_linear(content, "type") or ""
    out["appmsg_type"] = app_type
    out["title"] = title

    if app_type == APP_QUOTE:
        out["kind"] = "quote"
        quoted = _parse_refermsg(content, root=root, _depth=_depth) or des
        out["quoted"] = quoted or ""
        out["text"] = title or ("[引用] " + quoted if quoted else "[引用]")
        urls = extract_urls(out["text"])
        if urls:
            out["url"] = urls[0]
        return out

    has_direct_recorditem = (
        app_el is not None
        and app_el.find("recorditem") is not None
        and app_el.find("refermsg") is None
    )
    if app_type == APP_RECORD or (not app_type and _depth == 0 and has_direct_recorditem):
        rec = _parse_record(content, fallback_title=title, app_el=app_el)
        out["kind"] = "record"
        if rec and rec.get("items"):
            out["record"] = rec
            out["title"] = rec.get("title") or title or "聊天记录"
            out["text"] = _format_record_text(rec)
        else:
            rec_desc = _extract_record_desc(content, app_el=app_el)
            out["text"] = "[聊天记录] " + title + ("\n" + (rec_desc or des) if (rec_desc or des) else "")
        return out
    if app_type == APP_FILE:
        out["kind"] = "file"
        out["text"] = "[文件] " + title
        return out
    if app_type == APP_LINK:
        out["kind"] = "link"
        out["url"] = url
        out["text"] = "[链接] " + title + ("\n" + des if des else "")
        return out
    if app_type in (APP_MINIPROG, "36", APP_CHANNEL, APP_MUSIC):
        out["kind"] = "app"
        out["url"] = url
        out["text"] = "[小程序/应用] " + title
        return out
    if app_type == APP_REDPACKET:
        out["kind"] = "app"
        out["text"] = "[红包] " + title
        return out

    out["kind"] = "app"
    out["text"] = "[卡片 type=%s] %s %s" % (app_type, title, des)
    out["url"] = url
    return out


def _extract_recorditem_xml(content: str, app_el=None) -> str:
    if app_el is not None:
        ri = app_el.find("recorditem")
        if ri is not None and ri.text:
            return ri.text.strip()
        return ""
    raw = _extract_tag_linear(content or "", "recorditem")
    if not raw:
        return ""
    inner = raw.strip()
    if inner.startswith("<![CDATA[") and inner.endswith("]]>"):
        return inner[9:-3].strip()
    if not inner.startswith("<"):
        return html.unescape(inner).strip()
    return inner


def _extract_record_desc(content: str, app_el=None) -> str:
    inner = _extract_recorditem_xml(content, app_el=app_el)
    if not inner:
        return ""
    root = _parse_xml_lenient(inner)
    if root is None:
        return ""
    return _child_text(root, "desc") or _child_text(root, "title")


def _parse_refermsg(content: str, root=None, _depth: int = 0) -> str:
    """干净解析 <refermsg>，返回 '发送者：被引用摘要'，不泄漏原始 XML。"""
    if root is None:
        if not content or "<refermsg" not in content:
            return ""
        root = _parse_xml_lenient(content)
        if root is None:
            _, ref_xml = _split_refermsg(content)
            if ref_xml:
                root = _parse_xml_lenient("<msg>" + ref_xml + "</msg>")
    if root is None:
        return ""
    rm = root if root.tag == "refermsg" else root.find(".//refermsg")
    if rm is None:
        return ""
    who = _child_text(rm, "displayname")
    rtype = _child_text(rm, "type")
    rcontent = _child_text(rm, "content")
    rtext = _child_text(rm, "ref_msg_text")
    chatusr = _child_text(rm, "chatusr")
    fromusr = _child_text(rm, "fromusr")
    ref_sender = chatusr or (fromusr if not fromusr.endswith("@chatroom") else "")
    _, rcontent = strip_sender_prefix(rcontent, sender=ref_sender, is_group=True)

    summary = ""
    if rtype == "1":
        summary = _clean_wechat_text(rcontent) or rtext
    elif rtype == "3":
        summary = "[图片]"
    elif rtype == "34":
        summary = "[语音]"
    elif rtype == "43":
        summary = "[视频]"
    elif rtype == "47":
        summary = "[表情]"
    elif rtype == "42":
        nick = _xml_attr(rcontent, "msg", "nickname") or ""
        summary = "[名片] " + nick if nick else "[名片]"
    elif rtype == "49":
        if rcontent and _depth < 2:
            sub = _parse_appmsg(rcontent, {"kind": "other", "text": "", "url": "",
                                           "title": "", "md5": "", "quoted": "",
                                           "appmsg_type": ""}, _depth=_depth + 1)
            summary = sub.get("text") or sub.get("title") or "[卡片消息]"
        else:
            summary = rtext or "[卡片消息]"
    else:
        summary = rtext or (_clean_wechat_text(rcontent) if "<" not in rcontent else "[引用消息]")

    summary = (summary or "").strip()
    if len(summary) > 300:
        summary = summary[:300] + "…"
    if who and summary:
        return "%s：%s" % (who, summary)
    return summary or who


# ------------------------------------------------------------------ 低层工具

def _extract_voice_transcript(packed: bytes) -> str:
    """从语音消息的 packed_info_data (Protobuf 字段 5.2) 提取微信自带转文字缓存。"""
    if not packed:
        return ""
    if isinstance(packed, memoryview):
        packed = packed.tobytes()

    def read_varint(buf: bytes, i: int):
        shift = 0
        val = 0
        n = len(buf)
        while i < n:
            b = buf[i]
            i += 1
            if shift == 63:
                if b > 0x01:
                    return None, n
                val |= (b & 0x7F) << shift
                return val, i
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val, i
            shift += 7
        return None, i

    def iter_len_fields(buf: bytes):
        i, n = 0, len(buf)
        while i < n:
            key, i = read_varint(buf, i)
            if key is None:
                break
            fnum, wt = key >> 3, key & 7
            if wt == 0:
                val, i = read_varint(buf, i)
                if val is None:
                    break
            elif wt == 1:
                i += 8
            elif wt == 5:
                i += 4
            elif wt == 2:
                ln, i = read_varint(buf, i)
                if ln is None or i + ln > n:
                    break
                yield fnum, buf[i:i + ln]
                i += ln
            else:
                break

    for fnum, chunk in iter_len_fields(packed):
        if fnum == 5:
            for sfnum, schunk in iter_len_fields(chunk):
                if sfnum == 2:
                    return schunk.decode("utf-8", "ignore").strip()
    return ""


def _xml_attr(content: str, tag: str, attr: str, root=None) -> Optional[str]:
    if root is not None:
        el = root if root.tag == tag else root.find(".//" + tag)
        return el.attrib.get(attr) if el is not None else None
    if not content or "<" not in content:
        return None
    m = re.search(
        r"<%s\b[^<>]*?\b%s\s*=\s*(?:\"([^\"]*)\"|'([^']*)')" % (re.escape(tag), re.escape(attr)),
        content,
    )
    if not m:
        return None
    val = m.group(1) if m.group(1) is not None else m.group(2)
    return html.unescape(val)


def _clean_xml(s: str) -> str:
    s = _sanitize_surrogates(s)
    s = BAD_CTRL_RE.sub("", s)
    idx = s.find("<")
    if idx > 0:
        s = s[idx:]
    return _XML_DECL_RE.sub("", s).strip()


def _parse_xml_safe(xml_text: str):
    """基于 Expat + TreeBuilder 的无 DTD/ENTITY 安全 XML 解析器。"""
    builder = ET.TreeBuilder()
    p = expat.ParserCreate()
    p.buffer_text = True

    def _forbid(*_args, **_kwargs):
        raise ValueError("DTD/ENTITY declarations are forbidden")

    p.StartDoctypeDeclHandler = _forbid
    p.EntityDeclHandler = _forbid
    p.UnparsedEntityDeclHandler = _forbid
    p.NotationDeclHandler = _forbid
    p.StartElementHandler = builder.start
    p.EndElementHandler = builder.end
    p.CharacterDataHandler = builder.data
    p.Parse(xml_text, True)
    return builder.close()


def _parse_xml_lenient(s: str):
    cleaned = _clean_xml(s)
    if not cleaned:
        return None
    try:
        return _parse_xml_safe(cleaned)
    except ValueError:
        return None
    except Exception:  # noqa: BLE001
        try:
            return _parse_xml_safe(BAD_AMP_RE.sub("&amp;", cleaned))
        except Exception:  # noqa: BLE001
            return None


def _child_text(el, path: str) -> str:
    if el is None:
        return ""
    node = el.find(path)
    if node is None or not node.text:
        return ""
    return node.text.strip()


def _parse_record(content: str, fallback_title: str = "", app_el=None) -> Optional[Dict]:
    if app_el is not None:
        ri = app_el.find("recorditem")
        if ri is not None:
            direct_info = ri.find("recordinfo")
            if direct_info is not None:
                return _parse_recordinfo(direct_info, fallback_title=fallback_title)
    inner = _extract_recorditem_xml(content, app_el=app_el)
    if not inner:
        return None
    root = _parse_xml_lenient(inner)
    if root is None:
        return None
    return _parse_recordinfo(root, fallback_title=fallback_title)


def _parse_recordinfo(el, fallback_title: str = "", depth: int = 0) -> Dict:
    title = _child_text(el, "title") or fallback_title or "聊天记录"
    items: List[Dict] = []
    if depth >= _MAX_RECORD_DEPTH:
        return {"title": title, "items": items}
    for di in el.findall("./datalist/dataitem"):
        dt = di.attrib.get("datatype", "")
        dataid = di.attrib.get("dataid", "").strip()
        sender = _child_text(di, "sourcename")
        stime = _child_text(di, "sourcetime")
        dtitle = _child_text(di, "datatitle")
        ddesc = _child_text(di, "datadesc")

        item: Dict = {
            "sender": sender,
            "time": stime,
            "kind": "text",
            "text": "",
            "url": "",
            "title": dtitle,
            "dataid": dataid,
            "fullmd5": _child_text(di, "fullmd5"),
            "thumbfullmd5": _child_text(di, "thumbfullmd5"),
        }

        # 嵌套合并转发聊天记录（datatype=17 或含 recordxml/recordinfo）
        sub_ri = di.find("recordxml/recordinfo")
        if sub_ri is None:
            sub_ri = di.find("recordinfo")
        if sub_ri is None:
            ri_txt = _child_text(di, "recorditem")
            if ri_txt and "recordinfo" in ri_txt:
                sub_ri = _parse_xml_lenient(ri_txt)

        if dt == "17" or sub_ri is not None:
            item["kind"] = "record"
            sub_rec = (_parse_recordinfo(sub_ri, fallback_title=dtitle or "聊天记录", depth=depth + 1)
                       if sub_ri is not None else {"title": dtitle or "聊天记录", "items": []})
            item["title"] = sub_rec["title"]
            item["text"] = "[聊天记录] %s（%d 条）" % (sub_rec["title"], len(sub_rec["items"]))
            if ddesc and not sub_rec["items"]:
                item["text"] += "\n" + ddesc
            item["record"] = sub_rec
        elif dt == "1":
            item["kind"] = "text"
            txt = _clean_wechat_text(ddesc) or _clean_wechat_text(dtitle)
            ref = di.find("refermsgitem")
            if ref is not None:
                ref_who = _child_text(ref, "displayname")
                ref_chatusr = _child_text(ref, "chatusr")
                ref_fromusr = _child_text(ref, "fromusr")
                ref_sender = ref_chatusr or (ref_fromusr if not ref_fromusr.endswith("@chatroom") else "")
                _, ref_raw = strip_sender_prefix(
                    _child_text(ref, "content"), sender=ref_sender, is_group=True,
                )
                ref_txt = _clean_wechat_text(ref_raw)
                if ref_txt:
                    item["quoted"] = ("%s：%s" % (ref_who, ref_txt)) if ref_who else ref_txt
            item["text"] = txt
            urls = extract_urls(txt)
            if urls:
                item["url"] = urls[0]
        elif dt == "2":
            item["kind"] = "image"
            item["text"] = "[图片]"
        elif dt == "4":
            item["kind"] = "video"
            dur = _child_text(di, "duration")
            item["text"] = "[视频 %s″]" % dur if dur else "[视频]"
        elif dt == "8":
            item["kind"] = "file"
            fname = dtitle or ddesc or "未命名文件"
            item["title"] = fname
            item["text"] = "[文件] " + fname
        elif dt == "5":
            item["kind"] = "link"
            url = sanitize_http_url(
                _child_text(di, "link") or _child_text(di, "weburlitem/link")
                or _child_text(di, "weburlitem/url") or _child_text(di, "streamweburl")
            )
            ltitle = dtitle or _child_text(di, "weburlitem/title")
            ldesc = ddesc or _child_text(di, "weburlitem/desc")
            item["url"] = url
            item["title"] = ltitle
            item["text"] = "[链接] " + ltitle + ("\n" + ldesc if ldesc else "")
        elif dt == "19":
            item["kind"] = "app"
            appname = _child_text(di, "appbranditem/sourcedisplayname")
            item["text"] = "[小程序] " + (dtitle or appname or ddesc)
        elif dt == "22":
            item["kind"] = "app"
            nick = _child_text(di, "finderFeed/nickname")
            fdesc = _child_text(di, "finderFeed/desc") or ddesc or dtitle
            item["text"] = "[视频号] " + (("「%s」" % nick) if nick else "") + fdesc
        elif dt == "32":
            item["kind"] = "link"
            item["url"] = sanitize_http_url(_child_text(di, "streamweburl"))
            item["text"] = "[音频/音乐] " + (dtitle or ddesc)
        elif dt == "37":
            item["kind"] = "emoji"
            edesc = _child_text(di, "emojiitem/emoticonsvrdescstr")
            item["text"] = "[表情] " + edesc if edesc else "[表情]"
        elif dt == "16":
            item["kind"] = "card"
            item["text"] = "[名片] " + (dtitle or strip_tags(ddesc))
        else:
            item["kind"] = "other"
            body = strip_tags(dtitle) or strip_tags(ddesc)
            item["text"] = body or ("[消息 type=%s]" % dt)

        items.append(item)
    return {"title": title, "items": items}


def _format_record_text(
    rec: Dict,
    indent: int = 0,
    _depth: int = 0,
    _seen: Optional[Set[int]] = None,
) -> str:
    pad = "  " * indent
    if not isinstance(rec, dict):
        return "%s[聊天记录]" % pad
    title = rec.get("title") or "聊天记录"
    if _seen is None:
        _seen = set()
    rec_id = id(rec)
    if _depth >= _MAX_RECORD_DEPTH or rec_id in _seen:
        return "%s[聊天记录] %s（嵌套过深已省略）" % (pad, title)
    seen_next = _seen | {rec_id}
    items = rec.get("items") or []
    lines = ["%s[聊天记录] %s（共 %d 条）" % (pad, title, len(items))]
    for it in items:
        if not isinstance(it, dict):
            continue
        who = it.get("sender") or ""
        tm = it.get("time") or ""
        head = "%s  %s" % (pad, who) if who else (pad + "  ")
        if tm:
            head += " (%s)" % tm
        if it.get("kind") == "record" and it.get("record"):
            lines.append("%s：" % head)
            lines.append(_format_record_text(it["record"], indent + 2, _depth + 1, seen_next))
        else:
            body = (it.get("text") or "").replace("\n", "\n" + pad + "    ")
            if it.get("quoted"):
                body = "「引用 %s」\n%s    %s" % (it["quoted"], pad, body)
            lines.append("%s：%s" % (head, body) if who else ("%s  %s" % (pad, body)))
    return "\n".join(lines)


def _find_tag_span_linear(content: str, tag: str) -> Optional[Tuple[int, int, int, int]]:
    """线性 O(N) 定位首个非自闭合 <tag ...>...</tag>，返回 (open_start, inner_start, inner_end, close_end)。"""
    if not content or "<" not in content:
        return None
    open_prefix = "<" + tag
    close_tag = "</" + tag + ">"
    plen = len(open_prefix)
    clen = len(close_tag)
    n = len(content)
    pos = 0
    gt = -1
    while pos < n:
        idx = content.find(open_prefix, pos)
        if idx == -1:
            return None
        after = idx + plen
        if after >= n:
            return None
        ch = content[after]
        if ch not in (">", "/", " ", "\t", "\r", "\n"):
            pos = after
            continue
        if gt < after:
            gt = content.find(">", after)
            if gt == -1:
                return None
        next_lt = content.find("<", after, gt)
        if next_lt != -1:
            pos = next_lt
            continue
        if content[after:gt].rstrip().endswith("/"):
            pos = gt + 1
            continue
        scan = gt + 1
        end = -1
        c_idx = -1
        while scan < n:
            if c_idx < scan:
                c_idx = content.find(close_tag, scan)
                if c_idx == -1:
                    return None
            cd_idx = content.find("<![CDATA[", scan, c_idx)
            if cd_idx == -1:
                end = c_idx
                break
            cd_end = content.find("]]>", cd_idx + 9)
            if cd_end == -1:
                end = c_idx
                break
            scan = cd_end + 3
        if end == -1:
            return None
        return (idx, gt + 1, end, end + clen)
    return None


def _extract_tag_linear(content: str, tag: str) -> Optional[str]:
    span = _find_tag_span_linear(content, tag)
    if span is None:
        return None
    return content[span[1]:span[2]]


def _split_refermsg(content: str) -> Tuple[str, str]:
    if not content or "<refermsg" not in content:
        return content, ""
    span = _find_tag_span_linear(content, "refermsg")
    if span is None:
        return content, ""
    ref_xml = content[span[0]:span[3]]
    body = content[:span[0]] + content[span[3]:]
    return body, ref_xml


def _find_safe_linear(content: str, tag: str) -> Optional[str]:
    raw = _extract_tag_linear(content, tag)
    if raw is None:
        return None
    return strip_tags(_expand_cdata(raw))


def _find_safe(content: str, tag: str) -> Optional[str]:
    """容错取标签文本：优先安全 XML 解析，损坏时退化为线性扫描（排除自闭合标签）。"""
    if not content or "<" not in content:
        return None
    root = _parse_xml_lenient(content)
    if root is not None:
        v = root if root.tag == tag else root.find(".//" + tag)
        if v is not None and (v.text or "").strip():
            return v.text.strip()
        return None
    return _find_safe_linear(content, tag)
