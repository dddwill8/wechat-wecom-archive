"""消息解析：把微信的 local_type + XML 正文，归一化成结构化字段。

微信 4.x 的 local_type 是高 32 位子类型 + 低 32 位主类型，例如
``25769803825 == 0x6_00000031``：主类型 49（appmsg 卡片），子类型 6。
卡片内部还有 <appmsg><type> 区分文件 / 链接 / 小程序 / 引用……

输出统一为 dict，交给 archive 入库；这样以后微信改字段，只需要改这一层。
"""
from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional

URL_RE = re.compile(
    r"https?://[^\s\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\u2014\u2018-\u201d\u2026<>\"'`]+",
    re.I,
)
PLACEHOLDER_RE = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.S)
BAD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
BAD_AMP_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")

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


def _text_of(el) -> str:
    return (el.text or "").strip() if el is not None else ""


def _find(root, tag: str) -> Optional[str]:
    if root is None:
        return None
    v = root.find(".//" + tag)
    if v is None:
        return None
    t = (v.text or "").strip()
    return html.unescape(t) if t else None


def strip_tags(s: str) -> str:
    if not s:
        return ""
    if "<" in s:
        s = re.sub(r"<br\s*/?>", "\n", s)
        s = re.sub(r"<[^>]+>", "", s)
    return html.unescape(s).strip()


def sanitize_http_url(url: str) -> str:
    """去首尾空白后仅保留 http:// 与 https:// 协议，其余一律返回空串。"""
    u = (url or "").strip()
    if not u:
        return ""
    low = u.lower()
    if low.startswith("http://") or low.startswith("https://"):
        return u
    return ""


def extract_urls(text: str) -> List[str]:
    if not text:
        return []
    urls = URL_RE.findall(text)
    # 句末标点别带进去
    return [u.rstrip(").,;!?]\"'") for u in urls]


def parse(local_type: int, content: str, packed: bytes = b"") -> Dict:
    """返回 {kind, text, url, title, md5, quoted}"""
    main = local_type & 0xFFFFFFFF
    out: Dict = {"kind": "other", "text": "", "url": "", "title": "",
                 "md5": "", "quoted": "", "appmsg_type": ""}
    content = content or ""

    if main == MAIN_TEXT:
        out["kind"] = "text"
        out["text"] = strip_tags(content)
        urls = extract_urls(out["text"])
        if urls:
            out["url"] = urls[0]
        quoted = _parse_refermsg(content)
        if quoted:
            out["quoted"] = quoted
        if not out["text"] and quoted:
            out["kind"] = "quote"
            out["text"] = quoted
        return out

    if main == MAIN_IMAGE:
        out["kind"] = "image"
        out["md5"] = _xml_attr(content, "img", "md5") or ""
        out["hdmd5"] = _xml_attr(content, "img", "hdmd5") or ""
        out["text"] = "[图片]" + ("" if out["md5"] else "（无 md5）")
        return out

    if main == MAIN_VOICE:
        out["kind"] = "voice"
        secs = _xml_attr(content, "voicemsg", "voicelength") or "0"
        try:
            secs = str(round(int(secs) / 1000))
        except ValueError:
            secs = "0"
        trans = _extract_voice_transcript(packed)
        out["text"] = ("[语音 %s″]\n%s" % (secs, trans)) if trans else ("[语音 %s″]" % secs)
        return out

    if main == MAIN_VIDEO:
        out["kind"] = "video"
        out["md5"] = _xml_attr(content, "videomsg", "md5") or ""
        out["text"] = "[视频]"
        return out

    if main == MAIN_EMOJI:
        out["kind"] = "emoji"
        out["md5"] = _xml_attr(content, "emoji", "md5") or ""
        out["text"] = "[表情]"
        return out

    if main == MAIN_LOCATION:
        out["kind"] = "location"
        out["text"] = "[位置] %s %s" % (_find_safe(content, "label") or "",
                                        _find_safe(content, "poiname") or "")
        return out

    if main == MAIN_CONTACT_CARD:
        out["kind"] = "card"
        out["text"] = "[名片] " + (_xml_attr(content, "msg", "nickname") or "")
        return out

    if main == MAIN_SYSTEM:
        out["kind"] = "system"
        out["text"] = strip_tags(content)[:500]
        return out

    if main == MAIN_APPMSG:
        return _parse_appmsg(content, out)

    out["kind"] = "other"
    out["text"] = strip_tags(content)[:300] or "[type=%d]" % main
    return out


def _parse_appmsg(content: str, out: Dict, _depth: int = 0) -> Dict:
    root = _parse_xml_lenient(content)
    app_el = root.find(".//appmsg") if root is not None else None
    title = (_child_text(app_el, "title") if app_el is not None else None) or _find_safe(content, "title") or ""
    des = (_child_text(app_el, "des") if app_el is not None else None) or _find_safe(content, "des") or ""
    url = sanitize_http_url((_child_text(app_el, "url") if app_el is not None else None) or _find_safe(content, "url") or "")
    app_type = (_child_text(app_el, "type") if app_el is not None else None) or _find_safe(content, "type") or ""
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
    if app_type == APP_RECORD or (_depth == 0 and "<recorditem>" in content and "<refermsg>" not in content):
        rec = _parse_record(content, fallback_title=title)
        out["kind"] = "record"
        if rec and rec.get("items"):
            out["record"] = rec
            out["title"] = rec.get("title") or title or "聊天记录"
            out["text"] = _format_record_text(rec)
        else:
            rec_desc = _extract_record_desc(content)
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


def _extract_record_desc(content: str) -> str:
    m = re.search(r"<recorditem>(.*?)</recorditem>", content or "", re.S)
    if not m:
        return ""
    inner = m.group(1).strip()
    if inner.startswith("<![CDATA[") and inner.endswith("]]>"):
        inner = inner[9:-3]
    root = _parse_xml_lenient(html.unescape(inner))
    if root is None:
        return ""
    return _child_text(root, "desc") or _child_text(root, "title")


def _parse_refermsg(content: str, root=None, _depth: int = 0) -> str:
    """干净解析 <refermsg>，返回 '发送者：被引用摘要'，不泄漏原始 XML。"""
    if not content or "<refermsg>" not in content:
        return ""
    if root is None:
        root = _parse_xml_lenient(content)
    if root is None:
        return ""
    rm = root.find(".//refermsg")
    if rm is None:
        return ""
    who = _child_text(rm, "displayname")
    rtype = _child_text(rm, "type")
    rcontent = _child_text(rm, "content")
    rtext = _child_text(rm, "ref_msg_text")

    summary = ""
    if rtype == "1":
        summary = strip_tags(rcontent) or rtext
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
        summary = rtext or (strip_tags(rcontent) if "<" not in rcontent else "[引用消息]")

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

    def read_varint(buf: bytes, i: int):
        shift = 0
        val = 0
        n = len(buf)
        while i < n:
            b = buf[i]
            i += 1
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
                _, i = read_varint(buf, i)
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


def _xml_attr(content: str, tag: str, attr: str) -> Optional[str]:
    if not content or "<" not in content:
        return None
    m = re.search(r"<%s\b[^>]*\b%s=\"([^\"]*)\"" % (re.escape(tag), re.escape(attr)), content)
    return m.group(1) if m else None


def _clean_xml(s: str) -> str:
    s = BAD_CTRL_RE.sub("", s or "")
    idx = s.find("<")
    if idx > 0:
        s = s[idx:]
    return re.sub(r"<\?xml[^>]*\?>", "", s).strip()


def _parse_xml_lenient(s: str):
    cleaned = _clean_xml(s)
    if not cleaned:
        return None
    try:
        return ET.fromstring(cleaned)
    except Exception:  # noqa: BLE001
        try:
            return ET.fromstring(BAD_AMP_RE.sub("&amp;", cleaned))
        except Exception:  # noqa: BLE001
            return None


def _child_text(el, path: str) -> str:
    if el is None:
        return ""
    node = el.find(path)
    if node is None or not node.text:
        return ""
    return html.unescape(node.text).strip()


def _parse_record(content: str, fallback_title: str = "") -> Optional[Dict]:
    m = re.search(r"<recorditem>(.*?)</recorditem>", content or "", re.S)
    if not m:
        return None
    inner = m.group(1).strip()
    if inner.startswith("<![CDATA[") and inner.endswith("]]>"):
        inner = inner[9:-3]
    inner = html.unescape(inner)
    root = _parse_xml_lenient(inner)
    if root is None:
        return None
    return _parse_recordinfo(root, fallback_title=fallback_title)


def _parse_recordinfo(el, fallback_title: str = "", depth: int = 0) -> Dict:
    title = _child_text(el, "title") or fallback_title or "聊天记录"
    items: List[Dict] = []
    if depth >= 10:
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
            txt = strip_tags(ddesc) or strip_tags(dtitle)
            ref = di.find("refermsgitem")
            if ref is not None:
                ref_who = _child_text(ref, "displayname")
                ref_txt = strip_tags(_child_text(ref, "content"))
                if ref_txt:
                    item["quoted"] = ("%s: %s" % (ref_who, ref_txt)) if ref_who else ref_txt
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


def _format_record_text(rec: Dict, indent: int = 0) -> str:
    pad = "  " * indent
    title = rec.get("title") or "聊天记录"
    items = rec.get("items") or []
    lines = ["%s[聊天记录] %s（共 %d 条）" % (pad, title, len(items))]
    for it in items:
        who = it.get("sender") or ""
        tm = it.get("time") or ""
        head = "%s  %s" % (pad, who) if who else (pad + "  ")
        if tm:
            head += " (%s)" % tm
        if it.get("kind") == "record" and it.get("record"):
            lines.append("%s：" % head)
            lines.append(_format_record_text(it["record"], indent + 2))
        else:
            body = (it.get("text") or "").replace("\n", "\n" + pad + "    ")
            if it.get("quoted"):
                body = "「引用 %s」\n%s    %s" % (it["quoted"], pad, body)
            lines.append("%s：%s" % (head, body) if who else ("%s  %s" % (pad, body)))
    return "\n".join(lines)


def _find_safe(content: str, tag: str) -> Optional[str]:
    """容错取标签文本：XML 不合法（微信常见）时退化为正则。"""
    if not content or "<" not in content:
        return None
    root = _parse_xml_lenient(content)
    if root is not None:
        v = root.find(".//" + tag)
        if v is not None and (v.text or "").strip():
            return html.unescape(v.text.strip())
    m = re.search(r"<%s[^>]*>(.*?)</%s>" % (re.escape(tag), re.escape(tag)),
                  content, re.S)
    if not m:
        return None
    txt = PLACEHOLDER_RE.sub(r"\1", m.group(1))
    return strip_tags(txt)
