"""共享无状态 Markdown 导出纯函数：安全 URL 校验、CommonMark 转义与媒体行生成。"""
from __future__ import annotations

import os
import re

from .parser import sanitize_http_url

_BACKTICK_RUN_RE = re.compile(r"`+")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DEST_ESCAPE_RE = re.compile(r"[%<>\\#?\x00-\x1f\x7f]")


def md_single_line(text: object) -> str:
    """将输入转为单行字符串：None 兜底为空串，\\r\\n/\\r/\\n 压平为单空格。"""
    if text is None:
        return ""
    s = text if isinstance(text, str) else str(text)
    if not s:
        return ""
    return s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def md_inline_code(text: object) -> str:
    """按 CommonMark §6.1 生成安全的行内代码定界。"""
    s = md_single_line(text)
    runs = _BACKTICK_RUN_RE.findall(s)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    if s and (
        s.startswith("`")
        or s.endswith("`")
        or (s.startswith(" ") and s.endswith(" ") and s.strip(" ") != "")
    ):
        return "%s %s %s" % (fence, s, fence)
    return "%s%s%s" % (fence, s, fence)


def md_safe_url(url: object) -> str:
    """严格白名单校验 http(s) URL，拒绝非法协议与危险字符。"""
    return sanitize_http_url(url)


def md_escape_label(label: object) -> str:
    """转义 Markdown 链接/图片 label：压平换行、移除控制字符并按顺序转义 \\、[、]。"""
    s = md_single_line(label)
    if not s:
        return ""
    s = _ASCII_CTRL_RE.sub("", s)
    return s.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def md_escape_dest(path: str) -> str:
    """在 CommonMark <...> 目标路径内百分比编码危险字符与 ASCII 控制字符。"""
    if not isinstance(path, str) or not path:
        return ""
    return _DEST_ESCAPE_RE.sub(lambda m: "%%%02X" % ord(m.group(0)), path)


def md_media_line(rel_path: str, label: str = "") -> str:
    """生成图片/视频/附件的标准 Markdown 语法行。"""
    if not isinstance(rel_path, str) or not rel_path:
        return ""
    low = rel_path.lower()
    fname = md_escape_label(label) or md_escape_label(os.path.basename(rel_path))
    dest = md_escape_dest(rel_path)
    if low.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".svg")):
        return "![%s](<%s>)" % (fname, dest)
    if low.endswith((".mp4", ".mov", ".m4v", ".webm")):
        return "[🎬 视频：%s](<%s>)" % (fname, dest)
    return "[📎 %s](<%s>)" % (fname, dest)
