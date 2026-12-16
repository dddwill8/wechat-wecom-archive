"""轻量级无 .proto 依赖的 Protobuf Wire-Format 解码工具。

企业微信 5.x 在消息正文、合并转发卡片、图文混排以及明文会话快照（``conv_snapshot``）
中广泛使用 Protobuf 二进制编码。本模块仅依赖 Python 标准库按字段号还原层级结构。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


_MAX_FIELD_NO = 0x1FFFFFFF
_DEFAULT_MAX_FIELDS = 100_000


def read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    shift = 0
    val = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 0x01:
            raise ValueError("varint 溢出 uint64")
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint 长度超限")
    raise ValueError("varint 意外截断")


def parse_fields(buf: bytes, max_fields: int = _DEFAULT_MAX_FIELDS) -> List[Tuple[int, int, Any]]:
    """严格解析单层 Protobuf，返回 ``[(field_no, wire_type, value), ...]``。"""
    if not isinstance(buf, (bytes, bytearray)):
        raise ValueError("输入必须是 bytes")
    if max_fields <= 0:
        raise ValueError("max_fields 必须为正整数")
    out: List[Tuple[int, int, Any]] = []
    pos = 0
    n = len(buf)
    while pos < n:
        if len(out) >= max_fields:
            raise ValueError("字段数超限")
        tag, pos = read_varint(buf, pos)
        fno, wt = tag >> 3, tag & 7
        if fno <= 0 or fno > _MAX_FIELD_NO:
            raise ValueError("非法字段号 %d" % fno)
        if wt == 0:
            val, pos = read_varint(buf, pos)
        elif wt == 1:
            if pos + 8 > n:
                raise ValueError("fixed64 越界")
            val = bytes(buf[pos:pos + 8])
            pos += 8
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            if ln < 0 or pos + ln > n:
                raise ValueError("length-delimited 越界")
            val = bytes(buf[pos:pos + ln])
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                raise ValueError("fixed32 越界")
            val = bytes(buf[pos:pos + 4])
            pos += 4
        else:
            raise ValueError("不支持的 wire_type=%d" % wt)
        out.append((fno, wt, val))
    return out


def looks_like_pb(buf: bytes) -> bool:
    if not buf:
        return False
    try:
        return len(parse_fields(buf)) > 0
    except ValueError:
        return False


def fields_map(buf: bytes) -> Dict[int, List[Any]]:
    """按字段号聚合当前层所有值：``{field_no: [val1, val2, ...]}``。"""
    out: Dict[int, List[Any]] = {}
    for fno, _wt, val in parse_fields(buf):
        out.setdefault(fno, []).append(val)
    return out


def safe_fields_map(buf: Any) -> Dict[int, List[Any]]:
    if not isinstance(buf, (bytes, bytearray)) or not buf:
        return {}
    try:
        return fields_map(bytes(buf))
    except ValueError:
        return {}


def printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return good / len(text)


def decode_utf8(raw: Any, min_len: int = 1, min_ratio: float = 0.88) -> Optional[str]:
    if not isinstance(raw, (bytes, bytearray)) or b"\x00" in raw:
        return None
    try:
        s = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s.strip()) < min_len:
        return None
    if printable_ratio(s) < min_ratio:
        return None
    if any(0xFFF0 <= ord(c) <= 0xFFFF for c in s):
        return None
    return s


def first_int(fmap: Dict[int, List[Any]], fno: int, default: int = 0) -> int:
    for v in fmap.get(fno, []):
        if isinstance(v, int):
            return v
    return default


def first_str(fmap: Dict[int, List[Any]], fno: int, default: str = "") -> str:
    for v in fmap.get(fno, []):
        s = decode_utf8(v)
        if s is not None:
            return s.strip()
    return default
