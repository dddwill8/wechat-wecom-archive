"""企业微信 Protobuf 与消息解析器全离线回归测试（纯合成样本）。"""
from __future__ import annotations

import json
import sqlite3
import time
import unittest

from wxarchive.wecom import media as wecom_media
from wxarchive.wecom import parser as wecom_parser
from wxarchive.wecom import pb


def _enc_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_varint(fno: int, val: int) -> bytes:
    return _enc_varint((fno << 3) | 0) + _enc_varint(val)


def _pb_bytes(fno: int, data: bytes) -> bytes:
    return _enc_varint((fno << 3) | 2) + _enc_varint(len(data)) + data


def _pb_str(fno: int, text: str) -> bytes:
    return _pb_bytes(fno, text.encode("utf-8"))


def _make_layered_text_pb(text: str) -> bytes:
    """构造企微典型 f1 -> f2 -> f1[] 文本 Protobuf。"""
    l3 = _pb_str(1, text)
    l2 = _pb_bytes(2, l3)
    return _pb_bytes(1, l2)


def _make_media_pb(
    name: str = "",
    size: int = 1024,
    md5_hex: str = "a" * 32,
    url: str = "",
) -> bytes:
    parts = bytearray()
    if name:
        parts.extend(_pb_str(2, name))
    if size:
        parts.extend(_pb_varint(4, size))
    if md5_hex:
        parts.extend(_pb_str(10, md5_hex))
    if url:
        parts.extend(_pb_str(3, url))
    return bytes(parts)


def _make_forward_sub(
    ts: int,
    sub_ct: int,
    sender: str = "张三",
    text: str = "",
    media_blob: bytes = b"",
    nested_blob: bytes = b"",
) -> bytes:
    parts = bytearray()
    parts.extend(_pb_varint(2, ts))
    parts.extend(_pb_varint(5, sub_ct))
    if sender:
        parts.extend(_pb_str(11, sender))
    if nested_blob:
        parts.extend(_pb_bytes(20, nested_blob))
    if media_blob:
        parts.extend(_pb_bytes(15, media_blob))
    if text:
        parts.extend(_pb_bytes(101, _make_layered_text_pb(text)))
    return bytes(parts)


def _make_forward_card(title: str, subs: list[bytes]) -> bytes:
    parts = bytearray()
    for sub in subs:
        parts.extend(_pb_bytes(1, sub))
    if title:
        parts.extend(_pb_str(2, title))
    return bytes(parts)


class WeComPbHardeningTest(unittest.TestCase):
    """LOW-4: wecom/pb.py 64-bit varint 与 parse_fields 边界加固。"""

    def test_read_varint_uint64_bounds(self) -> None:
        # 最大合法 uint64: 2^64 - 1 (9 个 0xFF + 1 个 0x01)
        max_u64 = b"\xff" * 9 + b"\x01"
        val, pos = pb.read_varint(max_u64, 0)
        self.assertEqual(val, (1 << 64) - 1)
        self.assertEqual(pos, 10)

        # 第 10 字节为 0x00 也合法（非规范编码但未超 uint64）
        v0, p0 = pb.read_varint(b"\x80" * 9 + b"\x00", 0)
        self.assertEqual((v0, p0), (0, 10))

        # 65-70 bit 溢出（第 10 字节 0x02 ~ 0x7F）及 11 字节（0x80）必须抛 ValueError
        for tenth in (0x02, 0x03, 0x7F, 0x80, 0xFF):
            with self.subTest(tenth=hex(tenth)):
                buf = b"\xff" * 9 + bytes([tenth]) + b"\x00"
                with self.assertRaises(ValueError):
                    pb.read_varint(buf, 0)

        # 截断 varint 抛 ValueError
        with self.assertRaises(ValueError):
            pb.read_varint(b"\x80\x80", 0)

    def test_parse_fields_field_no_and_count_limits(self) -> None:
        # 合法最大字段号 0x1FFFFFFF
        valid_max = _pb_varint(0x1FFFFFFF, 7)
        fields = pb.parse_fields(valid_max)
        self.assertEqual(fields, [(0x1FFFFFFF, 0, 7)])

        # 字段号 0 与超 0x1FFFFFFF 必须抛 ValueError
        with self.assertRaises(ValueError):
            pb.parse_fields(_enc_varint(0) + b"\x01")
        with self.assertRaises(ValueError):
            pb.parse_fields(_pb_varint(0x20000000, 1))
        with self.assertRaises(ValueError):
            pb.parse_fields(_pb_varint((1 << 50), 1))

        # 字段数超限抛 ValueError
        many = _pb_varint(1, 1) * 20
        self.assertEqual(len(pb.parse_fields(many, max_fields=20)), 20)
        with self.assertRaises(ValueError):
            pb.parse_fields(many, max_fields=19)

        # 非 bytes / 不支持的 wire_type / fixed 越界均统一抛 ValueError
        with self.assertRaises(ValueError):
            pb.parse_fields("not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            pb.parse_fields(_enc_varint((1 << 3) | 3))
        with self.assertRaises(ValueError):
            pb.parse_fields(_enc_varint((1 << 3) | 1) + b"\x00" * 4)
        with self.assertRaises(ValueError):
            pb.parse_fields(_enc_varint((1 << 3) | 5) + b"\x00" * 2)
        with self.assertRaises(ValueError):
            pb.parse_fields(_enc_varint((1 << 3) | 2) + _enc_varint(10) + b"abc")


class WeComParserUrlAndCardTest(unittest.TestCase):
    """HIGH-3 & 卡片/URL 边界修复。"""

    def test_all_four_extract_urls_paths_sanitized(self) -> None:
        bad_url = "https://example.com:99999/bad"
        good_url = "https://example.com/good?a=1"

        # 1) 纯文本
        r1 = wecom_parser.parse_message(0, f"看 {bad_url} 和 {good_url}")
        self.assertEqual(r1["url"], good_url)
        self.assertEqual(wecom_parser.parse_message(0, f"只有 {bad_url}")["url"], "")

        # 2) 引用 ct=36
        q_blob = _pb_str(1, "被引用内容") + _pb_str(2, f"回复 {bad_url} {good_url}")
        r2 = wecom_parser.parse_message(36, q_blob)
        self.assertEqual(r2["kind"], "quote")
        self.assertEqual(r2["url"], good_url)
        q_bad = _pb_str(1, "被引用内容") + _pb_str(2, f"回复 {bad_url}")
        self.assertEqual(wecom_parser.parse_message(36, q_bad)["url"], "")

        # 3) 转发文本子项
        sub1 = _make_forward_sub(1700000100, 13, "A", text=f"链接 {bad_url}")
        sub2 = _make_forward_sub(1700000200, 13, "B", text=f"正常 {good_url}")
        fwd = _make_forward_card("测试转发", [sub1, sub2])
        r3 = wecom_parser.parse_message(4, fwd)
        self.assertEqual(r3["kind"], "record")
        self.assertEqual(r3["record"]["items"][0]["url"], "")
        self.assertEqual(r3["record"]["items"][0]["kind"], "text")
        self.assertEqual(r3["record"]["items"][1]["url"], good_url)
        self.assertEqual(r3["record"]["items"][1]["kind"], "link")

        # 4) 通用 PB 文本兜底
        fb_bad = _make_layered_text_pb(f"未知类型 {bad_url}")
        self.assertEqual(wecom_parser.parse_message(999, fb_bad)["url"], "")
        fb_good = _make_layered_text_pb(f"未知类型 {good_url}")
        self.assertEqual(wecom_parser.parse_message(999, fb_good)["url"], good_url)

    def test_first_url_in_bytes_and_card_branches(self) -> None:
        # 原始 PB 字节后接控制字符 tag / varint 不会被吞入 URL
        raw = b"\x0a\x18https://docs.example.com/a\x1a\x06next\x80\x02"
        self.assertEqual(wecom_parser._first_url_in_bytes(raw), "https://docs.example.com/a")

        # 纯 JSON 文本卡片不被纯文本分支截胡
        pure_json = json.dumps({
            "card_title": {"title": "周报审批"},
            "doc_url": "https://doc.example.com/report/1",
        })
        r = wecom_parser.parse_message(13, pure_json)
        self.assertEqual(r["kind"], "link")
        self.assertEqual(r["title"], "周报审批")
        self.assertEqual(r["url"], "https://doc.example.com/report/1")
        self.assertTrue(r["text"].startswith("[文档] 周报审批"))

        # v["title"] 非 str 不崩溃，且 jtitle 命中时不丢弃 strs[0]
        pb_card = (
            _pb_str(1, '{"card_title": {"title": ["bad"]}, "title": "项目评审", "jump_url": "https:\\/\\/work.example.com\\/p"}')
            + _pb_str(2, "第一条说明")
            + _pb_str(3, "第二条说明")
        )
        r_pb = wecom_parser.parse_message(10, pb_card)
        self.assertEqual(r_pb["kind"], "link")
        self.assertEqual(r_pb["title"], "项目评审")
        self.assertEqual(r_pb["url"], "https://work.example.com/p")
        self.assertIn("第一条说明", r_pb["text"])
        self.assertIn("第二条说明", r_pb["text"])


class WeComParserDoSProtectionTest(unittest.TestCase):
    """HIGH-8: XML DTD/ENTITY、ReDoS、JSON 二次方与 PB 指数递归防护。"""

    def test_xml_forbids_dtd_entity_but_preserves_cdata_doctype(self) -> None:
        billion_laughs = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE lolz ['
            '<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
            '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
            '<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">'
            '<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">'
            ']><msg><appmsg><title>&lol5;</title></appmsg></msg>'
        )
        t0 = time.monotonic()
        res = wecom_parser.parse_message(0, billion_laughs)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        self.assertNotIn("lollollol", res["text"])
        self.assertEqual(res["text"], "[消息]")

        # CDATA 内合法 <!DOCTYPE html> 不被误伤
        cdata_xml = (
            "<msg><appmsg>"
            "<title><![CDATA[<!DOCTYPE html>示例页面]]></title>"
            "<url>https://example.com/demo</url>"
            "</appmsg></msg>"
        )
        res_ok = wecom_parser.parse_message(10, cdata_xml)
        self.assertEqual(res_ok["kind"], "link")
        self.assertIn("<!DOCTYPE html>示例页面", res_ok["text"])
        self.assertEqual(res_ok["url"], "https://example.com/demo")

    def test_xml_linear_fallback_no_redos(self) -> None:
        evil_xmls = [
            "<?xml " * 8000 + "<msg><title>x</title></msg>",
            "<msg><title>" + "<![CDATA[" * 8000 + "</title></msg>",
            "<msg>" + "<title " * 8000 + "unclosed",
            "<msg>" + "<" * 20000 + "tail",
        ]
        for payload in evil_xmls:
            t0 = time.monotonic()
            kind, txt, _ = wecom_parser._parse_xml_message(payload)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5)
            self.assertIsInstance(kind, str)
            self.assertIsInstance(txt, str)

    def test_embedded_json_dos_and_large_valid_approval_json(self) -> None:
        # 20KB b"{" 二次方攻击毫秒级完成
        t0 = time.monotonic()
        self.assertIsNone(wecom_parser._extract_embedded_json(b"{" * 20_000))
        self.assertLess(time.monotonic() - t0, 0.5)

        # 41KB 合法审批 JSON 卡片完整解析
        large_obj = {
            "title": "年度采购审批单",
            "url": "https://oa.example.com/approve/41k",
            "details": [{"item": f"明细-{i}", "memo": "X" * 100} for i in range(320)],
        }
        raw_large = json.dumps(large_obj, ensure_ascii=False).encode("utf-8")
        self.assertGreater(len(raw_large), 41_000)
        res = wecom_parser.parse_message(10, raw_large)
        self.assertEqual(res["kind"], "link")
        self.assertEqual(res["title"], "年度采购审批单")
        self.assertEqual(res["url"], "https://oa.example.com/approve/41k")

    def test_deep_pb_strings_no_exponential_blowup_and_no_shell_leak(self) -> None:
        # 构造高扇出深树（每层 4 个分支，叶子仅含噪音字符串，曾触发 2^d 指数重复递归）
        node = _pb_str(1, "0" * 32)
        for _ in range(6):
            node = _pb_bytes(1, node) * 4
        t0 = time.monotonic()
        strs = wecom_parser._deep_pb_strings(node)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        self.assertEqual(strs, [])

        # 含可打印 PB 壳字节但子文本全是噪音时，不得把 PB tag/length 字节泄漏进正文
        noisy_leaf = _pb_str(1, "a" * 32)  # \x0a \x20 aaaa... 全是可打印/空白字符
        wrapper = _pb_bytes(1, noisy_leaf)
        self.assertEqual(wecom_parser._deep_pb_strings(wrapper), [])


class WeComParserFidelityAndForwardTest(unittest.TestCase):
    """HIGH-10 & MED-15: 内容保真、Hex/XML 入口、噪声分级与转发树对齐。"""

    def test_plain_text_fidelity_preserved(self) -> None:
        samples = [
            "d41d8cd98f00b204e9800998ecf8427e",  # 32 位 MD5
            "08011204616263641a04656667682204696a6b6c",  # 40 位合法 PB 字节的 hex（模拟 Git SHA 撞 looks_like_pb）
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # 64 位 SHA-256
            "550e8400e29b41d4a716446655440000",  # 无横杠 UUID
            "6222021234567890123",  # 19 位银行卡号
            "20261216000123456789",  # 20 位订单号
            "100;200;300",  # 短数字分号列表（不得误判群成员变动）
            "<img_01> 请查收",
            "<张三> 开会",
        ]
        for text in samples:
            with self.subTest(text=text):
                res = wecom_parser.parse_message(0, text)
                self.assertEqual(res["kind"], "text")
                self.assertEqual(res["text"], text)

        # 结构化 PB 文本叶子（f1 -> f2 -> f1[]）保留 12-25 位订单/银行卡号与长令牌，无 PB 长度字节泄漏
        for leaf in (
            "6222021234567890123",
            "550e8400-e29b-41d4-a716-446655440000",
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
        ):
            with self.subTest(leaf=leaf):
                res = wecom_parser.parse_message(0, _make_layered_text_pb(leaf))
                self.assertEqual(res["kind"], "text")
                self.assertEqual(res["text"], leaf)

    def test_hex_wrapped_valid_structures_still_decoded(self) -> None:
        # 1) hex 包裹的转发卡片（即使 ctype=0 也能准确解包）
        sub1 = _make_forward_sub(1700000100, 0, "张三", text="第一条")
        sub2 = _make_forward_sub(1700000200, 0, "李四", text="第二条")
        fwd = _make_forward_card("Hex转发", [sub1, sub2])
        res_fwd = wecom_parser.parse_message(0, fwd.hex())
        self.assertEqual(res_fwd["kind"], "record")
        self.assertEqual(res_fwd["title"], "Hex转发")
        self.assertEqual(len(res_fwd["record"]["items"]), 2)

        # 2) hex 包裹的白名单 XML
        xml_doc = "<msg><appmsg><title>Hex链接</title><url>https://example.com/h</url></appmsg></msg>"
        res_xml = wecom_parser.parse_message(0, xml_doc.encode("utf-8").hex())
        self.assertEqual(res_xml["kind"], "link")
        self.assertEqual(res_xml["url"], "https://example.com/h")

        # 3) hex 包裹的非文本媒体 PB
        file_pb = _make_media_pb(name="report.pdf", size=2048, md5_hex="b" * 32)
        res_file = wecom_parser.parse_message(15, file_pb.hex())
        self.assertEqual(res_file["kind"], "file")
        self.assertEqual(res_file["title"], "report.pdf")

    def test_xml_dispatch_order_and_location_attrs(self) -> None:
        # 含 <img 子标签的 <appmsg> 不被 <img 抢占
        appmsg_with_img = (
            "<msg><appmsg>"
            "<title>产品发布</title>"
            "<des>新版本上线</des>"
            "<thumb><img src='x'/></thumb>"
            "<url>https://example.com/release</url>"
            "</appmsg></msg>"
        )
        r = wecom_parser.parse_message(10, appmsg_with_img)
        self.assertEqual(r["kind"], "link")
        self.assertIn("产品发布", r["text"])
        self.assertEqual(r["url"], "https://example.com/release")

        # <location label="..." poiname="..."/> 属性兼容
        loc_xml = '<msg><location label="北京市朝阳区" poiname="国贸大厦"/></msg>'
        r_loc = wecom_parser.parse_message(6, loc_xml)
        self.assertEqual(r_loc["kind"], "location")
        self.assertIn("国贸大厦", r_loc["text"])
        self.assertIn("北京市朝阳区", r_loc["text"])

        # <sysmsg> / <revokemsg> 优先
        sys_xml = "<sysmsg><revokemsg><content>张三撤回了一条消息</content></revokemsg></sysmsg>"
        r_sys = wecom_parser.parse_message(0, sys_xml)
        self.assertEqual(r_sys["kind"], "system")
        self.assertIn("撤回", r_sys["text"])

    def test_extensions_aligned_and_forward_tree_fidelity(self) -> None:
        # 扩展名集合与 wecom/media.py 对齐，VOICE_EXTS 收敛为真实录音后缀 .silk/.amr
        self.assertIs(wecom_parser.IMAGE_EXTS, wecom_media.IMAGE_EXTS)
        self.assertIs(wecom_parser.VIDEO_EXTS, wecom_media.VIDEO_EXTS)
        self.assertEqual(wecom_parser.VOICE_EXTS, frozenset({".silk", ".amr"}))
        for fname, expected_kind in (
            ("pic.avif", "image"),
            ("clip.mkv", "video"),
            ("old.3gp", "video"),
            ("talk.silk", "voice"),
            ("memo.amr", "voice"),
            ("demo.mp3", "file"),
            ("record.m4a", "file"),
            ("song.aac", "file"),
            ("lossless.flac", "file"),
        ):
            with self.subTest(fname=fname):
                m = wecom_parser._parse_media_payload(_make_media_pb(name=fname, size=512, md5_hex="c" * 32))
                self.assertIsNotNone(m)
                self.assertEqual(m["kind"], expected_kind)
        for fname in ("demo.mp3", "record.m4a", "song.aac", "lossless.flac", "clip.mp4"):
            with self.subTest(default_file=fname):
                m = wecom_parser._parse_media_payload(
                    _make_media_pb(name=fname, size=512, md5_hex="c" * 32),
                    default_kind="file",
                )
                self.assertIsNotNone(m)
                self.assertEqual(m["kind"], "file")

        # 转发子项同含嵌套卡片与正文时完整保留 body_text；语音子项与无名语音子项正确标 [语音]
        inner_sub1 = _make_forward_sub(1700000010, 0, "内层A", text="内层消息1")
        inner_sub2 = _make_forward_sub(1700000020, 0, "内层B", text="内层消息2")
        inner_card = _make_forward_card("内层记录", [inner_sub1, inner_sub2])

        sub_nested_and_text = _make_forward_sub(
            1700000100_000_000,  # 微秒时间戳
            4,
            "外层A",
            text="附带正文说明",
            nested_blob=inner_card,
        )
        sub_named_voice = _make_forward_sub(
            1700000200_000_000_000,  # 纳秒时间戳
            16,
            "外层B",
            media_blob=_make_media_pb(name="note.aac", size=2048, md5_hex="d" * 32),
        )
        sub_unnamed_voice = _make_forward_sub(
            1700000300,
            16,
            "外层C",
            media_blob=_make_media_pb(name="", size=1024, md5_hex="e" * 32),
        )
        outer = _make_forward_card("外层转发", [sub_nested_and_text, sub_named_voice, sub_unnamed_voice])
        res = wecom_parser.parse_message(4, outer)
        self.assertEqual(res["kind"], "record")
        items = res["record"]["items"]
        self.assertEqual(len(items), 4)
        self.assertEqual(items[0]["kind"], "record")
        self.assertTrue(items[0]["time"].startswith("2023-11-"))
        self.assertEqual(items[1]["kind"], "text")
        self.assertEqual(items[1]["text"], "附带正文说明")
        self.assertEqual(items[2]["kind"], "voice")
        self.assertEqual(items[2]["text"], "[语音] note.aac")
        self.assertTrue(items[2]["time"].startswith("2023-11-"))
        self.assertEqual(items[3]["kind"], "voice")
        self.assertEqual(items[3]["text"], "[语音]")

        # ct=123 单图 + 文字扁平化不受破坏且同步保留 title/url
        img_media = _make_media_pb(
            name="hero.avif",
            size=4096,
            md5_hex="f" * 32,
            url="https://example.com/hero",
        )
        sub_single = _make_forward_sub(1700000400, 14, "运营", text="配图说明文字", media_blob=img_media)
        ct123_blob = _make_forward_card("图文消息", [sub_single])
        res123 = wecom_parser.parse_message(123, ct123_blob)
        self.assertEqual(res123["kind"], "image")
        self.assertEqual(res123["text"], "配图说明文字")
        self.assertEqual(res123["title"], "hero.avif")
        self.assertEqual(res123["url"], "https://example.com/hero")
        self.assertEqual(len(res123["media_items"]), 1)


class WeComParserSafetyAndEdgeCasesTest(unittest.TestCase):
    """LOW-4 / MED-6: 时间戳溢出、递归防环、孤立代理对写 SQLite、入口类型安全。"""

    def test_fmt_ts_boundaries(self) -> None:
        self.assertEqual(wecom_parser._fmt_ts(10 ** 22), "")
        self.assertEqual(wecom_parser._fmt_ts(float("inf")), "")
        self.assertEqual(wecom_parser._fmt_ts(float("nan")), "")
        self.assertEqual(wecom_parser._fmt_ts(-100), "")
        self.assertEqual(wecom_parser._fmt_ts(True), "")
        self.assertEqual(wecom_parser._fmt_ts(None), "")

        sec_str = wecom_parser._fmt_ts(1700000000)
        self.assertRegex(sec_str, r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertEqual(wecom_parser._fmt_ts(1700000000 * 1000), sec_str)
        self.assertEqual(wecom_parser._fmt_ts(1700000000 * 1_000_000), sec_str)
        self.assertEqual(wecom_parser._fmt_ts(1700000000 * 1_000_000_000), sec_str)

    def test_format_record_summary_deep_and_cycle_safe(self) -> None:
        # 1200 层嵌套不抛 RecursionError
        cur = {"title": "leaf", "items": [{"sender": "A", "kind": "text", "text": "end"}]}
        for i in range(1200):
            cur = {
                "title": f"L{i}",
                "items": [{"sender": "A", "kind": "record", "record": cur}],
            }
        summary = wecom_parser.format_record_summary(cur)
        self.assertIn("[聊天记录] ...", summary)

        # 自环不抛 RecursionError
        cyc: dict = {"title": "loop", "items": []}
        cyc["items"].append({"sender": "A", "kind": "record", "record": cyc})
        cyc_summary = wecom_parser.format_record_summary(cyc)
        self.assertIn("[聊天记录] loop", cyc_summary)
        self.assertIn("[聊天记录] ...", cyc_summary)

    def test_lone_surrogate_sanitized_for_sqlite(self) -> None:
        # JSON 内含 \ud800 孤立代理对，解析后实测写入内存 sqlite3 不报错
        raw_json = r'{"title": "坏代理\ud800标题", "url": "https://example.com/s"}'
        res = wecom_parser.parse_message(10, raw_json)
        self.assertEqual(res["kind"], "link")
        self.assertNotIn("\ud800", res["title"])
        self.assertNotIn("\ud800", res["text"])

        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE m(title TEXT, text TEXT, url TEXT)")
        con.execute("INSERT INTO m VALUES (?, ?, ?)", (res["title"], res["text"], res["url"]))
        row = con.execute("SELECT title, text, url FROM m").fetchone()
        con.close()
        self.assertEqual(row[2], "https://example.com/s")
        self.assertIn("\ufffd", row[0])

    def test_entry_types_and_fallback_branches(self) -> None:
        # 整数/浮点 raw_content 不触发 bytes(int) OOM 或 TypeError
        self.assertEqual(wecom_parser.parse_message(0, 10 ** 10)["kind"], "system")
        self.assertEqual(wecom_parser.parse_message(0, 3.14)["kind"], "system")
        self.assertEqual(wecom_parser.parse_message(0, None)["kind"], "system")
        self.assertEqual(wecom_parser.parse_message(0, b"")["kind"], "system")
        self.assertEqual(wecom_parser.parse_message(0, memoryview(b"hello"))["text"], "hello")

        # 群成员变动仅在 SYSTEM_CTYPES 或非普通文本长 UID 列表时触发
        self.assertEqual(wecom_parser.parse_message(1001, "100;200;300")["text"], "[群成员变动]")
        self.assertEqual(wecom_parser.parse_message(0, "100;200;300")["text"], "100;200;300")
        self.assertEqual(
            wecom_parser.parse_message(999, "168885001;168885002;168885003")["text"],
            "[群成员变动]",
        )

        # extract_media_list 保留非 PB 裸字节 HEX32_FIND_RE 兜底
        raw_hash = b"raw-non-pb-header-" + (b"ab" * 16) + b"-tail"
        medias = wecom_parser.extract_media_list(raw_hash, default_kind="image")
        self.assertEqual(len(medias), 1)
        self.assertEqual(medias[0]["hashes"], ["ab" * 16])

        # 位置 ct=6、通话 ct=40、语音 ct=16、表情 ct=29
        loc_pb = _pb_str(1, "北京市朝阳区建国路88号")
        self.assertEqual(wecom_parser.parse_message(6, loc_pb)["kind"], "location")
        self.assertEqual(wecom_parser.parse_message(40, b"\x08\x01")["text"], "[音视频通话]")
        voice_pb = _make_media_pb(name="talk.silk", size=500, md5_hex="1" * 32) + _pb_str(50, "你好语音转文字")
        r_v = wecom_parser.parse_message(16, voice_pb)
        self.assertEqual(r_v["kind"], "voice")
        self.assertIn("你好语音转文字", r_v["text"])
        self.assertEqual(wecom_parser.parse_message(29, b"\x08\x01")["kind"], "emoji")


class WeComParserIssue71MediaAndExtraTest(unittest.TestCase):
    """Issue #71: 深层媒体特征提取、内部 CDN 长链剥离、视频防误判、XML 媒体与 raw_extra 解析。"""

    def test_imunion_cdn_url_stripped_publicly_but_kept_in_lookup_keys(self) -> None:
        imunion_url = (
            "https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia"
            "?param=v1_abcdef1234567890"
        )
        img_pb = _pb_str(2, "photo.jpg") + _pb_varint(4, 2048) + _pb_str(3, imunion_url) + _pb_str(25, "e" * 32)
        res = wecom_parser.parse_message(14, img_pb)
        self.assertEqual(res["kind"], "image")
        self.assertEqual(res["url"], "")
        self.assertEqual(len(res["media_items"]), 1)
        m0 = res["media_items"][0]
        self.assertEqual(m0["url"], "")
        self.assertIn("e" * 32, m0["hashes"])
        self.assertIn(imunion_url, m0["lookup_keys"])

        # 多层包裹的合并转发子项：递归提取深层媒体 + 剥离内部 CDN 长链
        wrapped_img = _pb_bytes(50, _pb_bytes(51, img_pb))
        sub_img = _make_forward_sub(1700000500, 14, "外部联系人", media_blob=wrapped_img)
        sub_txt = _make_forward_sub(1700000510, 0, "我", text="收到")
        fwd = _make_forward_card("互通聊天记录", [sub_img, sub_txt])
        res_fwd = wecom_parser.parse_message(4, fwd)
        self.assertEqual(res_fwd["kind"], "record")
        self.assertEqual(res_fwd["url"], "")
        items = res_fwd["record"]["items"]
        self.assertEqual(items[0]["kind"], "image")
        self.assertEqual(items[0]["url"], "")
        self.assertIn(imunion_url, items[0]["media_meta"]["lookup_keys"])
        self.assertIn("e" * 32, items[0]["media_meta"]["hashes"])

    def test_non_fixed_pb_hash_and_video_duration_and_thumb_filtering(self) -> None:
        # 有 fname + size，但 MD5 落在非固定字段 55：不得带着 hashes=[] 早退
        h_extra = "1234567890abcdef1234567890abcdef"
        pb_blob = _pb_str(2, "slide.png") + _pb_varint(4, 4096) + _pb_str(55, h_extra)
        res = wecom_parser.parse_message(14, pb_blob)
        self.assertEqual(len(res["media_items"]), 1)
        self.assertIn(h_extra, res["media_items"][0]["hashes"])

        # 视频消息：f4=15（时长秒）不被误判为 size；封面图 .jpg 子描述符被剔除
        thumb_pb = _pb_str(2, "cover.jpg") + _pb_varint(4, 12000) + _pb_str(10, "a" * 32)
        video_pb = (
            _pb_str(2, "demo.mp4")
            + _pb_varint(4, 15)
            + _pb_varint(19, 888888)
            + _pb_str(10, "b" * 32)
        )
        combined = _pb_bytes(1, thumb_pb) + _pb_bytes(2, video_pb)
        res_v = wecom_parser.parse_message(23, combined)
        self.assertEqual(res_v["kind"], "video")
        self.assertEqual(len(res_v["media_items"]), 1)
        self.assertEqual(res_v["media_items"][0]["name"], "demo.mp4")
        self.assertEqual(res_v["media_items"][0]["size"], 888888)
        self.assertIn("b" * 32, res_v["media_items"][0]["hashes"])

    def test_xml_media_and_raw_extra_parsing(self) -> None:
        img_xml = (
            '<msg><img md5="11111111111111111111111111111111"'
            ' hdmd5="22222222222222222222222222222222"'
            ' cdnbigimgurl="https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia?param=v1_img"'
            ' aeskey="aeskey1234567890abcd" length="1234" hdlength="56789"/></msg>'
        )
        r_img = wecom_parser.parse_message(14, img_xml)
        self.assertEqual(r_img["kind"], "image")
        self.assertEqual(r_img["url"], "")
        self.assertEqual(len(r_img["media_items"]), 1)
        self.assertEqual(r_img["media_items"][0]["hashes"][0], "22222222222222222222222222222222")
        self.assertEqual(r_img["media_items"][0]["size"], 56789)
        self.assertIn("aeskey1234567890abcd", r_img["media_items"][0]["lookup_keys"])

        vid_xml = (
            '<msg><video videomd5="33333333333333333333333333333333"'
            ' thumbmd5="44444444444444444444444444444444"'
            ' cdnvideourl="https://imunion.weixin.qq.com/cgi-bin/mmae-bin/tpdownloadmedia?param=v1_vid"'
            ' length="987654"/></msg>'
        )
        r_vid = wecom_parser.parse_message(23, vid_xml)
        self.assertEqual(r_vid["kind"], "video")
        self.assertEqual(r_vid["media_items"][0]["hashes"], ["33333333333333333333333333333333"])
        self.assertEqual(r_vid["media_items"][0]["size"], 987654)

        app_file_xml = (
            "<msg><appmsg><title>合同终稿</title><type>6</type>"
            "<appattach><totallen>65536</totallen><fileext>pdf</fileext>"
            "<fileid>fileid_contract_001</fileid></appattach></appmsg></msg>"
        )
        r_file = wecom_parser.parse_message(15, app_file_xml)
        self.assertEqual(r_file["kind"], "file")
        self.assertEqual(r_file["title"], "合同终稿.pdf")
        self.assertIn("fileid_contract_001", r_file["media_items"][0]["lookup_keys"])

        # raw_extra: JSON 为图片补充 md5/lookup_keys，为语音补充转文字
        extra_img = json.dumps({
            "file_md5": "55555555555555555555555555555555",
            "fileid": "extra_fileid_999999",
            "file_name": "extra_pic.jpg",
        })
        r_ex_img = wecom_parser.parse_message(14, b"\x08\x01", raw_extra=extra_img)
        self.assertEqual(r_ex_img["kind"], "image")
        self.assertIn("55555555555555555555555555555555", r_ex_img["media_items"][0]["hashes"])
        self.assertIn("extra_fileid_999999", r_ex_img["media_items"][0]["lookup_keys"])
        self.assertEqual(r_ex_img["media_items"][0]["name"], "extra_pic.jpg")

        extra_voice_json = json.dumps({"voice_text": "明天上午十点开评审会"})
        r_ex_voice = wecom_parser.parse_message(16, b"\x08\x01", raw_extra=extra_voice_json)
        self.assertEqual(r_ex_voice["kind"], "voice")
        self.assertEqual(r_ex_voice["text"], "[语音]\n明天上午十点开评审会")

        extra_voice_pb = _pb_str(1, "来自PB扩展字段的语音转文字")
        r_ex_voice_pb = wecom_parser.parse_message(16, b"\x08\x01", raw_extra=extra_voice_pb)
        self.assertIn("来自PB扩展字段的语音转文字", r_ex_voice_pb["text"])

    def test_long_lookup_key_real_video_pb_and_voice_duration_multi_extra(self) -> None:
        # 1) 超 512 字节非 URL 查找键不截断
        long_fileid = "306a02010004633061" + ("AbCdEf0123456789" * 45)
        self.assertGreater(len(long_fileid), 512)
        img_pb = _pb_str(2, long_fileid) + _pb_varint(4, 24576)
        r_long = wecom_parser.parse_message(14, img_pb)
        self.assertEqual(r_long["kind"], "image")
        self.assertEqual(len(r_long["media_items"]), 1)
        self.assertIn(long_fileid, r_long["media_items"][0]["lookup_keys"])

        # 2) 真实 ct=23 视频 PB：f1 前导/移动端路径、f2 长 fileid、f3/f204 真实体积、f4 时长、f5/f6 宽高、f8 封面/f9 真视频 MD5、f202 macOS 容器路径
        cover_md5 = "11111111111111111111111111111111"
        video_md5 = "99999999999999999999999999999999"
        mac_sandbox_path = (
            "/Users/alice/Library/Containers/com.tencent.WeWorkMac/Data/"
            "Documents/Profiles/ABCDEF0123456789ABCDEF0123456789/Caches/Videos/clip_real.mp4"
        )
        real_video_pb = (
            _pb_str(1, "/storage/emulated/0/DCIM/WeixinWork/mmexport17000001.mp4")
            + _pb_str(2, long_fileid)
            + _pb_varint(3, 10838472)
            + _pb_varint(4, 28)
            + _pb_varint(5, 1920)
            + _pb_varint(6, 1080)
            + _pb_str(8, cover_md5)
            + _pb_str(9, video_md5)
            + _pb_str(202, mac_sandbox_path)
            + _pb_varint(204, 10838472)
        )
        r_vid = wecom_parser.parse_message(23, real_video_pb)
        self.assertEqual(r_vid["kind"], "video")
        self.assertEqual(len(r_vid["media_items"]), 1)
        vm = r_vid["media_items"][0]
        self.assertEqual(vm["name"], "mmexport17000001.mp4")
        self.assertEqual(vm["size"], 10838472)
        self.assertEqual(vm["hashes"][0], video_md5)
        self.assertIn(cover_md5, vm["hashes"])
        self.assertIn(long_fileid, vm["lookup_keys"])
        self.assertIn(mac_sandbox_path, vm["lookup_keys"])

        # 仅含 f204（无 f3）与前导斜杠文件名 /video_xxx.mp4，且 f5=1920 不被误当 size
        vid_f204_pb = (
            _pb_str(1, "/video_only_f204.mp4")
            + _pb_varint(4, 12)
            + _pb_varint(5, 1920)
            + _pb_varint(6, 1080)
            + _pb_str(9, video_md5)
            + _pb_varint(204, 524288)
        )
        r_v204 = wecom_parser.parse_message(23, vid_f204_pb)
        self.assertEqual(r_v204["media_items"][0]["name"], "video_only_f204.mp4")
        self.assertEqual(r_v204["media_items"][0]["size"], 524288)

        # 无 f3/f204 时，f5=1920 像素宽度不得被误取为视频字节大小
        vid_no_size_pb = (
            _pb_str(1, "/video_no_size.mp4")
            + _pb_varint(4, 9)
            + _pb_varint(5, 1920)
            + _pb_varint(6, 1080)
            + _pb_str(9, video_md5)
        )
        r_vns = wecom_parser.parse_message(23, vid_no_size_pb)
        self.assertEqual(r_vns["media_items"][0]["size"], 0)

        # 沙盒路径与前导斜杠媒体路径绝不作为聊天正文噪声输出
        self.assertTrue(wecom_parser._is_sandbox_path(mac_sandbox_path))
        self.assertTrue(wecom_parser._is_sandbox_path("/storage/emulated/0/DCIM/WeixinWork/mmexport1.mp4"))
        self.assertTrue(wecom_parser._is_sandbox_path("/video_xxx.mp4"))
        self.assertEqual(wecom_parser._deep_pb_strings(_pb_str(1, mac_sandbox_path)), [])

        # 3) 真实 ct=16 语音时长 f7 与多列 raw_extra 合并去重
        voice_pb = _pb_varint(7, 6) + _pb_str(10, "a" * 32)
        r_v_only = wecom_parser.parse_message(16, voice_pb)
        self.assertEqual(r_v_only["kind"], "voice")
        self.assertEqual(r_v_only["text"], "[语音 6″]")

        r_v_multi = wecom_parser.parse_message(
            16,
            voice_pb,
            raw_extra=(
                json.dumps({"file_md5": "b" * 32}),
                _pb_str(1, "今天下午三点评审"),
                "今天下午三点评审",
            ),
        )
        self.assertEqual(r_v_multi["text"], "[语音 6″]\n今天下午三点评审")
        self.assertIn("b" * 32, r_v_multi["media_items"][0]["hashes"])

        # 非法时长（0 或 >86400）回退为无时长 [语音]
        self.assertEqual(wecom_parser.parse_message(16, _pb_varint(7, 999999))["text"], "[语音]")

        # 4) 合并转发顶层子项记录原始 file_index 且语音子项提取时长
        sub0 = _make_forward_sub(
            1700000200,
            14,
            sender="甲",
            media_blob=_make_media_pb(name="later.jpg", size=2048, md5_hex="c" * 32),
        )
        sub1 = _make_forward_sub(
            1700000100,
            14,
            sender="乙",
            media_blob=_make_media_pb(name="earlier.jpg", size=4096, md5_hex="d" * 32),
        )
        sub2 = _make_forward_sub(
            1700000300,
            16,
            sender="丙",
            media_blob=_pb_varint(7, 14) + _pb_str(10, "e" * 32),
        )
        fwd_res = wecom_parser.parse_message(4, _make_forward_card("项目讨论", [sub0, sub1, sub2]))
        self.assertEqual(fwd_res["kind"], "record")
        items = fwd_res["record"]["items"]
        self.assertEqual(len(items), 3)
        # 按时间排序后 sub1 在前、sub0 在后，但各自保留原始 file_index
        self.assertEqual(items[0]["title"], "earlier.jpg")
        self.assertEqual(items[0]["media_meta"]["file_index"], 1)
        self.assertEqual(items[1]["title"], "later.jpg")
        self.assertEqual(items[1]["media_meta"]["file_index"], 0)
        self.assertEqual(items[2]["kind"], "voice")
        self.assertEqual(items[2]["text"], "[语音 14″]")
        self.assertEqual(items[2]["media_meta"]["file_index"], 2)

    def test_issue85_ctype102_audio_file_and_pb_voice_transcript(self) -> None:
        # 1) ctype=102 扩展文件消息的 .mp3 / .m4a / .mp4 / .pdf 均归为 file
        for fname in ("demo.mp3", "meeting.m4a", "clip.mp4", "spec.pdf"):
            with self.subTest(ctype102=fname):
                blob = _make_media_pb(name=fname, size=8192, md5_hex="a" * 32)
                res = wecom_parser.parse_message(102, blob)
                self.assertEqual(res["kind"], "file")
                self.assertEqual(res["title"], fname)
                self.assertEqual(res["text"], "[文件] " + fname)
                self.assertEqual(len(res["media_items"]), 1)
                self.assertEqual(res["media_items"][0]["kind"], "file")

        # 2) 合并转发 ct=4 内 sub_ct=15 与 sub_ct=102 的 .mp3 子项均归为 file
        sub_15 = _make_forward_sub(
            1700001100,
            15,
            sender="甲",
            media_blob=_make_media_pb(name="bgm.mp3", size=4096, md5_hex="b" * 32),
        )
        sub_102 = _make_forward_sub(
            1700001200,
            102,
            sender="乙",
            media_blob=_make_media_pb(name="podcast.mp3", size=8192, md5_hex="c" * 32),
        )
        fwd = wecom_parser.parse_message(4, _make_forward_card("音频资料", [sub_15, sub_102]))
        self.assertEqual(fwd["kind"], "record")
        items = fwd["record"]["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["kind"], "file")
        self.assertEqual(items[0]["text"], "[文件] bgm.mp3")
        self.assertEqual(items[1]["kind"], "file")
        self.assertEqual(items[1]["text"], "[文件] podcast.mp3")

        # 3) Info.db :: MESSAGE.extras Protobuf 语音转写精准提取 f20.f7，拦截 f4 发送者姓名与高字段号信封
        voice_pb = _pb_varint(7, 8) + _pb_str(10, "d" * 32)
        f20_payload = _pb_str(1, "998877665544332211") + _pb_varint(2, 1700001300) + _pb_str(7, "请确认明天上线时间")
        extras_transcribed = (
            _pb_varint(3, 1688850001)
            + _pb_str(4, "张三")
            + _pb_varint(57, 1)
            + _pb_bytes(20, f20_payload)
        )
        r_trans = wecom_parser.parse_message(16, voice_pb, raw_extra=extras_transcribed)
        self.assertEqual(r_trans["kind"], "voice")
        self.assertEqual(r_trans["text"], "[语音 8″]\n请确认明天上线时间")
        self.assertNotIn("张三", r_trans["text"])

        # 未转写语音（仅元数据 f3/f4/f57，或仅 f3/f4）绝不把发送者姓名误当转写
        extras_untrans_57 = _pb_varint(3, 1688850001) + _pb_str(4, "张三") + _pb_varint(57, 1)
        r_untrans1 = wecom_parser.parse_message(16, voice_pb, raw_extra=extras_untrans_57)
        self.assertEqual(r_untrans1["text"], "[语音 8″]")

        extras_untrans_34 = _pb_varint(3, 1688850001) + _pb_str(4, "李四")
        r_untrans2 = wecom_parser.parse_message(16, voice_pb, raw_extra=extras_untrans_34)
        self.assertEqual(r_untrans2["text"], "[语音 8″]")

        # 主库高字段号信封（>= 1000）不误提取
        high_fno_extra = _pb_str(1002, "内部路由标记") + _pb_varint(3045, 1)
        r_high = wecom_parser.parse_message(16, voice_pb, raw_extra=high_fno_extra)
        self.assertEqual(r_high["text"], "[语音 8″]")


if __name__ == "__main__":
    unittest.main()
