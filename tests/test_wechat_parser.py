"""个人微信消息解析器（wxarchive.parser）DoS 防护、内容保真与异常安全单测（全离线合成样本）。"""
from __future__ import annotations

import json
import sqlite3
import time
import unittest

from wxarchive import parser


class WechatParserDosAndXmlSecurityTest(unittest.TestCase):
    """HIGH-8: Expat 无 DTD/ENTITY 防护、6 处 ReDoS 线性化与语音 Varint 10 字节上限。"""

    def test_expat_blocks_dtd_and_billion_laughs_but_preserves_cdata_doctype(self) -> None:
        # 4 层实体放大（Billion Laughs）必须在 0 字节阶段直接拦截
        bomb = (
            '<?xml version="1.0"?>'
            "<!DOCTYPE lolz ["
            '<!ENTITY lol "lol">'
            '<!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
            '<!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">'
            '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
            '<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">'
            "]>"
            "<msg><appmsg><type>5</type><title>&lol4;</title></appmsg></msg>"
        )
        t0 = time.monotonic()
        self.assertIsNone(parser._parse_xml_lenient(bomb))
        res_bomb = parser.parse(49, bomb)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        self.assertNotIn("lollollollol", res_bomb["title"])

        # 普通 <!DOCTYPE 也被拦截
        dtd_only = '<!DOCTYPE foo><msg><title>hi</title></msg>'
        self.assertIsNone(parser._parse_xml_lenient(dtd_only))

        # CDATA 内合法出现的 <!DOCTYPE html> 与转义 &lt;!DOCTYPE html&gt; 必须完整解析
        cdata_msg = (
            "<msg><appmsg><type>5</type>"
            "<title><![CDATA[<!DOCTYPE html><html><body>Hi</body></html>]]></title>"
            "<des>&lt;!DOCTYPE html&gt; 说明</des>"
            "<url>https://example.com/doc</url>"
            "</appmsg></msg>"
        )
        res_ok = parser.parse(49, cdata_msg)
        self.assertEqual(res_ok["kind"], "link")
        self.assertEqual(res_ok["title"], "<!DOCTYPE html><html><body>Hi</body></html>")
        self.assertIn("<!DOCTYPE html> 说明", res_ok["text"])
        self.assertEqual(res_ok["url"], "https://example.com/doc")

    def test_six_redos_patterns_and_voice_varint_finish_in_milliseconds(self) -> None:
        # 1) _xml_attr
        t0 = time.monotonic()
        self.assertIsNone(parser._xml_attr("<img " * 40000, "img", "md5"))
        self.assertLess(time.monotonic() - t0, 0.5)

        # 2) _find_safe（未闭合 + 大量自闭合）
        t0 = time.monotonic()
        self.assertIsNone(parser._find_safe("<title>" * 40000, "title"))
        self.assertIsNone(parser._find_safe("<title/>" * 40000, "title"))
        self.assertLess(time.monotonic() - t0, 0.5)

        # 3) _expand_cdata（原 PLACEHOLDER_RE）
        t0 = time.monotonic()
        raw_cd = "<![CDATA[" * 40000
        self.assertEqual(parser._expand_cdata(raw_cd), raw_cd)
        self.assertLess(time.monotonic() - t0, 0.5)

        # 4) _parse_record / _extract_record_desc
        t0 = time.monotonic()
        bad_rec = "<recorditem>" * 40000
        self.assertIsNone(parser._parse_record(bad_rec))
        self.assertEqual(parser._extract_record_desc(bad_rec), "")
        self.assertLess(time.monotonic() - t0, 0.5)

        # 5) strip_tags
        t0 = time.monotonic()
        self.assertEqual(parser.strip_tags("<" * 80000), "<" * 80000)
        self.assertEqual(parser.strip_tags("<a " * 40000), ("<a " * 40000).strip())
        self.assertLess(time.monotonic() - t0, 0.5)

        # 6) _clean_xml
        t0 = time.monotonic()
        self.assertTrue(parser._clean_xml("<?xml " * 40000).startswith("<?xml"))
        self.assertLess(time.monotonic() - t0, 0.5)

        # 7) 100KB 0xFF 语音 read_varint（直接作为 key 与作为 wt=0 的 varint 值）
        t0 = time.monotonic()
        self.assertEqual(parser._extract_voice_transcript(b"\xff" * 100_000), "")
        self.assertEqual(parser._extract_voice_transcript(b"\x08" + b"\xff" * 100_000), "")
        self.assertLess(time.monotonic() - t0, 0.5)

    def test_find_tag_span_linear_caches_gt_and_close_tag_in_linear_time(self) -> None:
        # 1) 重复未闭合开始标签 + 末尾单 '>'（无缓存 gt 会退化为 O(N^2)）
        t0 = time.monotonic()
        self.assertIsNone(parser._find_tag_span_linear("<title " * 40000 + ">", "title"))
        self.assertEqual(
            parser._extract_tag_linear("<title " * 40000 + ">ok</title>", "title"),
            "ok",
        )
        self.assertLess(time.monotonic() - t0, 0.5)

        # 2) 大量空 CDATA + 末尾闭合标签（无缓存 c_idx 会退化为 O(N^2)）
        payload = "<recorditem>" + "<![CDATA[]]>" * 40000 + "</recorditem>"
        t0 = time.monotonic()
        span = parser._find_tag_span_linear(payload, "recorditem")
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertIsNotNone(span)
        assert span is not None
        self.assertEqual(span[0], 0)
        self.assertEqual(span[3], len(payload))

        # 3) CDATA 内嵌伪闭合标签，跳过所有 CDATA 定位真实闭合标签且保持线性耗时
        fake_close = "<recorditem>" + "<![CDATA[</recorditem>]]>" * 20000 + "</recorditem>"
        t0 = time.monotonic()
        span2 = parser._find_tag_span_linear(fake_close, "recorditem")
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertIsNotNone(span2)
        assert span2 is not None
        self.assertEqual(span2[3], len(fake_close))


class WechatParserFidelityAndSafetyTest(unittest.TestCase):
    """HIGH-10 / MED-7 / LOW-7 / MED-6: 内容保真、异常安全、VoIP 与防递归。"""

    def test_main_location_attributes_children_broken_xml_and_no_trailing_space(self) -> None:
        # 1) 属性形式（微信真实最常见形态）
        res_attr = parser.parse(
            48,
            '<msg><location x="39.9" y="116.4" label="北京市朝阳区" poiname="国贸" /></msg>',
        )
        self.assertEqual(res_attr["kind"], "location")
        self.assertEqual(res_attr["text"], "[位置] 北京市朝阳区 国贸")

        # 2) 单缺字段无尾随空格 & 同名去重
        res_only_label = parser.parse(48, '<msg><location label="北京市朝阳区" poiname="" /></msg>')
        self.assertEqual(res_only_label["text"], "[位置] 北京市朝阳区")
        res_dup = parser.parse(48, '<msg><location label="国贸" poiname="国贸" /></msg>')
        self.assertEqual(res_dup["text"], "[位置] 国贸")
        res_empty = parser.parse(48, "<msg><location /></msg>")
        self.assertEqual(res_empty["text"], "[位置]")

        # 3) 子元素形式
        res_child = parser.parse(
            48,
            "<msg><location><label>上海市</label><poiname>外滩</poiname></location></msg>",
        )
        self.assertEqual(res_child["text"], "[位置] 上海市 外滩")

        # 4) 损坏 XML 回退（含单引号与实体）
        res_broken = parser.parse(
            48,
            "<msg><location label='A &amp; B' poiname='C'><unclosed>",
        )
        self.assertEqual(res_broken["text"], "[位置] A & B C")

    def test_main_text_and_record_dt1_preserve_generics_math_kaomoji_and_strip_inline_tags(self) -> None:
        sample = "代码 List<String> 且 a < b && c > d 颜文字 <_< 字面 <div> 和 &lt;span&gt;"
        res = parser.parse(1, sample)
        self.assertEqual(res["kind"], "text")
        self.assertEqual(res["text"], sample)

        # 精准剥离微信内联标签 <a href> / <_wc_custom_link_> / <br/>
        inline = (
            '第一行<BR/>第二行<br />请点击<a href="https://example.com">链接</a>'
            '或<_wc_custom_link_ href="weixin://x">重新编辑</_wc_custom_link_> 保留 List<String>'
        )
        res_inline = parser.parse(1, inline)
        self.assertEqual(res_inline["text"], "第一行\n第二行\n请点击链接或重新编辑 保留 List<String>")

        # MAIN_TEXT 含 <refermsg>...</refermsg> 抽离并移出正文
        with_ref = (
            "同意 List<String> 方案\n"
            "<refermsg><displayname>张三</displayname><type>1</type>"
            "<content>建议用 List&lt;String&gt; &amp;&amp; a &lt; b</content></refermsg>"
        )
        res_ref = parser.parse(1, with_ref)
        self.assertEqual(res_ref["kind"], "text")
        self.assertEqual(res_ref["text"], "同意 List<String> 方案")
        self.assertEqual(res_ref["quoted"], "张三：建议用 List<String> && a < b")

        # 转发 dt="1" 保真泛型/不等式/颜文字/字面 <div> 且剥离内联标签
        rec_xml = (
            "<msg><appmsg><type>19</type><title>技术讨论</title>"
            "<recorditem><![CDATA[<recordinfo><title>技术讨论</title><datalist>"
            '<dataitem datatype="1"><sourcename>Alice</sourcename>'
            "<datadesc>List&lt;String&gt; &amp; a &lt; b &amp;&amp; c &gt; d &lt;_&lt; &lt;div&gt;</datadesc>"
            "</dataitem>"
            '<dataitem datatype="1"><sourcename>Bob</sourcename>'
            '<datadesc>行1&lt;br/&gt;&lt;a href="https://example.com"&gt;点我&lt;/a&gt;</datadesc>'
            "</dataitem>"
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        rec_res = parser.parse(49, rec_xml)
        self.assertEqual(rec_res["kind"], "record")
        items = rec_res["record"]["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["text"], "List<String> & a < b && c > d <_< <div>")
        self.assertEqual(items[1]["text"], "行1\n点我")

    def test_revoke_sysmsg_cdata_and_main_voip_variants(self) -> None:
        # 撤回系统消息 CDATA 不被清空
        revoke_xml = (
            '<sysmsg type="revokemsg"><revokemsg>'
            '<replacemsg><![CDATA["张三"撤回了一条消息]]></replacemsg>'
            "</revokemsg></sysmsg>"
        )
        res_rev = parser.parse(10000, revoke_xml)
        self.assertEqual(res_rev["kind"], "system")
        self.assertEqual(res_rev["text"], '"张三"撤回了一条消息')

        # MAIN_VOIP = 50: 语音 VoIPBubbleMsg
        voip_voice = (
            "<msg><VoIPBubbleMsg>"
            "<msg><![CDATA[通话时长 01:23]]></msg>"
            "<room_type>1</room_type>"
            "</VoIPBubbleMsg></msg>"
        )
        r_vv = parser.parse(50, voip_voice)
        self.assertEqual(r_vv["kind"], "system")
        self.assertEqual(r_vv["text"], "[语音通话] 通话时长 01:23")

        # MAIN_VOIP = 50: 视频 VoIPBubbleMsg
        voip_video = (
            "<VoIPBubbleMsg>"
            "<msg><![CDATA[已取消]]></msg>"
            "<room_type>0</room_type>"
            "</VoIPBubbleMsg>"
        )
        r_vd = parser.parse(50, voip_video)
        self.assertEqual(r_vd["kind"], "system")
        self.assertEqual(r_vd["text"], "[视频通话] 已取消")

        # MAIN_VOIP = 50: voipinvitemsg
        voip_inv = "<msg><voipinvitemsg><roomid>987654</roomid><invitetype>0</invitetype></voipinvitemsg></msg>"
        r_inv = parser.parse(50, voip_inv)
        self.assertEqual(r_inv["kind"], "system")
        self.assertEqual(r_inv["text"], "[视频通话]")
        self.assertNotIn("987654", r_inv["text"])

        # MAIN_VOIP = 50: 纯字符串 & 未知 XML 不泄漏原文或数字
        self.assertEqual(parser.parse(50, "voip_content_voice")["text"], "[语音通话]")
        self.assertEqual(parser.parse(50, "voip_content_video")["text"], "[视频通话]")
        r_unk = parser.parse(50, "<msg><voipmsg><status>42</status></voipmsg></msg>")
        self.assertEqual(r_unk["kind"], "system")
        self.assertEqual(r_unk["text"], "[音视频通话]")

    def test_voice_length_local_type_and_surrogates_safety(self) -> None:
        # 400 位 voicelength 不抛 OverflowError，负数与阿拉伯数字兜底 0
        for raw_len, expected in (
            ("9" * 400, "[语音 0″]"),
            ("-5000", "[语音 0″]"),
            ("٣٠٠٠", "[语音 0″]"),
            ("1500", "[语音 2″]"),
            ("3000", "[语音 3″]"),
        ):
            with self.subTest(raw_len=raw_len[:10]):
                res = parser.parse(34, f'<msg><voicemsg voicelength="{raw_len}" /></msg>')
                self.assertEqual(res["kind"], "voice")
                self.assertEqual(res["text"], expected)

        # 语音 packed_info_data 传入 memoryview 不抛 AttributeError 且正常提取转文字
        transcript_bytes = "你好语音转文字".encode("utf-8")
        sub_field_2 = bytes([0x12, len(transcript_bytes)]) + transcript_bytes
        pb_field_5 = bytes([0x2A, len(sub_field_2)]) + sub_field_2
        mv_packed = memoryview(pb_field_5)
        self.assertEqual(parser._extract_voice_transcript(mv_packed), "你好语音转文字")
        res_mv = parser.parse(34, '<msg><voicemsg voicelength="2000" /></msg>', packed=mv_packed)
        self.assertEqual(res_mv["kind"], "voice")
        self.assertEqual(res_mv["text"], "[语音 2″]\n你好语音转文字")

        # local_type 非整型不抛 TypeError
        for bad_type in (None, "not-an-int", True, []):
            res = parser.parse(bad_type, "hello")  # type: ignore[arg-type]
            self.assertEqual(res["kind"], "other")
            self.assertEqual(res["text"], "hello")

        # 孤立 UTF-16 代理对 \ud800 安全清洗，可入库 SQLite 与 json.dumps，且不炸合并转发
        sur_text = "前半\ud800后半"
        res_sur = parser.parse(1, sur_text)
        self.assertEqual(res_sur["text"], "前半\ufffd后半")
        encoded = json.dumps(res_sur, ensure_ascii=False)
        self.assertIn("前半\ufffd后半", encoded)
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE t(x TEXT)")
        con.execute("INSERT INTO t VALUES(?)", (res_sur["text"],))
        self.assertEqual(con.execute("SELECT x FROM t").fetchone()[0], "前半\ufffd后半")
        con.close()

        # 含孤立代理对的合并转发不静默丢失
        sur_rec = (
            "<msg><appmsg><type>19</type><title>含坏代理\ud800转发</title>"
            "<recorditem><![CDATA[<recordinfo><title>含坏代理\ud800转发</title><datalist>"
            '<dataitem datatype="1"><sourcename>A</sourcename><datadesc>内容\ud800测试</datadesc></dataitem>'
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        res_sur_rec = parser.parse(49, sur_rec)
        self.assertEqual(res_sur_rec["kind"], "record")
        self.assertEqual(res_sur_rec["record"]["items"][0]["text"], "内容\ufffd测试")

    def test_appmsg_direct_children_no_steal_recorditem_no_hijack_and_literal_closing_tag(self) -> None:
        # 1) 空/自闭合 <title/> / <url/> 不串取 <refermsg> 或深层嵌套节点
        empty_app = (
            "<msg><appmsg><type>5</type><title/><des/><url/>"
            "<refermsg><title>被盗标题</title><url>https://evil.example/steal</url></refermsg>"
            "</appmsg></msg>"
        )
        res_empty = parser.parse(49, empty_app)
        self.assertEqual(res_empty["kind"], "link")
        self.assertEqual(res_empty["title"], "")
        self.assertEqual(res_empty["url"], "")

        # 2) 字面 <recorditem> 不抢占 APP_LINK / APP_FILE
        link_with_lit = (
            "<msg><appmsg><type>5</type>"
            "<title>讨论 &lt;recorditem&gt; 语法</title>"
            "<des><![CDATA[包含 <recorditem> 字面量]]></des>"
            "<url>https://example.com/article</url>"
            "</appmsg></msg>"
        )
        res_link = parser.parse(49, link_with_lit)
        self.assertEqual(res_link["kind"], "link")
        self.assertEqual(res_link["url"], "https://example.com/article")

        file_with_lit = (
            "<msg><appmsg><type>6</type>"
            "<title><![CDATA[<recorditem>_notes.txt]]></title>"
            "</appmsg></msg>"
        )
        res_file = parser.parse(49, file_with_lit)
        self.assertEqual(res_file["kind"], "file")
        self.assertIn("<recorditem>_notes.txt", res_file["text"])

        # 3) 含字面 </recorditem> 与 List<String> 的合并转发完整保留全部记录
        tricky_rec = (
            "<msg><appmsg><type>19</type><title>边界转发</title>"
            "<recorditem><![CDATA[<recordinfo><title>边界转发</title><datalist>"
            '<dataitem datatype="1"><sourcename>A</sourcename>'
            "<datadesc>第一条含 &lt;/recorditem&gt; 与 List&lt;String&gt;</datadesc>"
            "</dataitem>"
            '<dataitem datatype="1"><sourcename>B</sourcename>'
            "<datadesc>第二条紧跟其后</datadesc>"
            "</dataitem>"
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        res_tricky = parser.parse(49, tricky_rec)
        self.assertEqual(res_tricky["kind"], "record")
        items = res_tricky["record"]["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["text"], "第一条含 </recorditem> 与 List<String>")
        self.assertEqual(items[1]["text"], "第二条紧跟其后")

        # 4) 外层实体转义内层 recordinfo（含 List<String> 与 </recorditem>）不被二次 html.unescape 炸毁
        escaped_outer = (
            "<msg><appmsg><type>19</type><title>实体外层</title>"
            "<recorditem>&lt;recordinfo&gt;&lt;title&gt;实体外层&lt;/title&gt;&lt;datalist&gt;"
            '&lt;dataitem datatype="1"&gt;&lt;sourcename&gt;A&lt;/sourcename&gt;'
            "&lt;datadesc&gt;List&amp;lt;String&amp;gt; 和 &amp;lt;/recorditem&amp;gt;&lt;/datadesc&gt;"
            "&lt;/dataitem&gt;"
            '&lt;dataitem datatype="1"&gt;&lt;sourcename&gt;B&lt;/sourcename&gt;'
            "&lt;datadesc&gt;第二条&lt;/datadesc&gt;"
            "&lt;/dataitem&gt;"
            "&lt;/datalist&gt;&lt;/recordinfo&gt;</recorditem></appmsg></msg>"
        )
        res_esc = parser.parse(49, escaped_outer)
        self.assertEqual(res_esc["kind"], "record")
        self.assertEqual(len(res_esc["record"]["items"]), 2)
        self.assertEqual(res_esc["record"]["items"][0]["text"], "List<String> 和 </recorditem>")
        self.assertEqual(res_esc["record"]["items"][1]["text"], "第二条")

        # 5) 损坏外层 XML + CDATA 内含字面 </recorditem> 走线性兜底不截断
        broken_outer = (
            "<msg><unclosed><appmsg><type>19</type><title>损坏外层</title>"
            "<recorditem><![CDATA[<recordinfo><title>损坏外层</title><datalist>"
            '<dataitem datatype="1"><sourcename>A</sourcename>'
            "<datadesc>原文含 </recorditem> 不截断</datadesc>"
            "</dataitem>"
            '<dataitem datatype="1"><sourcename>B</sourcename>'
            "<datadesc>第二条还在</datadesc>"
            "</dataitem>"
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        extracted = parser._extract_tag_linear(broken_outer, "recorditem")
        self.assertIsNotNone(extracted)
        self.assertIn("第二条还在", extracted)

        # 6) 无 <type> 但存在直接子节点 <recorditem> 且无 <refermsg> 时进入 record 分支
        notype_rec = (
            "<msg><appmsg><title>无类型转发</title>"
            "<recorditem><![CDATA[<recordinfo><title>无类型转发</title><datalist>"
            '<dataitem datatype="1"><sourcename>A</sourcename><datadesc>内容1</datadesc></dataitem>'
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        res_notype = parser.parse(49, notype_rec)
        self.assertEqual(res_notype["kind"], "record")
        self.assertEqual(res_notype["record"]["items"][0]["text"], "内容1")

    def test_format_record_text_depth_limit_and_cycle_detection(self) -> None:
        # 1200 层嵌套字典不抛 RecursionError
        deep: dict = {"title": "leaf", "items": []}
        for i in range(1200):
            deep = {
                "title": f"layer-{i}",
                "items": [{"sender": "A", "time": "", "kind": "record", "text": "", "record": deep}],
            }
        txt_deep = parser._format_record_text(deep)
        self.assertIn("嵌套过深已省略", txt_deep)

        # 自引用环不抛 RecursionError
        cyclic: dict = {"title": "环", "items": []}
        cyclic["items"].append({"sender": "A", "time": "", "kind": "record", "text": "", "record": cyclic})
        txt_cyc = parser._format_record_text(cyclic)
        self.assertIn("嵌套过深已省略", txt_cyc)

    def test_dead_code_removed_and_bad_amp_re_ascii_digits(self) -> None:
        self.assertFalse(hasattr(parser, "_text_of"))
        self.assertFalse(hasattr(parser, "_find"))
        # 全角数字 &#１２３; 不被 BAD_AMP_RE 放行（会被转义为 &amp;#１２３;）
        self.assertEqual(parser.BAD_AMP_RE.sub("&amp;", "&#１２３;"), "&amp;#１２３;")
        # ASCII 数字 &#123; 保留
        self.assertEqual(parser.BAD_AMP_RE.sub("&amp;", "&#123;"), "&#123;")

    def test_strip_sender_prefix_and_refermsg_zero_false_positives(self) -> None:
        # 1) 精准剥离微信内部账号、精确匹配 sender 与群聊 known_users 中的自定义微信号
        self.assertEqual(
            parser.strip_sender_prefix("wxid_member_demo01:\n有", is_group=True),
            ("wxid_member_demo01", "有"),
        )
        self.assertEqual(
            parser.strip_sender_prefix("gh_123456:\r\n通知", is_group=True),
            ("gh_123456", "通知"),
        )
        self.assertEqual(
            parser.strip_sender_prefix("user@openim:\n你好", is_group=True),
            ("user@openim", "你好"),
        )
        self.assertEqual(
            parser.strip_sender_prefix("custom_alias:\n正文", sender="custom_alias", is_group=False),
            ("custom_alias", "正文"),
        )
        self.assertEqual(
            parser.strip_sender_prefix(
                "custom_member:\n群内消息",
                is_group=True,
                known_users={"custom_member"},
            ),
            ("custom_member", "群内消息"),
        )

        # 2) 零误伤边界：普通手打文本、@chatroom、URL 及非群聊未知自定义前缀 100% 原样保留
        untouched_cases = (
            ("TODO:\n1. 检查", "", True, {"custom_member"}),
            ("注意:\n明天开会", "", True, {"custom_member"}),
            ("Alice:\n不在通讯录", "", True, {"custom_member"}),
            ("12345@chatroom:\n标题", "12345@chatroom", True, {"12345@chatroom"}),
            ("https://example.com\n链接", "", True, {"custom_member"}),
            ("custom_member:\n非群聊不剥离", "", False, {"custom_member"}),
            ("wxid_member_demo01:\n非群聊未知sender", "", False, None),
        )
        for text, sender, is_group, known in untouched_cases:
            with self.subTest(text=text):
                self.assertEqual(
                    parser.strip_sender_prefix(text, sender=sender, is_group=is_group, known_users=known),
                    ("", text),
                )

        # 3) <refermsg> 剥离被引用正文中的 wxid_ 前缀
        quote_xml = (
            "<msg><appmsg><type>57</type><title>收到</title>"
            "<refermsg><type>1</type><displayname>测试成员</displayname>"
            "<chatusr>wxid_member_demo01</chatusr><fromusr>12345@chatroom</fromusr>"
            "<content>wxid_member_demo01:\n有</content>"
            "</refermsg></appmsg></msg>"
        )
        res_q = parser.parse(49, quote_xml)
        self.assertEqual(res_q["kind"], "quote")
        self.assertEqual(res_q["text"], "收到")
        self.assertEqual(res_q["quoted"], "测试成员：有")
        self.assertNotIn("wxid_", res_q["quoted"])

        # 4) 合并转发 <refermsgitem> 剥离被引用正文中的 wxid_ 前缀
        rec_ref_xml = (
            "<msg><appmsg><type>19</type><title>群聊的聊天记录</title>"
            "<recorditem><![CDATA[<recordinfo><title>群聊的聊天记录</title><datalist>"
            '<dataitem datatype="1"><sourcename>张三</sourcename><datadesc>好的</datadesc>'
            "<refermsgitem><displayname>测试成员</displayname>"
            "<chatusr>wxid_member_demo01</chatusr><fromusr>12345@chatroom</fromusr>"
            "<content>wxid_member_demo01:\n有</content></refermsgitem>"
            "</dataitem></datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        res_rec = parser.parse(49, rec_ref_xml)
        self.assertEqual(res_rec["kind"], "record")
        self.assertEqual(res_rec["record"]["items"][0]["quoted"], "测试成员：有")
        self.assertNotIn("wxid_", res_rec["record"]["items"][0]["quoted"])

    def test_sysmsg_revoke_and_template_denoising(self) -> None:
        # 1) 真实形态 revokemsg（正常 XML）：仅提取 <replacemsg>，彻底剔除 <session>/<msgid>/<announcement_id>0
        revoke_real = (
            '<sysmsg type="revokemsg"><revokemsg>'
            "<session>12345@chatroom</session>"
            "<msgid>10001</msgid>"
            "<newmsgid>900000001</newmsgid>"
            '<replacemsg><![CDATA["测试成员" 撤回了一条消息]]></replacemsg>'
            "<announcement_id>0</announcement_id>"
            "</revokemsg></sysmsg>"
        )
        res_rev = parser.parse(10000, revoke_real)
        self.assertEqual(res_rev["kind"], "system")
        self.assertEqual(res_rev["text"], '"测试成员" 撤回了一条消息')

        # 2) 损坏未闭合 XML 的 revokemsg 走线性兜底，同样精确无噪声
        revoke_broken = (
            '<sysmsg type="revokemsg"><revokemsg><unclosed>'
            "<session>12345@chatroom</session>"
            '<replacemsg><![CDATA["测试成员" 撤回了一条消息]]></replacemsg>'
            "<announcement_id>0</announcement_id>"
        )
        res_rev_broken = parser.parse(10000, revoke_broken)
        self.assertEqual(res_rev_broken["kind"], "system")
        self.assertEqual(res_rev_broken["text"], '"测试成员" 撤回了一条消息')

        # 3) <sysmsg type="sysmsgtemplate"> 渲染 $username$、$names$（多成员 + separator）及隐藏动作链接
        tmpl_xml = (
            '<sysmsg type="sysmsgtemplate"><sysmsgtemplate>'
            '<content_template type="tmpl_type_profile">'
            "<plain><![CDATA[]]></plain>"
            '<template><![CDATA["$username$"邀请"$names$"加入了群聊$revoke$]]></template>'
            "<link_list>"
            '<link name="username" type="link_profile"><memberlist>'
            "<member><username>wxid_zs</username><nickname><![CDATA[张三]]></nickname></member>"
            "</memberlist></link>"
            '<link name="names" type="link_profile">'
            "<memberlist>"
            "<member><username>wxid_ls</username><nickname><![CDATA[李四]]></nickname></member>"
            "<member><username>wxid_ww</username><nickname><![CDATA[王五]]></nickname></member>"
            "</memberlist>"
            "<separator><![CDATA[、]]></separator>"
            "</link>"
            '<link name="revoke" type="link_revoke_qrcode" hidden="1"><title><![CDATA[撤销]]></title></link>'
            "</link_list>"
            "</content_template></sysmsgtemplate></sysmsg>"
        )
        res_tmpl = parser.parse(10000, tmpl_xml)
        self.assertEqual(res_tmpl["kind"], "system")
        self.assertEqual(res_tmpl["text"], '"张三"邀请"李四、王五"加入了群聊')


if __name__ == "__main__":
    unittest.main()
