"""离线浏览界面与双端解析器安全回归测试（纯离线合成样本）。"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wxarchive import cli as wx_cli
from wxarchive import parser as wx_parser
from wxarchive import viewer
from wxarchive.archive import SCHEMA
from wxarchive.wecom import parser as wecom_parser


def _create_archive_db(db_path: Path, with_media_status: bool = True) -> None:
    con = sqlite3.connect(str(db_path))
    if with_media_status:
        con.executescript(SCHEMA)
    else:
        # 兼容旧库：media 表不含 status 列
        con.executescript(
            SCHEMA.replace("    size   INTEGER,\n    status TEXT", "    size   INTEGER")
        )
    con.close()


class ParserUrlSecurityTest(unittest.TestCase):
    """H-01: 双端 parser URL 协议白名单校验。"""

    def test_sanitize_http_url(self) -> None:
        for raw, expected in (
            ("  HTTPS://Example.com/a?b=1 ", "HTTPS://Example.com/a?b=1"),
            ("http://localhost:8080/x", "http://localhost:8080/x"),
            ("https://example.com/中文路径/文档?q=测试&k=1#章节一", "https://example.com/中文路径/文档?q=测试&k=1#章节一"),
            ("http://[::1]:8080/a", "http://[::1]:8080/a"),
            ("https://[2001:db8::1]/path", "https://[2001:db8::1]/path"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(wx_parser.sanitize_http_url(raw), expected)

        for bad in (
            None,
            12345,
            "",
            "   ",
            "javascript:alert(1)",
            "  JaVaScRiPt:alert(document.cookie)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "//evil.example.com/x.js",
            "https://example.com/<script>",
            "https://example.com/a>b",
            "https://example.com/a\nb",
            "https://example.com/a\rb",
            "https://example.com/a\tb",
            "https://example.com/a b",
            "https://example.com/a\x00b",
            "https://example.com/a\x7fb",
            'https://example.com/a"b',
            "https://example.com/a'b",
            "https://example.com/a`b",
            "https://example.com/a\\b",
            "http:///no-host",
            "http://:80/no-host",
            "http://example.com:0/bad-port",
            "http://example.com:65536/bad-port",
            "http://example.com:99999/bad-port",
            "http://example.com:abc/bad-port",
            "http:example.com/no-slashes",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(wx_parser.sanitize_http_url(bad), "")

    def test_extract_urls_sanitizes_all_three_parser_sites(self) -> None:
        # 1) MAIN_TEXT
        txt_bad = wx_parser.parse(1, "看 https://example.com:99999/bad 和 https://example.com\\evil")
        self.assertEqual(txt_bad["url"], "")
        txt_mix = wx_parser.parse(1, "坏 https://example.com:0/bad 好 https://example.com/ok")
        self.assertEqual(txt_mix["url"], "https://example.com/ok")

        # 2) APP_QUOTE
        quote_bad = (
            "<msg><appmsg><type>57</type>"
            "<title>看 https://:80/bad 和 https://example.com\\x</title>"
            "<refermsg><displayname>A</displayname><type>1</type><content>hi</content></refermsg>"
            "</appmsg></msg>"
        )
        self.assertEqual(wx_parser.parse(49, quote_bad)["url"], "")

        # 3) 转发 recordinfo dt="1"
        rec_bad = (
            "<msg><appmsg><type>19</type><title>转发</title>"
            "<recorditem><![CDATA[<recordinfo><title>转发</title><datalist>"
            '<dataitem datatype="1"><sourcename>A</sourcename>'
            "<datadesc>坏链接 https://example.com:70000/x 和 https://example.com\\y</datadesc>"
            "</dataitem>"
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        rec_res = wx_parser.parse(49, rec_bad)
        self.assertEqual(rec_res["record"]["items"][0]["url"], "")

    def test_wechat_appmsg_and_recordinfo_url_filtering(self) -> None:
        # 1) appmsg type=5 恶意协议过滤
        bad_link_xml = (
            "<msg><appmsg><title>恶意卡片</title><des>desc</des>"
            "<type>5</type><url>javascript:alert(1)</url></appmsg></msg>"
        )
        res = wx_parser.parse(49, bad_link_xml)
        self.assertEqual(res["url"], "")

        # 2) appmsg type=5 正常 https 保留
        good_link_xml = (
            "<msg><appmsg><title>正常卡片</title><des>desc</des>"
            "<type>5</type><url>https://example.com/post?id=1</url></appmsg></msg>"
        )
        res_good = wx_parser.parse(49, good_link_xml)
        self.assertEqual(res_good["url"], "https://example.com/post?id=1")

        # 3) recordinfo datatype=5 与 datatype=32 恶意/正常混合
        rec_xml = (
            "<msg><appmsg><title>聊天记录</title><type>19</type>"
            "<recorditem><![CDATA[<recordinfo><title>转发</title><datalist>"
            "<dataitem datatype=\"5\"><sourcename>A</sourcename>"
            "<datatitle>XSS链接</datatitle>"
            "<link>data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;</link>"
            "</dataitem>"
            "<dataitem datatype=\"32\"><sourcename>B</sourcename>"
            "<datatitle>恶意音频</datatitle>"
            "<streamweburl>javascript:alert(2)</streamweburl>"
            "</dataitem>"
            "<dataitem datatype=\"5\"><sourcename>C</sourcename>"
            "<datatitle>正常链接</datatitle>"
            "<link>http://example.com/ok</link>"
            "</dataitem>"
            "</datalist></recordinfo>]]></recorditem></appmsg></msg>"
        )
        rec_res = wx_parser.parse(49, rec_xml)
        items = rec_res["record"]["items"]
        self.assertEqual(items[0]["url"], "")
        self.assertEqual(items[1]["url"], "")
        self.assertEqual(items[2]["url"], "http://example.com/ok")

    def test_wecom_xml_message_url_filtering(self) -> None:
        bad_xml = (
            "<msg><appmsg><title>企微恶意卡片</title>"
            "<url>javascript:alert(1)</url></appmsg></msg>"
        )
        res = wecom_parser.parse_message(10, bad_xml)
        self.assertEqual(res["url"], "")
        self.assertEqual(res["kind"], "app")

        bad_data_xml = (
            "<msg><appmsg><title>Data卡片</title>"
            "<url>data:text/html,hi</url></appmsg></msg>"
        )
        self.assertEqual(wecom_parser.parse_message(10, bad_data_xml)["url"], "")

        good_xml = (
            "<msg><appmsg><title>正常链接</title>"
            "<url>https://work.weixin.qq.com/test</url></appmsg></msg>"
        )
        res_good = wecom_parser.parse_message(10, good_xml)
        self.assertEqual(res_good["url"], "https://work.weixin.qq.com/test")
        self.assertEqual(res_good["kind"], "link")

    def test_extract_urls_cjk_and_fullwidth_punctuation_boundaries(self) -> None:
        cases = [
            ("参考 https://a.com/1、https://b.com/2 两个地址", ["https://a.com/1", "https://b.com/2"]),
            ("见《https://a.com》和“https://b.com”以及‘https://c.com’", ["https://a.com", "https://b.com", "https://c.com"]),
            ("确认一下 https://c.com/x？还有 https://d.com/y！", ["https://c.com/x", "https://d.com/y"]),
            ("英文句末 (https://e.com/z!), https://f.com/q? 和 `https://g.com/k`", ["https://e.com/z", "https://f.com/q", "https://g.com/k"]),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(wx_parser.extract_urls(text), expected)
                self.assertEqual(wecom_parser.extract_urls(text), expected)

    def test_wecom_extract_urls_and_card_url_sanitization(self) -> None:
        # 1) extract_urls 过滤非法端口、反斜杠、控制字符与 CDN
        self.assertEqual(
            wecom_parser.extract_urls(
                "坏 https://example.com:99999/bad https://example.com\\evil "
                "https://wwcdn.weixin.qq.com/a.png 好 https://example.com/ok\x01tail"
            ),
            ["https://example.com/ok"],
        )

        # 2) _first_url_in_bytes 不吞入后续 PB tag/varint 字节
        raw_pb_url = b"\x0a\x18https://example.com/path\x12\x05hello\x82\x01\xff"
        self.assertEqual(wecom_parser._first_url_in_bytes(raw_pb_url), "https://example.com/path")

        # 3) 卡片 URL 清洗为空时不得标 kind="link"
        bad_card_json = '{"title": "审批单", "url": "https://example.com:99999/bad"}'
        res_bad = wecom_parser.parse_message(10, bad_card_json)
        self.assertEqual(res_bad["kind"], "app")
        self.assertEqual(res_bad["url"], "")
        self.assertIn("[卡片] 审批单", res_bad["text"])

        good_card_json = '{"title": "审批单", "jump_url": "https:\\/\\/example.com\\/approve?id=1"}'
        res_good = wecom_parser.parse_message(10, good_card_json)
        self.assertEqual(res_good["kind"], "link")
        self.assertEqual(res_good["url"], "https://example.com/approve?id=1")
        self.assertIn("[链接] 审批单", res_good["text"])


class ViewerBuildAndCollectTest(unittest.TestCase):
    """M-02 / M-03 / H-01 / H-02 / L-02c: viewer 采集、JSON 转义与前端脚本安全逻辑。"""

    def test_collect_media_status_and_legacy_db_compat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_new = tmp_dir / "new.db"
            _create_archive_db(db_new, with_media_status=True)
            con = sqlite3.connect(str(db_new))
            con.execute(
                "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                ("t1", "测试群", 3, 1700000000, 1700000200),
            )
            con.executemany(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    ("u1", "t1", "测试群", "张三", 0, 1700000000, "image", "[图片]", "", "media/a.jpg", "", ""),
                    ("u2", "t1", "测试群", "李四", 0, 1700000100, "file", "[文件] big.zip", "", "", "", ""),
                    ("u3", "t1", "测试群", "王五", 0, 1700000200, "video", "[视频]", "", "", "", ""),
                ],
            )
            con.executemany(
                "insert into media(id,uid,kind,name,src,out,size,status) values (?,?,?,?,?,?,?,?)",
                [
                    ("id1", "u1", "image", "\x1b[31ma.jpg\n", "", "media/a.jpg", 100, "ok"),
                    ("id2", "u2", "file", "big.zip", "", "", 999999999, "skipped"),
                    ("id3", "u3", "video", "v.mp4", "", "", -50, "missing"),
                ],
            )
            con.commit()
            con.close()

            data = viewer.collect(str(db_new), base_dir=str(tmp_dir))
            by_uid = {m["uid"]: m for m in data["messages"]}
            self.assertEqual(by_uid["u1"]["media_status"], "ok")
            self.assertEqual(by_uid["u1"]["media_name"], "a.jpg")
            self.assertEqual(by_uid["u1"]["media_size"], 100)
            self.assertEqual(by_uid["u2"]["media_status"], "skipped")
            self.assertEqual(by_uid["u2"]["media_name"], "big.zip")
            self.assertEqual(by_uid["u2"]["media_size"], 999999999)
            self.assertEqual(by_uid["u3"]["media_status"], "missing")
            self.assertEqual(by_uid["u3"]["media_name"], "v.mp4")
            self.assertEqual(by_uid["u3"]["media_size"], 0)

            # 旧库（media 无 status 列）也必须兼容
            db_old = tmp_dir / "old.db"
            _create_archive_db(db_old, with_media_status=False)
            con_old = sqlite3.connect(str(db_old))
            con_old.execute(
                "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                ("t1", "旧库群", 1, 1700000000, 1700000000),
            )
            con_old.execute(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("u1", "t1", "旧库群", "张三", 0, 1700000000, "image", "[图片]", "", "", "", ""),
            )
            con_old.execute(
                "insert into media(id,uid,kind,name,src,out,size) values (?,?,?,?,?,?,?)",
                ("id1", "u1", "image", "a.jpg", "", "", 100),
            )
            con_old.commit()
            con_old.close()

            old_data = viewer.collect(str(db_old), base_dir=str(tmp_dir))
            self.assertEqual(old_data["messages"][0]["media_kind"], "image")
            self.assertEqual(old_data["messages"][0]["media_status"], "")
            self.assertEqual(old_data["messages"][0]["media_name"], "a.jpg")
            self.assertEqual(old_data["messages"][0]["media_size"], 100)

            # 更旧库（media 无 name / size / status 列）也必须兼容
            db_very_old = tmp_dir / "very_old.db"
            _create_archive_db(db_very_old, with_media_status=False)
            con_vo = sqlite3.connect(str(db_very_old))
            con_vo.execute("DROP TABLE media")
            con_vo.execute("CREATE TABLE media(id TEXT PRIMARY KEY, uid TEXT, kind TEXT, out TEXT)")
            con_vo.execute(
                "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                ("t1", "极旧群", 1, 1700000000, 1700000000),
            )
            con_vo.execute(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("u1", "t1", "极旧群", "张三", 0, 1700000000, "image", "[图片]", "", "", "", ""),
            )
            con_vo.execute("insert into media(id,uid,kind,out) values (?,?,?,?)", ("id1", "u1", "image", ""))
            con_vo.commit()
            con_vo.close()

            vo_data = viewer.collect(str(db_very_old), base_dir=str(tmp_dir))
            self.assertEqual(vo_data["messages"][0]["media_kind"], "image")
            self.assertEqual(vo_data["messages"][0]["media_status"], "")
            self.assertEqual(vo_data["messages"][0]["media_name"], "")
            self.assertEqual(vo_data["messages"][0]["media_size"], 0)

    def test_build_escapes_all_lt_in_payload_and_frontend_security(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "archive.db"
            out_html = tmp_dir / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            con = sqlite3.connect(str(db_path))
            con.execute(
                "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                ("t1", "XSS</script><!--test", 1, 1700000000, 1700000000),
            )
            con.execute(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "u1",
                    "t1",
                    "XSS</script><!--test",
                    "<!--attacker-->",
                    0,
                    1700000000,
                    "text",
                    "payload </script><!-- <img src=x onerror=alert(1)>",
                    "",
                    "",
                    "",
                    "",
                ),
            )
            con.commit()
            con.close()

            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")

            m = re.search(
                r'<script id="payload" type="application/json">(.*?)</script>',
                html_text,
                re.S,
            )
            self.assertIsNotNone(m)
            payload_raw = m.group(1)
            self.assertNotIn("<", payload_raw)
            self.assertIn("\\u003c/script>", payload_raw)
            self.assertIn("\\u003c!--", payload_raw)
            decoded = json.loads(payload_raw)
            self.assertEqual(decoded["v"], 1)
            self.assertIn("</script><!--", decoded["m"][0][6])

            node_bin = shutil.which("node")
            if not node_bin:
                self.skipTest("node runtime not available")

            # 提取主 <script> 块并在沙箱 DOM 中执行关键前端函数
            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            self.assertTrue(scripts)
            main_js = scripts[-1]

            # 截断到事件绑定前，注入模拟 DOM 与 DATA
            init_idx = main_js.index("// ---------------- 事件绑定 ----------------")
            defs_js = main_js[:init_idx]

            js_test = r"""
const assert = require('assert');
const elements = {};
function makeEl(id){
  if (!elements[id]) elements[id] = {
    id, textContent: '', innerHTML: '', value: '', style: {},
    classList: { _s: new Set(), add(c){this._s.add(c)}, remove(c){this._s.delete(c)}, contains(c){return this._s.has(c)} },
    scrollTop: 0,
    addEventListener(){},
  };
  return elements[id];
}
const document = {
  getElementById(id){ return makeEl(id); },
  querySelector(){ return null; },
  querySelectorAll(){ return []; },
  addEventListener(){},
};
makeEl('payload').textContent = JSON.stringify({
  platform: 'wecom',
  wxid: '1688850012345678',
  base_dir: '/tmp/wecom_data/1688850012345678',
  sessions: [{talker: 't1', name: "room$(whoami)`id`'x'$500", msg_count: 1}],
  messages: [],
  generated: '2026-01-01 00:00',
});
""" + defs_js + r"""
// 1) shQuote
assert.strictEqual(shQuote("a'b$(whoami)`id`$500"), "'a'\\''b$(whoami)`id`$500'");

// 2) safeHttpUrl & safeMediaHref
assert.strictEqual(safeHttpUrl('javascript:alert(1)'), '');
assert.strictEqual(safeHttpUrl('data:text/html,1'), '');
assert.strictEqual(safeHttpUrl(' https://example.com/a '), 'https://example.com/a');
assert.strictEqual(safeMediaHref('javascript:alert(1)'), '');
assert.strictEqual(safeMediaHref('//evil.com/a.png'), '');
assert.strictEqual(safeMediaHref('media/a.png'), 'media/a.png');

// 3) linkify
const l1 = linkify('<https://example.com>');
assert(l1.includes('href="https://example.com"'), l1);
assert(!l1.includes('example.com>'), l1);
const l2 = linkify('"https://example.com"');
assert(l2.includes('href="https://example.com"'), l2);
const l3 = linkify('访问 https://example.com/path。');
assert(l3.includes('href="https://example.com/path"'), l3);
assert(l3.endsWith('。'), l3);
const l4 = linkify('https://a.com/1、https://b.com/2');
assert.strictEqual(
  l4,
  '<a href="https://a.com/1" target="_blank" rel="noreferrer">https://a.com/1</a>、<a href="https://b.com/2" target="_blank" rel="noreferrer">https://b.com/2</a>'
);
const l5 = linkify('《https://a.com》与“https://b.com”');
assert(l5.includes('《<a href="https://a.com" target="_blank" rel="noreferrer">https://a.com</a>》'), l5);
assert(l5.includes('“<a href="https://b.com" target="_blank" rel="noreferrer">https://b.com</a>”'), l5);
const l6 = linkify('https://c.com/x？还有 https://d.com/y！');
assert(l6.includes('<a href="https://c.com/x" target="_blank" rel="noreferrer">https://c.com/x</a>？'), l6);
assert(l6.includes('<a href="https://d.com/y" target="_blank" rel="noreferrer">https://d.com/y</a>！'), l6);

// 4) renderBody 媒体状态提示
const bSkipped = renderBody({kind: 'file', text: '[文件]', media_path: '', media_kind: 'file', media_status: 'skipped'});
assert(bSkipped.includes('超出体积上限'), bSkipped);
const bMissing = renderBody({kind: 'image', text: '[图片]', media_path: '', media_kind: '', media_status: ''});
assert(bMissing.includes('本地未缓存该媒体文件'), bMissing);

// 5) renderModal 不对 javascript: 生成 <a>
recordStack = [{title: '转发', items: [{sender: 'A', time: '10:00', kind: 'link', text: 'xss', url: 'javascript:alert(1)'}]}];
renderModal();
const modalHtml = makeEl('recBody').innerHTML;
assert(!modalHtml.includes('href="javascript:'), modalHtml);
assert(modalHtml.includes('javascript:alert(1)'), modalHtml);

// 6) openExportModal 命令前缀、--workdir= 父目录裁剪与 shQuote 参数
cur = 't1';
dateFrom = '2026-01-01';
dateTo = '2026-01-31';
kw = "bad$(id)'quote";
openExportModal([{uid: 'u1', talker: 't1', time: '2026-01-02 10:00', text: 'hi'}]);
const cmd = makeEl('expCliCmd').textContent;
assert(cmd.startsWith('python3 -m wxarchive '), cmd);
assert(cmd.includes("--workdir='/tmp/wecom_data'"), cmd);
assert(cmd.includes("--platform=wecom"), cmd);
assert(cmd.includes("--vid='1688850012345678'"), cmd);
assert(cmd.includes("--talker='room$(whoami)`id`'\\''x'\\''$500'"), cmd);
assert(cmd.includes("--keyword='bad$(id)'\\''quote'"), cmd);
assert(!cmd.includes('"'), cmd);

// 7) buildRowsMarkdown 本地时间格式 + 过滤非法 url
const md = buildRowsMarkdown([
  {uid: 'u1', talker: 't1', talker_name: '测试', sender_name: 'A', is_self: 0, time: '2026-01-02 10:00', kind: 'link', text: 'hi', url: 'javascript:alert(1)'},
  {uid: 'u2', talker: 't1', talker_name: '测试', sender_name: 'B', is_self: 0, time: '2026-01-02 10:01', kind: 'link', text: 'ok', url: 'https://example.com/ok'},
], 'rel', '测试');
assert(!md.includes('<javascript:'), md);
assert(md.includes('<https://example.com/ok>'), md);
assert(/导出时间\*\*：\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(md), md);
console.log('JS_OK');
"""
            proc = subprocess.run(
                [node_bin, "-e", js_test],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            self.assertIn("JS_OK", proc.stdout)

    def test_collect_handles_abnormal_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "archive.db"
            _create_archive_db(db_path, with_media_status=True)
            con = sqlite3.connect(str(db_path))
            con.execute("INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('t1','A',5,0,1767225600)")
            rows = [
                ("u1", "t1", "A", "t1", "A", 0, None, 1, "text", "null_ts", "", "", "", "", "m", ""),
                ("u2", "t1", "A", "t1", "A", 0, 0, 1, "text", "zero_ts", "", "", "", "", "m", ""),
                ("u3", "t1", "A", "t1", "A", 0, -5, 1, "text", "neg_ts", "", "", "", "", "m", ""),
                ("u4", "t1", "A", "t1", "A", 0, 99999999999999999, 1, "text", "huge_ts", "", "", "", "", "m", ""),
                ("u5", "t1", "A", "t1", "A", 0, 1767225600000, 1, "text", "ms_ts", "", "", "", "", "m", ""),
            ]
            con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender,sender_name,is_self,ts,local_type,"
                "kind,text,url,quoted,media_path,media_kind,src_table,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            con.commit()
            con.close()

            data = viewer.collect(str(db_path), limit=0, base_dir=tmp)
            by_uid = {m["uid"]: m for m in data["messages"]}
            self.assertEqual(len(by_uid), 5)
            self.assertEqual(by_uid["u1"]["time"], "")
            self.assertEqual(by_uid["u2"]["time"], "")
            self.assertEqual(by_uid["u3"]["time"], "")
            self.assertEqual(by_uid["u4"]["time"], "")
            self.assertRegex(by_uid["u5"]["time"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")

    def test_open_export_modal_talker_collision_fallback(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node 未安装，跳过前端 JS 语义测试")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "archive.db"
            _create_archive_db(db_path, with_media_status=True)
            out_html = Path(tmp) / "index.html"
            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")

            m = re.search(r"<script>\s*(function unpackPayload\(raw\).*?)</script>", html_text, re.S)
            self.assertIsNotNone(m)
            js_src = m.group(1)
            init_idx = js_src.index("\nif (detectEmbeddedInHub()")
            defs_js = js_src[:init_idx]
            js_test = r"""
const assert = require('assert');
const elements = {};
function makeEl(id) {
  if (!elements[id]) elements[id] = {
    id, textContent: '', innerHTML: '', value: '', style: {},
    classList: { _s: new Set(), add(c){this._s.add(c)}, remove(c){this._s.delete(c)}, contains(c){return this._s.has(c)} },
    scrollTop: 0,
    addEventListener(){},
  };
  return elements[id];
}
const document = {
  getElementById(id){ return makeEl(id); },
  querySelector(){ return null; },
  querySelectorAll(){ return []; },
  addEventListener(){},
};
makeEl('payload').textContent = JSON.stringify({
  platform: 'wechat',
  wxid: 'wxid_me',
  base_dir: '/tmp/wxarchive_data',
  sessions: [
    {talker: 'wxid_unique', name: '唯一好友', msg_count: 1},
    {talker: '111@chatroom', name: '重名群', msg_count: 1},
    {talker: '222@chatroom', name: '重名群', msg_count: 1},
    {talker: 'wxid_a', name: 'wxid_b', msg_count: 1},
    {talker: 'wxid_b', name: '李四', msg_count: 1},
  ],
  messages: [],
  generated: '2026-01-01 00:00',
});
""" + defs_js + r"""
// 1) 唯一会话名输出 --talker='唯一好友'
cur = 'wxid_unique';
openExportModal([{uid: 'u1', talker: 'wxid_unique', time: '2026-01-02 10:00', text: 'hi'}]);
assert(makeEl('expCliCmd').textContent.includes("--talker='唯一好友'"), makeEl('expCliCmd').textContent);

// 2) 重名会话自动回退输出 --talker='<talker_id>'
cur = '111@chatroom';
openExportModal([{uid: 'u2', talker: '111@chatroom', time: '2026-01-02 10:00', text: 'hi'}]);
assert(makeEl('expCliCmd').textContent.includes("--talker='111@chatroom'"), makeEl('expCliCmd').textContent);

// 3) s.name 与另一会话 s.talker 碰撞时自动回退输出 --talker='<talker_id>'
cur = 'wxid_a';
openExportModal([{uid: 'u3', talker: 'wxid_a', time: '2026-01-02 10:00', text: 'hi'}]);
assert(makeEl('expCliCmd').textContent.includes("--talker='wxid_a'"), makeEl('expCliCmd').textContent);
console.log('COLLISION_OK');
"""
            proc = subprocess.run(
                [node_bin, "-e", js_test],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            self.assertIn("COLLISION_OK", proc.stdout)

    def test_collect_readonly_and_non_dict_extra(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            missing_db = tmp_dir / "does_not_exist.db"
            with self.assertRaises(sqlite3.OperationalError):
                viewer.collect(str(missing_db))
            self.assertFalse(missing_db.exists(), "只读模式打开不存在的 DB 不得创建空文件")

            db_path = tmp_dir / "archive #1?v=2.db"
            _create_archive_db(db_path, with_media_status=True)
            con = sqlite3.connect(str(db_path))
            con.execute("INSERT INTO sessions(talker,name,msg_count,first_ts,last_ts) VALUES('t1','A',4,1700000000,1700000300)")
            con.executemany(
                "INSERT INTO messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    ("u1", "t1", "A", "张三", 0, 1700000000, "record", "[聊天记录]", "", "", "", "[1, 2, 3]"),
                    ("u2", "t1", "A", "张三", 0, 1700000100, "record", "[聊天记录]", "", "", "", '"just a string"'),
                    ("u3", "t1", "A", "张三", 0, 1700000200, "record", "[聊天记录]", "", "", "", "12345"),
                    ("u4", "t1", "A", "张三", 0, 1700000300, "record", "[聊天记录]", "", "", "", '{"title":"合法","items":[]}'),
                ],
            )
            con.commit()
            con.close()

            data = viewer.collect(str(db_path), base_dir=str(tmp_dir))
            by_uid = {m["uid"]: m for m in data["messages"]}
            self.assertNotIn("record", by_uid["u1"])
            self.assertNotIn("record", by_uid["u2"])
            self.assertNotIn("record", by_uid["u3"])
            self.assertEqual(by_uid["u4"]["record"], {"title": "合法", "items": []})

    def test_viewer_hardening_media_url_md_runtime_recursion_search_and_cli_roundtrip(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not available")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "archive.db"
            out_html = Path(tmp) / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")

            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            self.assertTrue(scripts)
            main_js = scripts[-1]
            init_idx = main_js.index("// ---------------- 事件绑定 ----------------")
            defs_js = main_js[:init_idx]

            js_test = r"""
const assert = require('assert');
const elements = {};
function makeEl(id){
  if (!elements[id]) elements[id] = {
    id, textContent: '', innerHTML: '', value: '', style: {}, src: '',
    attrs: {},
    setAttribute(k, v){ this.attrs[k] = v; if (k === 'src') this.src = v; },
    removeAttribute(k){ delete this.attrs[k]; if (k === 'src') this.src = ''; },
    classList: { _s: new Set(), add(c){this._s.add(c)}, remove(c){this._s.delete(c)}, contains(c){return this._s.has(c)}, toggle(c, v){ if (v) this._s.add(c); else this._s.delete(c); } },
    scrollTop: 0,
    children: [],
    appendChild(ch){ this.children.push(ch); },
    addEventListener(){},
  };
  return elements[id];
}
const document = {
  getElementById(id){ return makeEl(id); },
  createElement(tag){ return makeEl('_dyn_' + tag + '_' + Math.random()); },
  querySelector(){ return null; },
  querySelectorAll(){ return []; },
  addEventListener(){},
};
makeEl('payload').textContent = JSON.stringify({
  platform: 'wecom',
  wxid: '1688850012345678',
  base_dir: '/tmp/dir>bad/wecom_data/1688850012345678',
  sessions: [
    {talker: 't_dash', name: '-h', msg_count: '<img src=x>'},
    {talker: 't_out', name: '--out=foo', msg_count: 2},
    {talker: 't_nocopy', name: '--no-copy-media', msg_count: 1},
    {talker: 't_ctrl', name: "bad\nname\x01", msg_count: 1},
    {talker: 't_quote', name: "中文 群'名", msg_count: 1},
  ],
  messages: [],
  generated: '2026-01-01 00:00',
});
""" + defs_js + r"""
// 1) HIGH-2: safeMediaHref & normalizeSafeMediaPath & renderMedia & closeLightbox
for (const bad of [
  null, undefined, 123, '',
  'media/\tfoo.png', '\nmedia/a.png', 'media/a.png\r', 'media/a\x01b.png', 'media/a\x7fb.png',
  'media\\a.png', 'media/sub\\a.png',
  '/etc/passwd', '/media/a.png', 'keys.json', '../keys.json',
  'media/../../etc/passwd', 'media/./x.png', 'media/', 'media//a.png',
  'javascript:alert(1)', 'data:text/html,1', 'https://evil.com/a.png', '//evil.com/a.png'
]) {
  assert.strictEqual(safeMediaHref(bad), '', 'should reject: ' + JSON.stringify(bad));
}
const complexMedia = 'media/子目录/中文 报告 #1?v=2%20(final).pdf';
const encodedMedia = safeMediaHref(complexMedia);
assert.strictEqual(
  encodedMedia,
  'media/' + encodeURIComponent('子目录') + '/' + encodeURIComponent('中文 报告 #1?v=2%20(final).pdf')
);
const renderedAttach = renderMedia(complexMedia, { name: '', size: 1887437 });
assert(renderedAttach.includes('class="file-card"'), renderedAttach);
assert(renderedAttach.includes('href="' + encodedMedia + '"'), renderedAttach);
assert(renderedAttach.includes('>PDF<'), renderedAttach);
assert(renderedAttach.includes('中文 报告 #1?v=2%20(final).pdf'), renderedAttach);
assert(renderedAttach.includes('1.8 MB'), renderedAttach);
assert(!renderedAttach.includes('>%E4%B8%AD'), renderedAttach);

const complexImg = 'media/图 #1?x=1%20(a).png';
const renderedImg = renderMedia(complexImg);
assert(renderedImg.includes('src="media/' + encodeURIComponent('图 #1?x=1%20(a).png') + '"'), renderedImg);
assert(renderedImg.includes('data-zoom="media/' + encodeURIComponent('图 #1?x=1%20(a).png') + '"'), renderedImg);

// Issue #71: renderMedia 支持扩展视频(.m4v/.webm)、原生音频(<audio>)、扩展图片(.avif/.bmp/.svg)
for (const vExt of ['mp4', 'mov', 'm4v', 'webm']) {
  const rv = renderMedia('media/clip.' + vExt);
  assert(rv.startsWith('<video src="media/clip.' + vExt + '" controls preload="metadata">'), rv);
}
for (const aExt of ['mp3', 'm4a', 'wav', 'ogg', 'aac', 'flac']) {
  const ra = renderMedia('media/voice.' + aExt);
  assert(ra.startsWith('<audio src="media/voice.' + aExt + '" controls preload="metadata">'), ra);
}
for (const iExt of ['avif', 'bmp', 'svg']) {
  const ri = renderMedia('media/pic.' + iExt);
  assert(ri.startsWith('<img src="media/pic.' + iExt + '"'), ri);
}
const voiceNoCacheHtml = renderBody({kind: 'voice', text: '[语音]\n你好', media_path: '', media_kind: '', media_status: ''});
assert(!voiceNoCacheHtml.includes('本地未缓存该媒体文件'), voiceNoCacheHtml);

makeEl('lightboxImg').setAttribute('src', 'media/a.png');
makeEl('lightbox').classList.add('open');
closeLightbox();
assert.strictEqual(makeEl('lightboxImg').src, '');
assert(!makeEl('lightbox').classList.contains('open'));

// 2) HIGH-3: safeHttpUrl & linkify
for (const badUrl of [
  null, 123, '', '   ',
  'javascript:alert(1)', 'data:text/html,1', 'file:///etc/passwd',
  'https://example.com/<x>', 'https://example.com/a>b',
  'https://example.com/a b', 'https://example.com/a\tb', 'https://example.com/a\nb',
  'https://example.com/a\x01b', 'https://example.com/a"b', "https://example.com/a'b",
  'https://example.com/a`b', 'https://example.com/a\\b',
  'https://', 'http://', 'http:///no-host', 'http://:80/no-host', 'http://example.com:0/bad'
]) {
  assert.strictEqual(safeHttpUrl(badUrl), '', 'safeHttpUrl should reject: ' + JSON.stringify(badUrl));
}
assert.strictEqual(safeHttpUrl(' https://Example.com/中文?a=1#b '), 'https://Example.com/中文?a=1#b');
assert.strictEqual(safeHttpUrl('http://[::1]:8080/x'), 'http://[::1]:8080/x');

const badLinkified = linkify('空链接 https:// 和 https://) 以及反斜杠 https://example.com\\evil');
assert(!badLinkified.includes('href="https://"'), badLinkified);
assert(!badLinkified.includes('\\evil"'), badLinkified);
assert(badLinkified.includes('href="https://example.com"'), badLinkified);

// 3) MED-4: JS Markdown export escaping & path boundary & inline code
assert.strictEqual(mdInlineCode('plain'), '`plain`');
assert.strictEqual(mdInlineCode('a`b'), '``a`b``');
assert.strictEqual(mdInlineCode('`a`'), '`` `a` ``');
assert.strictEqual(mdInlineCode('``a``'), '``` ``a`` ```');
assert.strictEqual(mdInlineCode(' a '), '`  a  `');
assert.strictEqual(mdInlineCode('   '), '`   `');
assert.strictEqual(mdInlineCode(0), '`0`');

assert.strictEqual(mdEscapeLabel('a\\b[c]d\ne\x01f'), 'a\\\\b\\[c\\]d ef');
assert.strictEqual(mdEscapeDest('media/a%b<c>d\\e#f?g\x01h (中文).png'), 'media/a%25b%3Cc%3Ed%5Ce%23f%3Fg%01h (中文).png');
assert.strictEqual(mdMediaLine('keys.json', 'rel'), '');
assert.strictEqual(mdMediaLine('media/../keys.json', 'rel'), '');
const absMdLine = mdMediaLine('media/图 #1?v=2%20(1).png', 'abs', 'a[b]\\c\nd');
assert.strictEqual(
  absMdLine,
  '![a\\[b\\]\\\\c d](</tmp/dir%3Ebad/wecom_data/1688850012345678/media/图 %231%3Fv=2%2520(1).png>)'
);
assert.strictEqual(mdMediaLine('media/clip.m4v', 'rel'), '[🎬 视频：clip.m4v](<media/clip.m4v>)');
assert.strictEqual(mdMediaLine('media/clip.webm', 'rel'), '[🎬 视频：clip.webm](<media/clip.webm>)');
assert.strictEqual(mdMediaLine('media/pic.avif', 'rel'), '![pic.avif](<media/pic.avif>)');
assert.strictEqual(mdMediaLine('media/pic.svg', 'rel'), '![pic.svg](<media/pic.svg>)');

// 非法 media_path 时不得隐藏 [图片] 占位文案；空时间消息不输出空 ## 标题
kw = 'a`b';
const mdEdge = buildRowsMarkdown([
  {uid: 1, talker: 't1', talker_name: '群`名', sender_name: 'A', is_self: 0, time: '', kind: 'image', text: '[图片]', url: '', media_path: '../evil.png'},
  {uid: 2, talker: 't1', talker_name: '群`名', sender_name: 'B', is_self: 0, time: '2026-01-02 10:00', kind: 'image', text: '[图片]', url: '', media_path: 'media/ok.png'},
], 'rel');
assert(mdEdge.includes('``a`b``'), mdEdge);
assert(mdEdge.includes('[图片]'), mdEdge);
assert(!mdEdge.includes('\n## \n'), mdEdge);
assert(mdEdge.includes('\n## 2026-01-02\n'), mdEdge);
kw = '';

// 4) MED-5: esc(0), non-string fields, non-array items, applyQuickRange & date filtering
assert.strictEqual(esc(0), '0');
assert.strictEqual(esc(123), '123');
assert.strictEqual(esc(null), '');
assert.strictEqual(esc(undefined), '');

const weirdMsg = {
  uid: 0, talker: 123, talker_name: 456, sender_name: 789, is_self: 0,
  time: null, kind: 'record', text: 0, url: 999, quoted: 0,
  record: { title: 42, items: 'not-an-array' },
};
assert.strictEqual(typeof renderBody(weirdMsg), 'string');
assert.strictEqual(typeof renderRecordCard(weirdMsg.record), 'string');
assert.strictEqual(typeof buildRowsMarkdown([weirdMsg], 'rel'), 'string');
recordStack = [weirdMsg.record];
renderModal();
assert(makeEl('recBody').innerHTML.includes('该组记录为空'));
recordStack = [];

DATA.messages = [
  {uid: 1, talker: 't_dash', time: '2026-01-10 09:00', text: 'early'},
  {uid: 2, talker: 't_dash', time: '2026-01-15 10:00', text: 'mid'},
  {uid: 3, talker: 't_dash', time: '', text: 'empty time at tail'},
];
cur = 't_dash';
applyQuickRange('7');
assert.strictEqual(dateTo, '2026-01-15');
assert.strictEqual(dateFrom, '2026-01-09');
assert(!dateFrom.includes('NaN') && !dateTo.includes('NaN'));
const filteredWithDate = getFilteredRows();
assert.strictEqual(filteredWithDate.length, 2);
assert(filteredWithDate.every(r => r.time !== ''));

// 全为空时间时回退本地当天日期，不出 NaN
DATA.messages = [{uid: 10, talker: 't_dash', time: '', text: 'only empty'}];
applyQuickRange('7');
assert(/^\d{4}-\d{2}-\d{2}$/.test(dateTo), dateTo);
assert(/^\d{4}-\d{2}-\d{2}$/.test(dateFrom), dateFrom);
applyQuickRange('all');

// 5) MED-6: 深层嵌套 (>16) 与环引用截断不抛 RangeError
let deepRec = { title: 'leaf', items: [{ sender: 'A', kind: 'text', text: 'bottom', media_path: 'media/a.png' }] };
for (let i = 0; i < 25; i++){
  deepRec = { title: 'L' + i, items: [{ sender: 'A', kind: 'record', record: deepRec }] };
}
assert(countNested(deepRec) <= MAX_RECORD_DEPTH);
assert.strictEqual(countRecordMedia(deepRec), 0);
const deepMd = renderRecordMdLines(deepRec, 'rel', 1).join('\n');
assert(deepMd.includes('已省略'), deepMd);

const cycA = { title: 'cycA', items: [] };
const cycB = { title: 'cycB', items: [{ sender: 'B', kind: 'record', record: cycA, media_path: 'media/c.png' }] };
cycA.items.push({ sender: 'A', kind: 'record', record: cycB, text: 'needle_in_cycle' });
assert.strictEqual(typeof countNested(cycA), 'number');
assert.strictEqual(typeof countRecordMedia(cycA), 'number');
const cycMd = renderRecordMdLines(cycA, 'rel', 1).join('\n');
assert(cycMd.includes('已省略'), cycMd);

// 6) LOW-2: renderBody m.url, prototype chips, esc(msg_count) & esc(d), empty day, recursive search
const bUrlNew = renderBody({ kind: 'link', text: '看看这个', url: 'https://example.com/only-in-url' });
assert(bUrlNew.includes('href="https://example.com/only-in-url"'), bUrlNew);
const bUrlDup = renderBody({ kind: 'link', text: '见 https://example.com/dup', url: '  https://example.com/dup  ' });
assert.strictEqual((bUrlDup.match(/href="https:\/\/example\.com\/dup"/g) || []).length, 1, bUrlDup);

for (const protoKind of ['toString', 'constructor', '__proto__']) {
  const protoHtml = renderBody({ kind: protoKind, text: 'hi' });
  assert(!protoHtml.includes('class="chip"'), protoHtml);
  assert(!protoHtml.includes('function'), protoHtml);
}

renderSessions();
const sessHtml = makeEl('sessions').children.map(c => c.innerHTML).join('');
assert(sessHtml.includes('&lt;img src=x&gt;'), sessHtml);
assert(!sessHtml.includes('<img src=x>'), sessHtml);

DATA.messages = [
  {uid: 'm1', talker: 't_dash', time: '', text: 'no time'},
  {uid: 'm2', talker: 't_dash', time: '2026-01-02 10:00', text: 'normal'},
  {
    uid: 'm3', talker: 't_dash', time: '2026-01-02 11:00', kind: 'record', text: '[聊天记录]',
    record: {
      title: '外层标题',
      items: [
        { sender: 'A', kind: 'text', text: '子项正文alpha', quoted: '子项引用beta', title: '子项标题gamma', url: 'https://example.com/delta' },
        { sender: 'B', kind: 'record', record: cycA },
      ],
    },
  },
];
cur = 't_dash';
kw = '';
renderStream();
const streamHtml = makeEl('stream').innerHTML;
assert(!streamHtml.includes('<div class="day"></div>'), streamHtml);
assert(streamHtml.includes('<div class="day">2026-01-02</div>'), streamHtml);

for (const needle of ['外层标题', '子项正文alpha', '子项引用beta', '子项标题gamma', 'example.com/delta', 'needle_in_cycle']) {
  kw = needle;
  const hits = getFilteredRows();
  assert.strictEqual(hits.length, 1, 'search failed for: ' + needle);
  assert.strictEqual(hits[0].uid, 'm3');
}
kw = '';

// 7) 导出多种危险 CLI 参数供 Python shlex + argparse 往返联合验证
const cliSamples = [];
const cases = [
  { cur: 't_dash', from: '2026-01-01', to: '2026-01-31', kw: '-h', expectedTalker: '-h' },
  { cur: 't_out', from: '', to: '', kw: '--out=foo', expectedTalker: '--out=foo' },
  { cur: 't_nocopy', from: '', to: '', kw: '--no-copy-media', expectedTalker: '--no-copy-media' },
  { cur: 't_ctrl', from: '', to: '', kw: "a\nb\x00c", expectedTalker: 't_ctrl' },
  { cur: 't_quote', from: '2026-02-01', to: '2026-02-28', kw: "中文 '单引号' -k", expectedTalker: "中文 群'名" },
];
for (const c of cases) {
  cur = c.cur;
  dateFrom = c.from;
  dateTo = c.to;
  kw = c.kw;
  openExportModal([{uid: 'u1', talker: c.cur, time: '2026-01-02 10:00', text: 'hi'}]);
  cliSamples.push({ cmd: makeEl('expCliCmd').textContent, expectedTalker: c.expectedTalker, from: c.from, to: c.to, kw: c.kw.replace(/[\x00-\x1f\x7f]/g, '') });
}
console.log('HARDEN_JSON:' + JSON.stringify(cliSamples));
"""
            proc = subprocess.run(
                [node_bin, "-e", js_test],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            m = re.search(r"HARDEN_JSON:(\[.*\])", proc.stdout)
            self.assertIsNotNone(m, msg=proc.stdout)
            cli_samples = json.loads(m.group(1))
            parser = wx_cli.build_parser()
            for sample in cli_samples:
                tokens = shlex.split(sample["cmd"])
                self.assertEqual(tokens[:3], ["python3", "-m", "wxarchive"])
                args = parser.parse_args(tokens[3:])
                self.assertEqual(args.cmd, "md")
                self.assertEqual(args.platform, "wecom")
                self.assertEqual(args.workdir, "/tmp/dir>bad/wecom_data")
                self.assertEqual(args.wxid, "1688850012345678")
                self.assertEqual(args.talker, sample["expectedTalker"])
                self.assertEqual(args.date_from or "", sample["from"])
                self.assertEqual(args.date_to or "", sample["to"])
                self.assertEqual(args.keyword or "", sample["kw"])

    def test_wecom_viewer_corp_name_title_and_stat_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_with = tmp_dir / "wecom_with_corp.db"
            db_without = tmp_dir / "wecom_without_corp.db"
            html_with = tmp_dir / "with_corp.html"
            html_without = tmp_dir / "without_corp.html"

            for db_path, corp_val in (
                (db_with, "\x1b[31m星辰</script>\n科技"),
                (db_without, None),
            ):
                _create_archive_db(db_path, with_media_status=True)
                con = sqlite3.connect(str(db_path))
                con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('platform', 'wecom')")
                con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('wxid', '1688850099998888')")
                if corp_val is not None:
                    con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('corp_name', ?)", (corp_val,))
                con.execute(
                    "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                    ("g1", "研发群", 2, 1700000000, 1700000100),
                )
                con.executemany(
                    "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                    "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                    [
                        ("u1", "g1", "研发群", "张三", 0, 1700000000, "text", "你好", "", "", "", ""),
                        ("u2", "g1", "研发群", "李四", 1, 1700000100, "text", "收到", "", "", "", ""),
                    ],
                )
                con.commit()
                con.close()

            data_with = viewer.collect(str(db_with), base_dir=str(tmp_dir))
            self.assertEqual(data_with["corp_name"], "星辰</script>科技")
            data_without = viewer.collect(str(db_without), base_dir=str(tmp_dir))
            self.assertEqual(data_without["corp_name"], "")

            viewer.build(str(db_with), str(html_with))
            viewer.build(str(db_without), str(html_without))
            text_with = html_with.read_text(encoding="utf-8")
            text_without = html_without.read_text(encoding="utf-8")
            self.assertNotIn("星辰</script>", text_with)
            self.assertIn(r"\u003c/script>", text_with)
            self.assertIn("wecomCorpName", text_with)

            node_bin = shutil.which("node")
            if node_bin:
                def _run_init(html_content: str) -> dict:
                    dm = re.search(
                        r'<script id="payload" type="application/json">(.*?)</script>',
                        html_content,
                        re.S,
                    )
                    self.assertIsNotNone(dm)
                    assert dm is not None
                    scripts = re.findall(r"<script>(.*?)</script>", html_content, re.S)
                    self.assertTrue(scripts)
                    script = scripts[-1]
                    js_runner = (
                        "const RAW_DATA_TEXT = " + json.dumps(dm.group(1)) + ";\n"
                        + r"""
const elements = {};
function makeEl(id){
  if (!elements[id]){
    elements[id] = {
      id, textContent: id === 'payload' ? RAW_DATA_TEXT : '', innerHTML: '', value: '', style: {}, dataset: {},
      children: [],
      classList: { toggle(){}, add(){}, remove(){}, contains(){ return false; } },
      addEventListener(){}, appendChild(c){ this.children.push(c); },
      closest(){ return null; },
    };
  }
  return elements[id];
}
const h1El = { textContent: '微信聊天归档' };
global.document = {
  title: '微信聊天归档',
  body: { classList: { toggle(){} } },
  getElementById: makeEl,
  querySelector(sel){ return sel === 'header h1' ? h1El : makeEl(sel); },
  querySelectorAll(){ return []; },
  createElement(tag){ return { tag, className: '', innerHTML: '', textContent: '', dataset: {}, classList: { toggle(){} } }; },
  addEventListener(){},
};
"""
                        + script
                        + r"""
console.log('VIEWER_RES:' + JSON.stringify({
  title: document.title,
  h1: h1El.textContent,
  stat: makeEl('stat').textContent,
}));
"""
                    )
                    proc = subprocess.run(
                        [node_bin, "-e", js_runner],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
                    rm = re.search(r"VIEWER_RES:(\{.*\})", proc.stdout)
                    self.assertIsNotNone(rm, msg=proc.stdout)
                    assert rm is not None
                    return json.loads(rm.group(1))

                res_with = _run_init(text_with)
                self.assertEqual(res_with["title"], "企业微信聊天归档 · 星辰</script>科技")
                self.assertEqual(res_with["h1"], "企业微信聊天归档 · 星辰</script>科技")
                self.assertEqual(res_with["stat"], "星辰</script>科技 · 账号 1688850099998888 · 2 条 · 1 个会话")

                res_without = _run_init(text_without)
                self.assertEqual(res_without["title"], "企业微信聊天归档 · 1688850099998888")
                self.assertEqual(res_without["h1"], "企业微信聊天归档")
                self.assertEqual(res_without["stat"], "账号 1688850099998888 · 2 条 · 1 个会话")

    def test_pack_payload_compact_unpack_compat_and_talker_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "compact.db"
            out_html = tmp_dir / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            con = sqlite3.connect(str(db_path))
            con.execute(
                "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                ("123456@chatroom", "超长测试群聊名称用于验证会话去重压缩效果", 40, 1700000000, 1700004000),
            )
            con.execute(
                "insert into sessions(talker,name,msg_count,first_ts,last_ts) values (?,?,?,?,?)",
                ("wxid_b", "好友B", 1, 1700000010, 1700000010),
            )
            for i in range(40):
                con.execute(
                    "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                    "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (f"u{i}", "123456@chatroom", "超长测试群聊名称用于验证会话去重压缩效果",
                     "张三", 0, 1700000000 + i * 10, "text", f"消息内容 {i}", "", "", "", ""),
                )
            # 孤儿 talker 与同名不同 talker_name
            con.execute(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("u_orphan", "orphan_room", "孤儿群名", "王五", 1, 1700005000, "file", "[文件] report.pdf", "", "media/report.pdf", "", ""),
            )
            con.execute(
                "insert into media(id,uid,kind,name,src,out,size,status) values (?,?,?,?,?,?,?,?)",
                ("m_rep", "u_orphan", "file", "report.pdf", "", "media/report.pdf", 2048, "ok"),
            )
            con.execute(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("u_diffname", "wxid_b", "好友B历史名", "B", 0, 1700005100, "record", "[聊天记录]", "", "", "", '{"title":"嵌套","items":[{"sender":"B","text":"hi"}]}'),
            )
            con.commit()
            con.close()

            raw_data = viewer.collect(str(db_path), base_dir=str(tmp_dir))
            packed = viewer.pack_payload(raw_data)
            legacy_json = json.dumps(raw_data, ensure_ascii=False)
            compact_json = json.dumps(packed, ensure_ascii=False, separators=(",", ":"))
            self.assertLess(len(compact_json), len(legacy_json) * 0.5)
            self.assertEqual(packed["v"], 1)
            self.assertIn("x", packed)

            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")
            m = re.search(r'<script id="payload" type="application/json">(.*?)</script>', html_text, re.S)
            self.assertIsNotNone(m)
            assert m is not None

            node_bin = shutil.which("node")
            if not node_bin:
                self.skipTest("node runtime not available")

            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            defs_js = scripts[-1][: scripts[-1].index("// ---------------- 事件绑定 ----------------")]
            js_test = (
                "const RAW_COMPACT = " + json.dumps(m.group(1)) + ";\n"
                + r"""
const assert = require('assert');
const elements = {};
function makeEl(id){
  if (!elements[id]) elements[id] = {
    id, textContent: id === 'payload' ? RAW_COMPACT : '', innerHTML: '', value: '', style: {},
    classList: { toggle(){}, add(){}, remove(){}, contains(){ return false; } },
    addEventListener(){},
  };
  return elements[id];
}
const document = {
  getElementById: makeEl,
  querySelector(){ return null; },
  querySelectorAll(){ return []; },
  addEventListener(){},
};
"""
                + defs_js
                + r"""
// 1) 新版紧凑载荷解包完整性
assert.strictEqual(DATA.sessions.length, 2);
assert.strictEqual(DATA.messages.length, 42);
assert.strictEqual(DATA.messages[0].talker, '123456@chatroom');
assert.strictEqual(DATA.messages[0].talker_name, '超长测试群聊名称用于验证会话去重压缩效果');
const orphan = DATA.messages.find(x => x.uid === 'u_orphan');
assert.strictEqual(orphan.talker, 'orphan_room');
assert.strictEqual(orphan.talker_name, '孤儿群名');
assert.strictEqual(orphan.media_name, 'report.pdf');
assert.strictEqual(orphan.media_size, 2048);
const diffNm = DATA.messages.find(x => x.uid === 'u_diffname');
assert.strictEqual(diffNm.talker, 'wxid_b');
assert.strictEqual(diffNm.talker_name, '好友B历史名');
assert.strictEqual(diffNm.record.title, '嵌套');

// 2) 向下兼容旧版对象载荷
const legacy = unpackPayload({
  platform: 'wechat', wxid: 'w1', sessions: [{talker: 't1', name: 'S1', msg_count: 1}],
  messages: [{uid: 'l1', talker: 't1', talker_name: 'S1', text: 'old_fmt'}],
});
assert.strictEqual(legacy.messages[0].text, 'old_fmt');

// 3) 按 talker 建桶索引并在 DATA.messages 替换后自动刷新
cur = '123456@chatroom';
assert.strictEqual(getFilteredRows().length, 40);
cur = 'orphan_room';
assert.strictEqual(getFilteredRows().length, 1);
DATA.messages = [{uid: 'n1', talker: 'orphan_room', time: '2026-01-01 00:00', text: 'new'}];
assert.strictEqual(getFilteredRows().length, 1);
assert.strictEqual(getFilteredRows()[0].uid, 'n1');
console.log('COMPACT_OK');
"""
            )
            proc = subprocess.run([node_bin, "-e", js_test], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            self.assertIn("COMPACT_OK", proc.stdout)

    def test_template_matches_existing_fixed_head_tail_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "tpl.db"
            html_path = tmp_dir / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            con = sqlite3.connect(str(db_path))
            con.execute("insert into sessions(talker,name,msg_count,first_ts,last_ts) values('t1','A',1,1700000000,1700000000)")
            con.execute(
                "insert into messages(uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path,quoted,extra) "
                "values(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("u1", "t1", "A", "张三", 0, 1700000000, "text", "X" * 200000, "", "", "", ""),
            )
            con.commit()
            con.close()

            viewer.build(str(db_path), str(html_path))
            prefix, suffix = viewer.HTML.split("__DATA__", 1)
            max_expected_read = len(prefix.encode("utf-8")) + len(suffix.encode("utf-8"))

            read_bytes = 0
            orig_read = os.read

            def spy_read(fd: int, n: int) -> bytes:
                nonlocal read_bytes
                chunk = orig_read(fd, n)
                read_bytes += len(chunk)
                return chunk

            with mock.patch("wxarchive.viewer.os.read", side_effect=spy_read):
                self.assertTrue(viewer.template_matches_existing(str(html_path)))
            self.assertLessEqual(read_bytes, max_expected_read)
            self.assertLess(read_bytes, html_path.stat().st_size)

            # 修改头部或尾部任意字节均返回 False
            raw = html_path.read_bytes()
            bad_head = tmp_dir / "bad_head.html"
            bad_head.write_bytes(b" " + raw[1:])
            self.assertFalse(viewer.template_matches_existing(str(bad_head)))
            bad_tail = tmp_dir / "bad_tail.html"
            bad_tail.write_bytes(raw[:-1] + b" ")
            self.assertFalse(viewer.template_matches_existing(str(bad_tail)))

            # 截断 / 缺失 / 目录 / 软链均返回 False
            short_f = tmp_dir / "short.html"
            short_f.write_text("<html></html>", encoding="utf-8")
            self.assertFalse(viewer.template_matches_existing(str(short_f)))
            self.assertFalse(viewer.template_matches_existing(str(tmp_dir / "missing.html")))
            self.assertFalse(viewer.template_matches_existing(str(tmp_dir)))
            link_f = tmp_dir / "link.html"
            os.symlink(html_path, link_f)
            self.assertFalse(viewer.template_matches_existing(str(link_f)))

    def test_viewer_flex_layout_and_embedded_hub_mode(self) -> None:
        self.assertNotIn("calc(100vh - 118px)", viewer.HTML)
        self.assertIn("height:100vh", viewer.HTML)
        self.assertIn("body.in-hub header h1{display:none}", viewer.HTML)
        self.assertIn("body.in-hub footer{display:none}", viewer.HTML)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not available")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "embed.db"
            out_html = Path(tmp) / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")
            dm = re.search(r'<script id="payload" type="application/json">(.*?)</script>', html_text, re.S)
            self.assertIsNotNone(dm)
            assert dm is not None
            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            script = scripts[-1]

            def _run_with_window(window_expr: str) -> bool:
                runner = (
                    "const RAW = " + json.dumps(dm.group(1)) + ";\n"
                    "const _classes = new Set();\n"
                    "const els = {};\n"
                    "function mk(id){ if(!els[id]) els[id]={id,textContent:id==='payload'?RAW:'',innerHTML:'',value:'',style:{},dataset:{},children:[],classList:{toggle(c,v){if(v)_classes.add(c);else _classes.delete(c)},add(c){_classes.add(c)},remove(c){_classes.delete(c)},contains(c){return _classes.has(c)}},addEventListener(){},appendChild(ch){this.children.push(ch)},closest(){return null}}; return els[id]; }\n"
                    "const document = {title:'',body:{classList:{toggle(c,v){if(v)_classes.add(c);else _classes.delete(c)}}},getElementById:mk,querySelector(){return null},querySelectorAll(){return []},createElement(){return {className:'',innerHTML:'',textContent:'',dataset:{},classList:{toggle(){}}}},addEventListener(){}};\n"
                    + f"const window = {window_expr};\n"
                    + script
                    + "\nconsole.log('IN_HUB:' + (_classes.has('in-hub') ? '1' : '0'));\n"
                )
                proc = subprocess.run([node_bin, "-e", runner], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
                return "IN_HUB:1" in proc.stdout

            self.assertFalse(_run_with_window("undefined"))
            self.assertFalse(_run_with_window("(function(){ const w = {}; w.self = w; w.top = w; return w; })()"))
            # 顶层窗口即使带 name 或 #hub=1 也必须短路返回 false
            self.assertFalse(_run_with_window(
                "(function(){ const w = { name: 'wxarchive-hub-frame', location: { hash: '#hub=1' } }; w.self = w; w.top = w; return w; })()"
            ))
            # 离线 file:// 跨源场景（frameElement 为 null 且 parent.document 抛 SecurityError）通过显式 name 或 #hub=1 识别
            self.assertTrue(_run_with_window(
                "{ self: {}, top: {}, name: 'wxarchive-hub-frame', frameElement: null, parent: { get document(){ throw new Error('SecurityError'); } } }"
            ))
            self.assertTrue(_run_with_window(
                "{ self: {}, top: {}, location: { hash: '#hub=1' }, frameElement: null, parent: { get document(){ throw new Error('SecurityError'); } } }"
            ))
            self.assertTrue(_run_with_window(
                "{ self: {}, top: {}, location: { hash: '#foo=bar&hub=1&baz=2' }, frameElement: null, parent: { get document(){ throw new Error('SecurityError'); } } }"
            ))
            self.assertFalse(_run_with_window(
                "{ self: {}, top: {}, location: { hash: '#hub=10' }, frameElement: null, parent: { get document(){ throw new Error('SecurityError'); } } }"
            ))
            self.assertFalse(_run_with_window(
                "{ self: {}, top: {}, name: 'other-frame', location: { hash: '' }, frameElement: null, parent: { get document(){ throw new Error('SecurityError'); } } }"
            ))
            self.assertTrue(_run_with_window(
                "{ self: {}, top: {}, frameElement: { getAttribute(k){ return k === 'data-hub-frame' ? '1' : ''; } } }"
            ))
            self.assertTrue(_run_with_window(
                "{ self: {}, top: {}, parent: { document: { querySelector(s){ return s.includes('hubStage') ? {} : null; } } } }"
            ))
            self.assertFalse(_run_with_window(
                "{ self: {}, top: {}, get frameElement(){ throw new Error('SecurityError'); } }"
            ))

    def test_viewer_search_session_filter_type_chips_highlight_and_locate_context(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not available")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "search_ctx.db"
            out_html = Path(tmp) / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")

            # HTML 结构锚点检查
            self.assertIn('id="sessionQ"', html_text)
            self.assertIn('id="scopeCurrentBtn"', html_text)
            self.assertIn('id="scopeAllBtn"', html_text)
            self.assertIn('id="scrollBottomBtn"', html_text)
            for dt in ("all", "media", "file", "link", "record", "voice"):
                self.assertIn(f'data-type="{dt}"', html_text)

            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            self.assertTrue(scripts)
            main_js = scripts[-1]

            def _make_harness(payload_obj: dict, body_js: str) -> str:
                return (
                    "const RAW_PAYLOAD = " + json.dumps(json.dumps(payload_obj, ensure_ascii=False)) + ";\n"
                    + r"""
const assert = require('assert');
const elements = {};
const docListeners = {};
const rangeBtns = ['all','7','30','90','year'].map(r => ({
  dataset: { range: r },
  classList: { _s: new Set(r === 'all' ? ['active'] : []), toggle(c, v){ if (v) this._s.add(c); else this._s.delete(c); }, contains(c){ return this._s.has(c); } },
}));
const typeBtns = ['all','media','file','link','record','voice'].map(t => ({
  dataset: { type: t },
  classList: { _s: new Set(t === 'all' ? ['active'] : []), toggle(c, v){ if (v) this._s.add(c); else this._s.delete(c); }, contains(c){ return this._s.has(c); } },
}));
function makeClassList(){
  return {
    _s: new Set(),
    add(c){ this._s.add(c); },
    remove(c){ this._s.delete(c); },
    contains(c){ return this._s.has(c); },
    toggle(c, v){ if (v === undefined){ if (this._s.has(c)) this._s.delete(c); else this._s.add(c); } else if (v) this._s.add(c); else this._s.delete(c); },
  };
}
function makeEl(id){
  if (!elements[id]){
    let _html = '';
    elements[id] = {
      id, textContent: id === 'payload' ? RAW_PAYLOAD : '', value: '',
      get innerHTML(){ return _html; },
      set innerHTML(v){ _html = v; if (v === '') this.children = []; },
      style: {}, dataset: {}, disabled: false, children: [],
      scrollHeight: 0, scrollTop: 0, clientHeight: 0,
      listeners: {},
      classList: makeClassList(),
      addEventListener(ev, fn){ (this.listeners[ev] ||= []).push(fn); },
      dispatch(ev, evtObj){ (this.listeners[ev] || []).forEach(fn => fn(evtObj || { target: this })); },
      appendChild(ch){ this.children.push(ch); },
      querySelector(){ return null; },
      querySelectorAll(){ return []; },
      closest(){ return null; },
    };
  }
  return elements[id];
}
const document = {
  title: '微信聊天归档',
  body: { classList: makeClassList() },
  getElementById: makeEl,
  createElement(tag){
    return {
      tag, className: '', innerHTML: '', textContent: '', dataset: {},
      classList: makeClassList(), onclick: null,
    };
  },
  querySelector(){ return null; },
  querySelectorAll(sel){
    if (sel === '.btn-chip[data-range]') return rangeBtns;
    if (sel === '.btn-chip[data-type]') return typeBtns;
    return [];
  },
  addEventListener(ev, fn){ (docListeners[ev] ||= []).push(fn); },
};
// 预先准备 stream 尺寸用于滚动到底部与浮动按钮测试
const streamMock = makeEl('stream');
streamMock.scrollHeight = 1200;
streamMock.clientHeight = 500;
streamMock.scrollTop = 0;
let scrolledIntoViewUid = '';
streamMock.querySelectorAll = (sel) => {
  if (sel === '.msg[data-uid]' && highlightUid){
    return [{
      dataset: { uid: highlightUid },
      classList: makeClassList(),
      scrollIntoView(){ scrolledIntoViewUid = highlightUid; },
    }];
  }
  return [];
};
"""
                    + main_js
                    + "\n"
                    + body_js
                )

            # ① 空库：安全落入空状态，cur 为 null
            empty_proc = subprocess.run(
                [node_bin, "-e", _make_harness(
                    {"platform": "wechat", "sessions": [], "messages": []},
                    r"""
assert.strictEqual(cur, null);
assert.strictEqual(searchScope, 'all');
assert.strictEqual(makeEl('scopeCurrentBtn').disabled, true);
assert(makeEl('stream').innerHTML.includes('当前筛选条件下没有消息'));
console.log('EMPTY_OK');
""",
                )],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(empty_proc.returncode, 0, msg=empty_proc.stderr + "\n" + empty_proc.stdout)
            self.assertIn("EMPTY_OK", empty_proc.stdout)

            # 准备多会话合成样本：s1 含 460 条消息（超过 PAGE_SIZE=400），验证定位远古消息与类型/高亮/会话搜索
            s1_msgs = []
            for i in range(460):
                day = 1 + (i // 20)
                text = f"历史消息 #{i}"
                kind = "text"
                url = ""
                quoted = ""
                extra = {}
                if i == 10:
                    text = "远古关键锚点 needle_far_away"
                elif i == 450:
                    text = "看链接 https://example.com/path?a=1 <script>alert(1)</script> & \"q\" .*+?^${}()|[]\\"
                    quoted = "引用含 <script> & .*+?^${}()|[]\\"
                elif i == 451:
                    kind = "image"
                    text = "[图片]"
                    extra["media_kind"] = "image"
                elif i == 452:
                    kind = "file"
                    text = "[文件] spec.pdf"
                    extra["media_kind"] = "file"
                elif i == 453:
                    kind = "link"
                    text = "[链接] 文档"
                    url = "https://example.com/doc"
                elif i == 454:
                    kind = "app"
                    text = "[卡片] 审批"
                elif i == 455:
                    kind = "record"
                    text = "[聊天记录]"
                    extra["record"] = {
                        "title": "转发 <script>",
                        "items": [{"sender": "A", "kind": "text", "text": "预览命中 .*+?^${}()|[]\\ & \"q\""}],
                    }
                elif i == 456:
                    kind = "voice"
                    text = "[语音 5″] 语音转文字"
                elif i == 457:
                    kind = "video"
                    text = "[视频]"
                    extra["media_kind"] = "video"
                msg = {
                    "uid": f"s1_{i}", "talker": "room_recent", "talker_name": "最近研发群",
                    "sender_name": "张三", "is_self": 0, "ts": 1767225600 + i * 60,
                    "kind": kind, "text": text, "time": f"2026-01-{day:02d} 10:{i%60:02d}",
                    "url": url, "media_path": "", "quoted": quoted,
                    "media_kind": extra.get("media_kind", ""), "media_status": "",
                    "media_name": "", "media_size": 0,
                }
                if "record" in extra:
                    msg["record"] = extra["record"]
                s1_msgs.append(msg)

            s2_msgs = [
                {
                    "uid": "s2_1", "talker": "wxid_partner", "talker_name": "合作方李四",
                    "sender_name": "李四", "is_self": 0, "ts": 1760000000,
                    "kind": "text", "text": "普通消息", "time": "2025-10-09 09:00",
                    "url": "", "media_path": "", "quoted": "",
                    "media_kind": "", "media_status": "", "media_name": "", "media_size": 0,
                },
                {
                    "uid": "s2_2", "talker": "wxid_partner", "talker_name": "合作方李四",
                    "sender_name": "李四", "is_self": 0, "ts": 1760000100,
                    "kind": "text", "text": "另一个会话命中 needle_far_away", "time": "2025-10-09 09:05",
                    "url": "", "media_path": "", "quoted": "",
                    "media_kind": "", "media_status": "", "media_name": "", "media_size": 0,
                },
            ]

            payload = {
                "platform": "wechat",
                "wxid": "wxid_me",
                "base_dir": "/tmp/wx",
                "sessions": [
                    {"talker": "room_recent", "name": "最近研发群", "msg_count": 460, "first_ts": 1767225600, "last_ts": 1767253200},
                    {"talker": "wxid_partner", "name": "合作方李四", "msg_count": 2, "first_ts": 1760000000, "last_ts": 1760000100},
                    {"talker": "room_no_ts", "name": "无时间群", "msg_count": 0, "first_ts": 0, "last_ts": 0},
                ],
                "messages": s2_msgs + s1_msgs,
            }

            full_proc = subprocess.run(
                [node_bin, "-e", _make_harness(
                    payload,
                    r"""
// ① 默认选中最近活跃的第 1 个会话并滚动到底部
assert.strictEqual(cur, 'room_recent');
assert.strictEqual(searchScope, 'current');
assert.strictEqual(streamMock.scrollTop, 1200);
assert(!makeEl('scrollBottomBtn').classList.contains('show'));

// 离开底部时浮现「↓ 回到底部」
streamMock.scrollTop = 200;
streamMock.dispatch('scroll');
assert(makeEl('scrollBottomBtn').classList.contains('show'));
makeEl('scrollBottomBtn').onclick();
assert.strictEqual(streamMock.scrollTop, 1200);
assert(!makeEl('scrollBottomBtn').classList.contains('show'));

// ② 左侧会话搜索（名称与 talker）及最后活跃日期回退
const initSessionsHtml = makeEl('sessions').children.map(c => c.innerHTML);
assert(initSessionsHtml[1].includes('最近研发群') && /2026-01-0\d/.test(initSessionsHtml[1]), initSessionsHtml[1]);
assert(initSessionsHtml[2].includes('合作方李四') && /2025-10-0\d/.test(initSessionsHtml[2]), initSessionsHtml[2]);
assert(initSessionsHtml[3].includes('无时间群') && initSessionsHtml[3].includes('0 条') && !initSessionsHtml[3].includes(' · '), initSessionsHtml[3]);

// 输入法组合态不触发过滤，compositionend 才立即生效
makeEl('sessionQ').dispatch('compositionstart');
makeEl('sessionQ').dispatch('input', { target: { value: 'partner' }, isComposing: false });
assert.strictEqual(sessionKw, '');
makeEl('sessionQ').dispatch('compositionend', { target: { value: 'wxid_part' } });
assert.strictEqual(sessionKw, 'wxid_part');
assert.strictEqual(makeEl('sessions').children.length, 2); // 全部会话 + 合作方李四
assert(makeEl('sessions').children[1].innerHTML.includes('合作方李四'));
makeEl('sessionQ').dispatch('input', { target: { value: '研发' }, isComposing: false });
assert.strictEqual(makeEl('sessions').children.length, 2);
assert(makeEl('sessions').children[1].innerHTML.includes('最近研发群'));
makeEl('sessionQ').dispatch('input', { target: { value: '' }, isComposing: false });

// ③ 类型胶囊快筛（图片视频 / 文件 / 链接卡片 / 合并转发 / 语音）
const typeExpect = { media: 2, file: 1, link: 2, record: 1, voice: 1, all: 460 };
for (const [tp, cnt] of Object.entries(typeExpect)){
  const b = typeBtns.find(x => x.dataset.type === tp);
  b.onclick();
  assert.strictEqual(lastFilteredRows.length, cnt, 'type=' + tp + ' got ' + lastFilteredRows.length);
  assert(b.classList.contains('active'));
  openExportModal(lastFilteredRows);
  assert.strictEqual(
    makeEl('cliBundleBox').style.display,
    tp === 'all' ? '' : 'none',
    'cliBundleBox visibility mismatch for type=' + tp
  );
}
// 勾选子集仍保持隐藏 cliBundleBox
openExportModal(lastFilteredRows.slice(0, 1));
assert.strictEqual(makeEl('cliBundleBox').style.display, 'none');

// 「当前会话 / 全部会话」搜索范围切换 + 全局命中标记与置顶
applySearchInput('needle_far_away', true);
assert.strictEqual(searchScope, 'current');
assert.strictEqual(lastFilteredRows.length, 1);
assert.strictEqual(lastFilteredRows[0].uid, 's1_10');

makeEl('scopeAllBtn').onclick();
assert.strictEqual(searchScope, 'all');
assert.strictEqual(lastFilteredRows.length, 2);
assert(makeEl('stream').innerHTML.includes('ctx-talker'));
assert(makeEl('stream').innerHTML.includes('定位上下文'));
const globalSessHtml = makeEl('sessions').children.map(c => c.innerHTML);
assert(globalSessHtml[0].includes('2 条命中'));
assert(globalSessHtml[1].includes('命中 1'));
assert(globalSessHtml[2].includes('命中 1'));
assert(globalSessHtml[3].includes('0 条') && !globalSessHtml[3].includes('命中'));

// 全局搜索下导出弹窗不误带单个会话 --talker=，且 typeFilter='all' 时正常展示 cliBundleBox
openExportModal(lastFilteredRows);
assert(!makeEl('expCliCmd').textContent.includes('--talker='), makeEl('expCliCmd').textContent);
assert.strictEqual(makeEl('cliBundleBox').style.display, '');

// ④ 正则元字符 & HTML 特殊字符转义安全高亮 + 不破坏链接 href
makeEl('scopeCurrentBtn').onclick();
assert.strictEqual(searchScope, 'current');
applySearchInput('.*+?^${}()|[]\\', true);
assert.strictEqual(lastFilteredRows.length, 2); // s1_450 + s1_455(record)
const regexHtml = makeEl('stream').innerHTML;
assert(regexHtml.includes('<mark class="hl">.*+?^${}()|[]\\</mark>'), regexHtml);

applySearchInput('<script>', true);
assert.strictEqual(lastFilteredRows.length, 2); // s1_450 + s1_455(record title)
const xssHlHtml = makeEl('stream').innerHTML;
assert(!xssHlHtml.includes('<script>'), xssHlHtml);
assert(xssHlHtml.includes('<mark class="hl">&lt;script&gt;</mark>'), xssHlHtml);

applySearchInput('example', true);
const linkHlHtml = makeEl('stream').innerHTML;
assert(linkHlHtml.includes('href="https://example.com/path?a=1"'), linkHlHtml);
assert(linkHlHtml.includes('><mark class="hl">example</mark>.com') || linkHlHtml.includes('https://<mark class="hl">example</mark>.com'), linkHlHtml);
assert(!linkHlHtml.includes('href="https://<mark'), linkHlHtml);

// ⑤ 超过 PAGE_SIZE (400条) 之外的历史消息一键「定位上下文」
makeEl('scopeAllBtn').onclick();
applySearchInput('needle_far_away', true);
typeBtns.find(x => x.dataset.type === 'voice').onclick(); // 叠加无关类型过滤验证一并清空
assert.strictEqual(lastFilteredRows.length, 0);
const located = locateMessageContext('s1_10', 'room_recent');
assert.strictEqual(located, true);
assert.strictEqual(cur, 'room_recent');
assert.strictEqual(searchScope, 'current');
assert.strictEqual(kw, '');
assert.strictEqual(typeFilter, 'all');
assert.strictEqual(dateFrom, '');
assert.strictEqual(dateTo, '');
assert.strictEqual(activeRange, 'all');
assert.strictEqual(visibleCount, 800); // fromEnd = 460 - 10 = 450 => ceil(450/400)*400 = 800
assert.strictEqual(highlightUid, 's1_10');
assert.strictEqual(scrolledIntoViewUid, 's1_10');
assert(makeEl('stream').innerHTML.includes('data-uid="s1_10"'));
assert(makeEl('stream').innerHTML.includes('locate-highlight'));
clearTimeout(highlightTimer);
console.log('FULL_I100_OK');
""",
                )],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(full_proc.returncode, 0, msg=full_proc.stderr + "\n" + full_proc.stdout)
            self.assertIn("FULL_I100_OK", full_proc.stdout)

    def test_viewer_issue_101_bubble_header_system_cards_lightbox_and_theme(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not available")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "i101.db"
            out_html = Path(tmp) / "index.html"
            _create_archive_db(db_path, with_media_status=True)
            viewer.build(str(db_path), str(out_html))
            html_text = out_html.read_text(encoding="utf-8")

            # HTML / CSS 结构锚点检查
            self.assertNotIn("width:76px;flex:0 0 76px", html_text)
            self.assertIn("body.in-hub #themeToggleBtn{display:none}", html_text)
            self.assertIn(':root[data-theme="dark"]', html_text)
            self.assertIn("prefers-color-scheme: dark", html_text)
            for eid in (
                "themeToggleBtn", "lbCounter", "lbZoomOutBtn", "lbZoomLabel",
                "lbZoomInBtn", "lbZoomOneBtn", "lbZoomResetBtn", "lbCloseBtn",
                "lbPrevBtn", "lbNextBtn", "lbStage",
            ):
                self.assertIn(f'id="{eid}"', html_text)

            scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
            self.assertTrue(scripts)
            main_js = scripts[-1]

            payload_obj = {
                "platform": "wecom",
                "wxid": "1688850012345678",
                "base_dir": "/tmp/wecom_data/1688850012345678",
                "sessions": [{"talker": "g1", "name": "研发大群", "msg_count": 4, "first_ts": 1767225600, "last_ts": 1767226000}],
                "messages": [
                    {
                        "uid": "m_long_nick", "talker": "g1", "talker_name": "研发大群",
                        "sender_name": "基础架构部-平台工程组-欧阳娜娜娜娜娜（上海研发中心）",
                        "is_self": 0, "ts": 1767225600, "kind": "text", "text": "大家好",
                        "time": "2026-01-01 10:00", "url": "", "media_path": "", "quoted": "",
                        "media_kind": "", "media_status": "", "media_name": "", "media_size": 0,
                    },
                    {
                        "uid": "m_sys", "talker": "g1", "talker_name": "研发大群",
                        "sender_name": "", "is_self": 0, "ts": 1767225700, "kind": "system",
                        "text": "欧阳邀请了张三加入群聊", "time": "2026-01-01 10:01",
                        "url": "", "media_path": "", "quoted": "",
                        "media_kind": "", "media_status": "", "media_name": "", "media_size": 0,
                    },
                    {
                        "uid": "m_file", "talker": "g1", "talker_name": "研发大群",
                        "sender_name": "李四", "is_self": 0, "ts": 1767225800, "kind": "file",
                        "text": "[文件] hash_abc.pdf", "time": "2026-01-01 10:02",
                        "url": "", "media_path": "media/hash_abc.pdf", "quoted": "",
                        "media_kind": "file", "media_status": "ok",
                        "media_name": "2026年度架构白皮书.pdf", "media_size": 1887437,
                    },
                    {
                        "uid": "m_link", "talker": "g1", "talker_name": "研发大群",
                        "sender_name": "李四", "is_self": 1, "ts": 1767225900, "kind": "link",
                        "text": "[链接] 发布说明\n包含性能与深色模式升级", "time": "2026-01-01 10:03",
                        "url": "https://example.com/release?v=2", "media_path": "", "quoted": "",
                        "media_kind": "", "media_status": "", "media_name": "", "media_size": 0,
                    },
                ],
            }

            runner = (
                "const RAW_PAYLOAD = " + json.dumps(json.dumps(payload_obj, ensure_ascii=False)) + ";\n"
                + r"""
const assert = require('assert');
function makeClassList(){
  const s = new Set();
  return {
    add(c){ s.add(c); }, remove(c){ s.delete(c); },
    contains(c){ return s.has(c); },
    toggle(c, v){ if (v === undefined){ if (s.has(c)) s.delete(c); else s.add(c); } else if (v) s.add(c); else s.delete(c); },
  };
}
const els = {};
function makeEl(id){
  if (!els[id]){
    const attrs = {};
    els[id] = {
      id, textContent: id === 'payload' ? RAW_PAYLOAD : '', innerHTML: '', value: '', title: '', src: '',
      disabled: false, style: {}, dataset: {}, children: [], listeners: {},
      classList: makeClassList(),
      setAttribute(k, v){ attrs[k] = v; if (k === 'src') this.src = v; },
      getAttribute(k){ return attrs[k]; },
      removeAttribute(k){ delete attrs[k]; if (k === 'src') this.src = ''; },
      addEventListener(ev, fn){ (this.listeners[ev] ||= []).push(fn); },
      dispatch(ev, evtObj){ (this.listeners[ev] || []).forEach(fn => fn(evtObj)); },
      appendChild(ch){ this.children.push(ch); },
      querySelector(){ return null; },
      querySelectorAll(){ return []; },
      closest(){ return null; },
    };
  }
  return els[id];
}
const rootAttrs = {};
const docListeners = {};
const winListeners = {};
let mqlMatches = true;
const parentWin = { name: 'hub' };
const document = {
  title: '',
  documentElement: {
    setAttribute(k, v){ rootAttrs[k] = v; },
    getAttribute(k){ return rootAttrs[k]; },
    removeAttribute(k){ delete rootAttrs[k]; },
  },
  body: { classList: makeClassList() },
  getElementById: makeEl,
  createElement(){ return { className: '', innerHTML: '', textContent: '', dataset: {}, classList: makeClassList() }; },
  querySelector(){ return null; },
  querySelectorAll(){ return []; },
  addEventListener(ev, fn){ (docListeners[ev] ||= []).push(fn); },
};
// 模拟受限沙箱下抛错的 localStorage
const localStorage = {
  getItem(){ throw new Error('SecurityError'); },
  setItem(){ throw new Error('SecurityError'); },
};
const window = {
  parent: parentWin,
  self: {},
  top: {},
  matchMedia(){ return { get matches(){ return mqlMatches; }, addEventListener(){} }; },
  addEventListener(ev, fn){ (winListeners[ev] ||= []).push(fn); },
};
"""
                + main_js
                + r"""
// 1) 长昵称在 .msg-meta 题头完整输出，system 消息按居中灰字条渲染且保留复选框
const sHtml = makeEl('stream').innerHTML;
assert(sHtml.includes('class="msg-meta"'), sHtml);
assert(sHtml.includes('基础架构部-平台工程组-欧阳娜娜娜娜娜（上海研发中心）'), sHtml);
assert(sHtml.includes('class="msg msg-system"'), sHtml);
assert(sHtml.includes('class="sys-pill"'), sHtml);
assert(sHtml.includes('class="chk" data-uid="m_sys"'), sHtml);
assert(sHtml.includes('欧阳邀请了张三加入群聊'), sHtml);

// 2) formatBytes & getFileExtBadge & 结构化文件附件卡 + 合并转发子项 title 回退 + 安全拦截
assert.strictEqual(formatBytes(0), '');
assert.strictEqual(formatBytes(-10), '');
assert.strictEqual(formatBytes(null), '');
assert.strictEqual(formatBytes(undefined), '');
assert.strictEqual(formatBytes(512), '512 B');
assert.strictEqual(formatBytes(1024), '1 KB');
assert.strictEqual(formatBytes(1536), '1.5 KB');
assert.strictEqual(formatBytes(1887437), '1.8 MB');
assert.strictEqual(formatBytes(2 * 1024 * 1024 * 1024), '2 GB');

assert.deepStrictEqual(getFileExtBadge('report.pdf'), { label: 'PDF', cls: 'ext-pdf' });
assert.deepStrictEqual(getFileExtBadge('sheet.xlsx'), { label: 'XLSX', cls: 'ext-xls' });
assert.deepStrictEqual(getFileExtBadge('plan.docx'), { label: 'DOCX', cls: 'ext-doc' });
assert.deepStrictEqual(getFileExtBadge('archive.zip'), { label: 'ZIP', cls: 'ext-zip' });
assert.deepStrictEqual(getFileExtBadge('archive.7z'), { label: '7Z', cls: 'ext-zip' });
assert.deepStrictEqual(getFileExtBadge('noext'), { label: 'FILE', cls: 'ext-file' });
assert.deepStrictEqual(getFileExtBadge('weird.toolongext'), { label: 'FILE', cls: 'ext-file' });
assert.deepStrictEqual(getFileExtBadge('2026.03 复盘纪要'), { label: 'FILE', cls: 'ext-file' });
assert.deepStrictEqual(getFileExtBadge('合同.pdf (1)'), { label: 'FILE', cls: 'ext-file' });
assert.deepStrictEqual(getFileExtBadge('.env'), { label: 'FILE', cls: 'ext-file' });

assert(sHtml.includes('class="file-card"'), sHtml);
assert(sHtml.includes('>PDF<'), sHtml);
assert(sHtml.includes('2026年度架构白皮书.pdf'), sHtml);
assert(sHtml.includes('1.8 MB · PDF 文件'), sHtml);

// 展示名含点号但无合法扩展名时，回退至落地文件真实后缀
const dottedNoExtCard = renderMedia('media/hash.pdf', { name: '2026.03 复盘纪要', size: 1024 });
assert(dottedNoExtCard.includes('file-badge ext-pdf'), dottedNoExtCard);
assert(dottedNoExtCard.includes('>PDF<'), dottedNoExtCard);
assert(dottedNoExtCard.includes('2026.03 复盘纪要'), dottedNoExtCard);
assert(dottedNoExtCard.includes('1 KB · PDF 文件'), dottedNoExtCard);
assert(!dottedNoExtCard.includes('03 文件'), dottedNoExtCard);

const copyParenCard = renderMedia('media/hash.pdf', { name: '合同.pdf (1)', size: 2048 });
assert(copyParenCard.includes('file-badge ext-pdf'), copyParenCard);
assert(copyParenCard.includes('>PDF<'), copyParenCard);
assert(copyParenCard.includes('合同.pdf (1)'), copyParenCard);
assert(copyParenCard.includes('2 KB · PDF 文件'), copyParenCard);
assert(!copyParenCard.includes('PDF1'), copyParenCard);

const fallbackAlsoInvalidCard = renderMedia('media/hash.bin_noext', { name: '2026.03 复盘纪要', size: 0 });
assert(fallbackAlsoInvalidCard.includes('file-badge ext-file'), fallbackAlsoInvalidCard);
assert(fallbackAlsoInvalidCard.includes('>FILE<'), fallbackAlsoInvalidCard);
assert(fallbackAlsoInvalidCard.includes('文件附件'), fallbackAlsoInvalidCard);

// 零/未知体积不显示 B/KB/MB
const zeroSzCard = renderMedia('media/budget.xlsx', { name: '预算表.xlsx', size: 0 });
assert(zeroSzCard.includes('>XLSX<') && zeroSzCard.includes('预算表.xlsx') && zeroSzCard.includes('XLSX 文件'), zeroSzCard);
assert(!zeroSzCard.includes('0 B') && !zeroSzCard.includes('KB') && !zeroSzCard.includes('MB'), zeroSzCard);
// 非法路径穿越拦截
assert.strictEqual(renderMedia('media/../keys.json', { name: 'keys.json', size: 100 }), '');
assert.strictEqual(renderMedia('/etc/passwd', { name: 'passwd', size: 100 }), '');

// 外链卡片与非法 URL 拦截
assert(sHtml.includes('class="link-card"'), sHtml);
assert(sHtml.includes('发布说明') && sHtml.includes('example.com'), sHtml);
const badLinkBody = renderBody({ kind: 'link', text: '[链接] 恶意', url: 'javascript:alert(1)' });
assert(!badLinkBody.includes('href="javascript:'), badLinkBody);

// 合并转发子项使用 title 回退尾名
recordStack = [{
  title: '资料包',
  items: [
    { sender: 'A', time: '10:00', kind: 'file', text: '[文件]', title: '合同终稿.docx', media_path: 'media/r1.docx', media_size: 2048 },
    { sender: 'B', time: '10:01', kind: 'file', text: '[文件]', title: '', media_path: 'media/tail.zip', media_size: 0 },
  ],
}];
renderModal();
const mHtml = makeEl('recBody').innerHTML;
assert(mHtml.includes('>DOCX<') && mHtml.includes('合同终稿.docx') && mHtml.includes('2 KB · DOCX 文件'), mHtml);
assert(mHtml.includes('>ZIP<') && mHtml.includes('tail.zip') && !mHtml.includes('0 B'), mHtml);
recordStack = [];

// 3) 灯箱：主消息流 vs 合并转发弹窗各自建队、翻页边界、缩放限制与关闭清零
function makeImgNode(zoom, container){
  return {
    dataset: { zoom },
    closest(sel){ return (sel === '#recBody' && container === recContainer) || (sel === '#stream' && container === streamContainer) ? container : null; },
  };
}
const streamImgs = [];
const streamContainer = { querySelectorAll(sel){ return sel === 'img[data-zoom]' ? streamImgs : []; } };
streamImgs.push(
  makeImgNode('media/s1.png', streamContainer),
  makeImgNode('media/../escape.png', streamContainer),
  makeImgNode('media/s2.jpg', streamContainer),
);
const recImgs = [];
const recContainer = { querySelectorAll(sel){ return sel === 'img[data-zoom]' ? recImgs : []; } };
recImgs.push(
  makeImgNode('media/r1.png', recContainer),
  makeImgNode('media/r2.png', recContainer),
);

assert.strictEqual(openLightbox(streamImgs[0]), true);
assert.deepStrictEqual(lbQueue, ['media/s1.png', 'media/s2.jpg']);
assert.strictEqual(lbIndex, 0);
assert.strictEqual(makeEl('lbCounter').textContent, '1 / 2');
assert.strictEqual(makeEl('lbPrevBtn').disabled, true);
assert.strictEqual(makeEl('lbNextBtn').disabled, false);
assert.strictEqual(stepLightbox(-1), false); // 首张前边界保护
assert.strictEqual(lbIndex, 0);
// 键盘 ArrowRight 翻页
(docListeners['keydown'] || []).forEach(fn => fn({ key: 'ArrowRight', preventDefault(){} }));
assert.strictEqual(lbIndex, 1);
assert.strictEqual(makeEl('lightboxImg').src, 'media/s2.jpg');
assert.strictEqual(makeEl('lbCounter').textContent, '2 / 2');
assert.strictEqual(makeEl('lbNextBtn').disabled, true);
assert.strictEqual(stepLightbox(1), false); // 末张后边界保护
// 缩放倍率上下限限制
assert.strictEqual(setLightboxZoom(99), LB_MAX_SCALE);
assert.strictEqual(setLightboxZoom(0.01), LB_MIN_SCALE);
assert.strictEqual(setLightboxZoom(2), 2);
assert.strictEqual(makeEl('lbZoomLabel').textContent, '200%');
// 切换到合并转发弹窗图片，队列仅包含弹窗层图片
assert.strictEqual(openLightbox(recImgs[1]), true);
assert.deepStrictEqual(lbQueue, ['media/r1.png', 'media/r2.png']);
assert.strictEqual(lbIndex, 1);
assert.strictEqual(lbScale, 1);
// Esc 关闭后彻底清空 src 与缩放/队列状态
(docListeners['keydown'] || []).forEach(fn => fn({ key: 'Escape', preventDefault(){} }));
assert.strictEqual(makeEl('lightboxImg').src, '');
assert.strictEqual(lbQueue.length, 0);
assert.strictEqual(lbIndex, -1);
assert.strictEqual(lbScale, 1);
assert.strictEqual(lbTx, 0);
assert.strictEqual(lbTy, 0);
assert(!makeEl('lightbox').classList.contains('open'));

// 4) 深色模式：localStorage 抛错不中断，跟随系统，手动切换，且校验 postMessage 来源
assert.strictEqual(themePreference, 'system');
assert.strictEqual(makeEl('themeToggleBtn').textContent, '☀ 浅色'); // systemPrefersDark = true
assert.strictEqual(toggleTheme(), 'light');
assert.strictEqual(rootAttrs['data-theme'], 'light');
assert.strictEqual(makeEl('themeToggleBtn').textContent, '☾ 深色');
// 非 parent 来源或非法 payload 必须忽略
(winListeners['message'] || []).forEach(fn => fn({ source: {}, data: { type: 'wxarchive-theme', theme: 'dark' } }));
assert.strictEqual(rootAttrs['data-theme'], 'light');
(winListeners['message'] || []).forEach(fn => fn({ source: parentWin, data: { type: 'wxarchive-theme', theme: 'purple' } }));
assert.strictEqual(rootAttrs['data-theme'], 'light');
// 来自 parentWin 的合法消息立即生效
(winListeners['message'] || []).forEach(fn => fn({ source: parentWin, data: { type: 'wxarchive-theme', theme: 'dark' } }));
assert.strictEqual(rootAttrs['data-theme'], 'dark');
assert.strictEqual(makeEl('themeToggleBtn').textContent, '☀ 浅色');

// 5) OPTIONAL-01：灯箱放大拖拽在窗口外释放后，下一事件循环兜底复位 lbSuppressClick
assert.strictEqual(openLightbox(streamImgs[0]), true);
assert.strictEqual(setLightboxZoom(2), 2);
makeEl('lightboxImg').dispatch('mousedown', { button: 0, clientX: 100, clientY: 100, preventDefault(){} });
(winListeners['mousemove'] || []).forEach(fn => fn({ clientX: 120, clientY: 110 }));
assert.strictEqual(lbSuppressClick, true);
(winListeners['mouseup'] || []).forEach(fn => fn({}));
setTimeout(() => {
  assert.strictEqual(lbSuppressClick, false);
  makeEl('lightbox').onclick({ target: makeEl('lightbox') });
  assert(!makeEl('lightbox').classList.contains('open'));
  console.log('ISSUE_101_VIEWER_OK');
}, 0);
"""
            )
            proc = subprocess.run([node_bin, "-e", runner], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            self.assertIn("ISSUE_101_VIEWER_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
