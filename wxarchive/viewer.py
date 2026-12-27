"""生成离线浏览界面（单个 HTML + media/ 目录，双击即可看）。

不依赖服务器：数据以内嵌 JSON 形式写进 HTML，图片/视频用相对路径引用 media/。
注意：index.html 内嵌了全账号聊天记录与本机 base_dir 路径，不宜将整个目录直接发给他人；
单段会话外发请使用 `md` 子命令切片导出。
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import stat
from typing import Dict
from urllib.parse import quote

from . import archive as archive_mod
from .media import normalize_ts

MAX_MESSAGES = 0      # 0 表示导出全部消息；前端按会话/时间过滤并分批渲染
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean_meta_text(val) -> str:
    if val is None:
        return ""
    s = archive_mod.sanitize_terminal_text(str(val))
    return _CTRL_ALL_RE.sub("", s).strip()


def _fmt_ts(ts: int) -> str:
    norm = normalize_ts(ts)
    if norm <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(norm).strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError, OverflowError):
        return ""


def collect(archive_db: str, limit: int = MAX_MESSAGES, base_dir: str = "") -> Dict:
    db_uri = "file:%s?mode=ro" % quote(os.path.abspath(archive_db), safe="/:")
    con = sqlite3.connect(db_uri, uri=True)
    try:
        con.row_factory = sqlite3.Row
        cols = {r[1] for r in con.execute("pragma table_info(messages)")}
        has_extra = "extra" in cols
        has_quoted = "quoted" in cols
        sessions = [dict(r) for r in con.execute(
            "select talker,name,msg_count,first_ts,last_ts from sessions order by last_ts desc")]
        sel = ("select uid,talker,talker_name,sender_name,is_self,ts,kind,text,url,media_path"
               + (",quoted" if has_quoted else ",'' as quoted")
               + (",extra" if has_extra else ",'' as extra")
               + " from messages order by ts desc")
        params = ()
        if limit and limit > 0:
            sel += " limit ?"
            params = (limit,)
        rows = []
        for r in con.execute(sel, params):
            d = dict(r)
            d["time"] = _fmt_ts(d["ts"])
            extra = d.pop("extra", "")
            if extra and d["kind"] == "record":
                try:
                    parsed_extra = json.loads(extra)
                    if isinstance(parsed_extra, dict):
                        d["record"] = parsed_extra
                except Exception:  # noqa: BLE001
                    pass
            rows.append(d)
        rows.reverse()
        media_cols = {r[1] for r in con.execute("pragma table_info(media)")}
        has_media_status = "status" in media_cols
        has_media_name = "name" in media_cols
        has_media_size = "size" in media_cols
        m_sel = (
            "select uid, kind"
            + (", status" if has_media_status else ", ''")
            + (", name" if has_media_name else ", ''")
            + (", size" if has_media_size else ", 0")
            + " from media"
        )
        media_kind = {}
        media_status = {}
        media_name = {}
        media_size = {}
        for r in con.execute(m_sel):
            uid = r[0]
            media_kind[uid] = r[1] or ""
            media_status[uid] = r[2] or ""
            media_name[uid] = _clean_meta_text(r[3])
            raw_sz = r[4]
            if raw_sz is None or isinstance(raw_sz, bool):
                sz = 0
            else:
                try:
                    sz = int(raw_sz)
                except (ValueError, TypeError):
                    sz = 0
                if sz < 0:
                    sz = 0
            media_size[uid] = sz
        for r in rows:
            uid = r["uid"]
            r["media_kind"] = media_kind.get(uid, "")
            r["media_status"] = media_status.get(uid, "")
            r["media_name"] = media_name.get(uid, "")
            r["media_size"] = media_size.get(uid, 0)
        meta = {}
        try:
            for k, v in con.execute("select k, v from meta"):
                meta[k] = v
        except sqlite3.Error:
            pass
    finally:
        con.close()
    return {
        "platform": meta.get("platform", "wechat"),
        "wxid": meta.get("wxid", ""),
        "corp_name": _clean_meta_text(meta.get("corp_name", "")),
        "sessions": sessions,
        "messages": rows,
        "base_dir": base_dir,
        "generated": _fmt_ts(int(datetime.datetime.now().timestamp())),
    }


_MSG_DEFAULTS = ("", -1, "", 0, 0, "", "", "", "", "", "", "", "", "", 0, None)


def pack_payload(data: Dict) -> Dict:
    """将 collect() 结果压缩为紧凑 JSON 载荷（v=1），省略空默认值并按会话索引去重。"""
    sessions_in = data.get("sessions") or []
    packed_sessions = []
    talker_pair_idx: Dict[tuple, int] = {}
    for idx, s in enumerate(sessions_in):
        tk = "" if s.get("talker") is None else str(s.get("talker"))
        nm = "" if s.get("name") is None else str(s.get("name"))
        packed_sessions.append([
            tk,
            nm,
            s.get("msg_count") or 0,
            s.get("first_ts") or 0,
            s.get("last_ts") or 0,
        ])
        pair = (tk, nm)
        if pair not in talker_pair_idx:
            talker_pair_idx[pair] = idx

    extra_talkers = []
    packed_messages = []
    for m in data.get("messages") or []:
        tk = "" if m.get("talker") is None else str(m.get("talker"))
        tn = "" if m.get("talker_name") is None else str(m.get("talker_name"))
        pair = (tk, tn)
        ti = talker_pair_idx.get(pair)
        if ti is None:
            ti = len(packed_sessions) + len(extra_talkers)
            extra_talkers.append([tk, tn])
            talker_pair_idx[pair] = ti

        raw_ts = m.get("ts")
        ts_val = 0 if (raw_ts is None or isinstance(raw_ts, bool)) else raw_ts
        raw_sz = m.get("media_size")
        if raw_sz is None or isinstance(raw_sz, bool):
            sz_val = 0
        else:
            try:
                sz_val = int(raw_sz)
            except (ValueError, TypeError):
                sz_val = 0
            if sz_val < 0:
                sz_val = 0
        rec = m.get("record")
        rec_val = rec if isinstance(rec, dict) else None

        row = [
            "" if m.get("uid") is None else m.get("uid"),
            ti,
            "" if m.get("sender_name") is None else str(m.get("sender_name")),
            1 if m.get("is_self") else 0,
            ts_val,
            "" if m.get("kind") is None else str(m.get("kind")),
            "" if m.get("text") is None else str(m.get("text")),
            "" if m.get("time") is None else str(m.get("time")),
            "" if m.get("url") is None else str(m.get("url")),
            "" if m.get("media_path") is None else str(m.get("media_path")),
            "" if m.get("quoted") is None else str(m.get("quoted")),
            "" if m.get("media_kind") is None else str(m.get("media_kind")),
            "" if m.get("media_status") is None else str(m.get("media_status")),
            "" if m.get("media_name") is None else str(m.get("media_name")),
            sz_val,
            rec_val,
        ]
        while row and row[-1] == _MSG_DEFAULTS[len(row) - 1]:
            row.pop()
        packed_messages.append(row)

    out: Dict = {"v": 1}
    platform = data.get("platform") or "wechat"
    if platform != "wechat":
        out["p"] = platform
    wxid = data.get("wxid") or ""
    if wxid:
        out["w"] = wxid
    corp_name = data.get("corp_name") or ""
    if corp_name:
        out["c"] = corp_name
    base_dir = data.get("base_dir") or ""
    if base_dir:
        out["b"] = base_dir
    generated = data.get("generated") or ""
    if generated:
        out["g"] = generated
    out["s"] = packed_sessions
    if extra_talkers:
        out["x"] = extra_talkers
    out["m"] = packed_messages
    return out


def template_matches_existing(html_path: str) -> bool:
    """按 HTML 模板 __DATA__ 前后缀定长头尾字节校验既有非软链 index.html（严禁整文件读入内存）。"""
    marker = "__DATA__"
    if marker not in HTML:
        return False
    prefix, suffix = HTML.split(marker, 1)
    prefix_bytes = prefix.encode("utf-8")
    suffix_bytes = suffix.encode("utf-8")
    min_size = len(prefix_bytes) + len(suffix_bytes)
    if min_size <= 0:
        return False

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(os.path.abspath(os.path.expanduser(html_path)), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= min_size:
            return False
        head = bytearray()
        while len(head) < len(prefix_bytes):
            chunk = os.read(fd, len(prefix_bytes) - len(head))
            if not chunk:
                return False
            head.extend(chunk)
        if bytes(head) != prefix_bytes:
            return False
        if suffix_bytes:
            os.lseek(fd, st.st_size - len(suffix_bytes), os.SEEK_SET)
            tail = bytearray()
            while len(tail) < len(suffix_bytes):
                chunk = os.read(fd, len(suffix_bytes) - len(tail))
                if not chunk:
                    return False
                tail.extend(chunk)
            if bytes(tail) != suffix_bytes:
                return False
        return True
    except OSError:
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>微信聊天归档</title>
<style>
  :root{
    color-scheme:light;
    --bg:#f7f7f8; --panel:#fff; --panel-sub:#fbfbfc; --input-bg:#fafafa;
    --line:#e6e6e9; --line-soft:#f0f0f3; --line-dash:#e4e4e8;
    --text:#1c1c1e; --who-text:#3a3a40; --sub:#6b6b70; --muted:#8e8e93;
    --accent:#1a7f5a; --accent-hover:#15694a; --accent-soft:#e7f5ee; --accent-active:#eef7f2;
    --bubble:#fff; --self:#d8f2e4; --self-border:#bfe6d3; --self-dash:#b2dfca;
    --self-chip-bg:rgba(255,255,255,.72); --self-chip-text:#2d5a46;
    --hover:#f0f0f2; --chip-bg:#f3f3f5; --scope-bg:#f5f5f7; --scope-hover:#ebebef;
    --sys-bg:#ececf0; --modal-bd:#f8f8fa;
    --card-bg:#fafafa; --card-border:#e2e2e7; --card-hover:#f2f7f4; --card-sep:#ececf0;
    --self-card-bg:rgba(255,255,255,.78);
    --quote-bg:#f3f3f6; --quote-border:#c8c8d0;
    --link:#0b6bcb; --warn:#9a6b00;
    --mark-bg:#ffe58f; --mark-text:#1c1c1e; --pulse-bg:#fff8d6;
    --code-bg:#f3f4f6; --code-text:#222;
    --btn-bg:#fff; --float-bg:rgba(255,255,255,.95);
    --bar-dark-bg:#1c1c1e; --bar-dark-text:#fff;
    --shadow:rgba(0,0,0,.12); --modal-shadow:rgba(0,0,0,.22); --mask:rgba(0,0,0,.45);
    --ext-pdf-bg:#fdecea; --ext-pdf-fg:#c53030;
    --ext-xls-bg:#e6f6ec; --ext-xls-fg:#1a7f4b;
    --ext-doc-bg:#e8f1fd; --ext-doc-fg:#1d5fbf;
    --ext-ppt-bg:#fff2e5; --ext-ppt-fg:#c2590a;
    --ext-zip-bg:#f1ecfc; --ext-zip-fg:#6b3cc9;
    --ext-file-bg:#eef0f4; --ext-file-fg:#4a5568;
    font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Helvetica Neue",Arial,sans-serif;
  }
  @media (prefers-color-scheme: dark){
    :root:not([data-theme="light"]){
      color-scheme:dark;
      --bg:#121316; --panel:#1a1c21; --panel-sub:#16181d; --input-bg:#22252b;
      --line:#2e323a; --line-soft:#262931; --line-dash:#343944;
      --text:#e6e8ec; --who-text:#cfd3dc; --sub:#9aa0aa; --muted:#7d838e;
      --accent:#2ea877; --accent-hover:#38bd88; --accent-soft:#1b382c; --accent-active:#193026;
      --bubble:#20232a; --self:#193b2d; --self-border:#255742; --self-dash:#2b634b;
      --self-chip-bg:rgba(0,0,0,.28); --self-chip-text:#9fd8be;
      --hover:#282c34; --chip-bg:#2a2e36; --scope-bg:#22252b; --scope-hover:#2d313a;
      --sys-bg:#232730; --modal-bd:#15171b;
      --card-bg:#252932; --card-border:#343944; --card-hover:#2a3330; --card-sep:#313640;
      --self-card-bg:rgba(15,24,20,.55);
      --quote-bg:#282c35; --quote-border:#4b5260;
      --link:#6cb6ff; --warn:#e3b341;
      --mark-bg:#e5b93c; --mark-text:#141416; --pulse-bg:#3c3416;
      --code-bg:#252932; --code-text:#d8dce3;
      --btn-bg:#22252b; --float-bg:rgba(28,31,37,.95);
      --bar-dark-bg:#262a33; --bar-dark-text:#f0f2f5;
      --shadow:rgba(0,0,0,.45); --modal-shadow:rgba(0,0,0,.55); --mask:rgba(0,0,0,.62);
      --ext-pdf-bg:#422124; --ext-pdf-fg:#ff9a9a;
      --ext-xls-bg:#1a3829; --ext-xls-fg:#7ee0a8;
      --ext-doc-bg:#1c2e4a; --ext-doc-fg:#8cc0ff;
      --ext-ppt-bg:#422c19; --ext-ppt-fg:#ffb77a;
      --ext-zip-bg:#2e2447; --ext-zip-fg:#c4a8ff;
      --ext-file-bg:#2b303a; --ext-file-fg:#b4bcc8;
    }
  }
  :root[data-theme="dark"]{
    color-scheme:dark;
    --bg:#121316; --panel:#1a1c21; --panel-sub:#16181d; --input-bg:#22252b;
    --line:#2e323a; --line-soft:#262931; --line-dash:#343944;
    --text:#e6e8ec; --who-text:#cfd3dc; --sub:#9aa0aa; --muted:#7d838e;
    --accent:#2ea877; --accent-hover:#38bd88; --accent-soft:#1b382c; --accent-active:#193026;
    --bubble:#20232a; --self:#193b2d; --self-border:#255742; --self-dash:#2b634b;
    --self-chip-bg:rgba(0,0,0,.28); --self-chip-text:#9fd8be;
    --hover:#282c34; --chip-bg:#2a2e36; --scope-bg:#22252b; --scope-hover:#2d313a;
    --sys-bg:#232730; --modal-bd:#15171b;
    --card-bg:#252932; --card-border:#343944; --card-hover:#2a3330; --card-sep:#313640;
    --self-card-bg:rgba(15,24,20,.55);
    --quote-bg:#282c35; --quote-border:#4b5260;
    --link:#6cb6ff; --warn:#e3b341;
    --mark-bg:#e5b93c; --mark-text:#141416; --pulse-bg:#3c3416;
    --code-bg:#252932; --code-text:#d8dce3;
    --btn-bg:#22252b; --float-bg:rgba(28,31,37,.95);
    --bar-dark-bg:#262a33; --bar-dark-text:#f0f2f5;
    --shadow:rgba(0,0,0,.45); --modal-shadow:rgba(0,0,0,.55); --mask:rgba(0,0,0,.62);
    --ext-pdf-bg:#422124; --ext-pdf-fg:#ff9a9a;
    --ext-xls-bg:#1a3829; --ext-xls-fg:#7ee0a8;
    --ext-doc-bg:#1c2e4a; --ext-doc-fg:#8cc0ff;
    --ext-ppt-bg:#422c19; --ext-ppt-fg:#ffb77a;
    --ext-zip-bg:#2e2447; --ext-zip-fg:#c4a8ff;
    --ext-file-bg:#2b303a; --ext-file-fg:#b4bcc8;
  }
  *{box-sizing:border-box}
  html,body{height:100%;margin:0;overflow:hidden}
  body{margin:0;display:flex;flex-direction:column;height:100vh;overflow:hidden;
       background:var(--bg);color:var(--text);font-size:14px;line-height:1.6}
  header{flex:0 0 auto;background:var(--panel);border-bottom:1px solid var(--line);z-index:10}
  body.in-hub header h1{display:none}
  body.in-hub footer{display:none}
  body.in-hub #themeToggleBtn{display:none}
  body.in-hub .bar{padding:7px 14px}
  body.in-hub .bar-sub{padding:5px 14px}
  .bar{padding:10px 18px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .bar-sub{padding:7px 18px;border-top:1px solid var(--line-soft);background:var(--panel-sub);
           display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px}
  header h1{font-size:15px;margin:0;font-weight:600;white-space:nowrap}
  header .meta{color:var(--sub);font-size:12px;white-space:nowrap}
  header input[type="search"],header input[type="text"],header input[type="date"]{
    padding:5px 9px;border:1px solid var(--line);border-radius:6px;font-size:12px;
    outline:none;background:var(--input-bg);color:var(--text)}
  header input:focus{border-color:var(--accent);background:var(--panel)}
  #q{width:240px;font-size:13px;padding:6px 10px}
  .search-wrap{margin-left:auto;display:flex;align-items:center;gap:6px;flex-wrap:nowrap}
  .scope-switch{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;
                background:var(--scope-bg);flex:0 0 auto}
  .scope-btn{border:none;background:transparent;color:var(--sub);font-size:12px;padding:5px 9px;
             cursor:pointer;white-space:nowrap;transition:background .12s,color .12s}
  .scope-btn:hover{color:var(--text);background:var(--scope-hover)}
  .scope-btn.active{background:var(--accent);color:#fff;font-weight:500}
  .scope-btn:disabled{opacity:.45;cursor:not-allowed}
  .bar-sep{width:1px;height:14px;background:var(--line);margin:0 2px;flex:0 0 auto}
  .btn{padding:6px 12px;border-radius:6px;border:1px solid var(--line);background:var(--btn-bg);
       color:var(--text);font-size:12px;cursor:pointer;white-space:nowrap;display:inline-flex;
       align-items:center;gap:4px;transition:background .12s,border-color .12s}
  .btn:hover{background:var(--hover)}
  .btn-primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:500}
  .btn-primary:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
  .btn-chip{padding:3px 9px;border-radius:99px;font-size:12px;border:1px solid var(--line);
            background:var(--btn-bg);color:var(--sub);cursor:pointer}
  .btn-chip:hover{background:var(--hover);color:var(--text)}
  .btn-chip.active{background:var(--accent-soft);border-color:var(--accent);color:var(--accent);font-weight:500}
  .btn-toggle.active{background:var(--accent-active);border-color:var(--accent);color:var(--accent);font-weight:500}
  .date-sep{color:var(--sub)}
  .filter-stat{margin-left:auto;color:var(--sub);font-size:12px}
  .wrap{flex:1 1 auto;min-height:0;display:flex;overflow:hidden}
  aside{width:260px;flex:0 0 260px;min-height:0;background:var(--panel);border-right:1px solid var(--line);
        display:flex;flex-direction:column;overflow:hidden;padding:0}
  .aside-search{flex:0 0 auto;padding:8px 10px;border-bottom:1px solid var(--line);background:var(--panel)}
  #sessionQ{width:100%;padding:6px 9px;border:1px solid var(--line);border-radius:6px;font-size:12px;
            outline:none;background:var(--input-bg);color:var(--text)}
  #sessionQ:focus{border-color:var(--accent);background:var(--panel)}
  .aside-list{flex:1 1 auto;min-height:0;overflow:auto;padding:6px 0}
  aside .item{padding:9px 16px;cursor:pointer;border-left:3px solid transparent}
  aside .item:hover{background:var(--hover)}
  aside .item.active{background:var(--accent-active);border-left-color:var(--accent)}
  aside .item.no-hit{opacity:.55}
  aside .item .n{font-weight:500;font-size:13px;display:block;overflow:hidden;
                 text-overflow:ellipsis;white-space:nowrap}
  aside .item-sub{display:flex;align-items:center;justify-content:space-between;gap:6px;margin-top:2px}
  aside .item .c{color:var(--sub);font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  aside .item .hit-badge{font-size:10px;color:var(--accent);background:var(--accent-soft);border-radius:99px;
                         padding:0 6px;white-space:nowrap;flex:0 0 auto}
  aside .aside-empty{color:var(--sub);font-size:12px;text-align:center;padding:18px 12px}
  .main-pane{flex:1;min-width:0;min-height:0;position:relative;display:flex;flex-direction:column}
  main{flex:1;min-height:0;overflow:auto;padding:18px 22px 72px;position:relative}
  .scroll-bottom-btn{position:absolute;right:22px;bottom:20px;z-index:15;padding:7px 14px;
                     border-radius:99px;border:1px solid var(--line);background:var(--float-bg);
                     color:var(--text);font-size:12px;font-weight:500;cursor:pointer;
                     box-shadow:0 4px 14px var(--shadow);opacity:0;pointer-events:none;
                     transform:translateY(6px);transition:opacity .15s,transform .15s,background .12s,border-color .12s}
  .scroll-bottom-btn.show{opacity:1;pointer-events:auto;transform:translateY(0)}
  .scroll-bottom-btn:hover{background:var(--accent-active);border-color:var(--accent);color:var(--accent)}
  body.select-mode .scroll-bottom-btn{bottom:84px}
  .msg{display:flex;gap:8px;margin-bottom:14px;align-items:flex-start}
  .msg .chk-wrap{display:none;padding-top:24px;flex:0 0 22px}
  body.select-mode .msg .chk-wrap{display:block}
  .msg .chk{width:16px;height:16px;accent-color:var(--accent);cursor:pointer}
  .msg.selected .body,.msg.selected .sys-pill{box-shadow:0 0 0 2px var(--accent)}
  .msg .sel-quick{display:none;flex-direction:column;gap:4px;padding-top:20px;flex:0 0 auto;opacity:.78}
  body.select-mode .msg .sel-quick{display:flex}
  .msg:hover .sel-quick{opacity:1}
  .sel-qbtn{padding:2px 7px;font-size:11px;border-radius:4px;border:1px solid var(--line);
            background:var(--btn-bg);color:var(--sub);cursor:pointer;white-space:nowrap}
  .sel-qbtn:hover{border-color:var(--accent);color:var(--accent);background:var(--accent-active)}
  .msg.self{flex-direction:row-reverse}
  .msg-col{display:flex;flex-direction:column;align-items:flex-start;max-width:min(720px,78%);min-width:0}
  .msg.self .msg-col{align-items:flex-end}
  .msg-meta{display:flex;align-items:center;flex-wrap:wrap;gap:4px 8px;margin:0 2px 4px;
            font-size:12px;line-height:1.35;color:var(--sub);max-width:100%;min-width:0}
  .msg.self .msg-meta{justify-content:flex-end}
  .msg-who{font-weight:500;color:var(--who-text);white-space:normal;word-break:break-word;overflow:visible}
  .msg-time{font-size:11px;color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}
  .body{max-width:100%;background:var(--bubble);border:1px solid var(--line);
        border-radius:10px;padding:8px 12px;white-space:pre-wrap;word-break:break-word}
  .msg.self .body{background:var(--self);border-color:var(--self-border)}
  .msg.msg-system{justify-content:center;align-items:center;margin:10px 0}
  .msg.msg-system .chk-wrap,.msg.msg-system .sel-quick{padding-top:0}
  .sys-pill{max-width:min(680px,86%);background:var(--sys-bg);color:var(--sub);font-size:12px;
            line-height:1.45;padding:4px 12px;border-radius:999px;text-align:center;
            white-space:pre-wrap;word-break:break-word;display:inline-flex;flex-wrap:wrap;
            align-items:center;justify-content:center;gap:4px 8px}
  .sys-pill a{color:var(--link);word-break:break-all}
  .sys-time{font-size:11px;color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}
  .ctx-talker{font-size:11px;color:var(--sub);background:var(--chip-bg);border-radius:4px;padding:0 6px;
              overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:240px}
  .msg.self .ctx-talker{background:var(--self-chip-bg);color:var(--self-chip-text)}
  .ctx-locate-btn{flex:0 0 auto;border:1px solid var(--line);background:var(--btn-bg);color:var(--accent);
                  border-radius:4px;padding:0 7px;font-size:11px;line-height:1.5;cursor:pointer;white-space:nowrap}
  .ctx-locate-btn:hover{background:var(--accent-soft);border-color:var(--accent)}
  mark.hl{background:var(--mark-bg);color:var(--mark-text);border-radius:2px;padding:0 1px}
  @keyframes locatePulse{
    0%{box-shadow:0 0 0 3px rgba(46,168,119,.72);background:var(--pulse-bg)}
    55%{box-shadow:0 0 0 4px rgba(46,168,119,.38);background:var(--pulse-bg)}
    100%{box-shadow:0 0 0 0 rgba(46,168,119,0)}
  }
  .msg.locate-highlight .body,.msg.locate-highlight .sys-pill{animation:locatePulse 2.4s ease-out;border-color:var(--accent)}
  .body img,.body video{max-width:100%;max-height:420px;border-radius:8px;display:block;margin-top:6px}
  .body audio,.rec-item-body audio{max-width:100%;display:block;margin-top:6px}
  .body img{cursor:zoom-in}
  .body .chip{display:inline-block;font-size:11px;color:var(--sub);background:var(--chip-bg);
              border-radius:4px;padding:1px 6px;margin-right:6px;vertical-align:1px}
  .body a{color:var(--link);word-break:break-all}
  .media-warn{color:var(--warn);font-size:12px;margin-top:4px}
  .file-card{display:flex;align-items:center;gap:10px;padding:9px 12px;margin-top:6px;
             background:var(--card-bg);border:1px solid var(--card-border);border-radius:9px;
             text-decoration:none;color:var(--text);min-width:220px;max-width:440px;white-space:normal;
             transition:background .12s,border-color .12s}
  .file-card:first-child{margin-top:0}
  .msg.self .file-card{background:var(--self-card-bg);border-color:var(--self-dash)}
  .file-card:hover{background:var(--card-hover);border-color:var(--accent)}
  .body a.file-card,.rec-item-body a.file-card{color:var(--text);word-break:normal}
  .file-badge{flex:0 0 auto;min-width:44px;height:40px;padding:0 6px;border-radius:7px;
              display:inline-flex;align-items:center;justify-content:center;
              font-size:11px;font-weight:700;letter-spacing:.4px;white-space:nowrap}
  .file-badge.ext-pdf{background:var(--ext-pdf-bg);color:var(--ext-pdf-fg)}
  .file-badge.ext-xls{background:var(--ext-xls-bg);color:var(--ext-xls-fg)}
  .file-badge.ext-doc{background:var(--ext-doc-bg);color:var(--ext-doc-fg)}
  .file-badge.ext-ppt{background:var(--ext-ppt-bg);color:var(--ext-ppt-fg)}
  .file-badge.ext-zip{background:var(--ext-zip-bg);color:var(--ext-zip-fg)}
  .file-badge.ext-file{background:var(--ext-file-bg);color:var(--ext-file-fg)}
  .file-info{flex:1 1 auto;min-width:0;display:flex;flex-direction:column;gap:2px}
  .file-name{font-size:13px;font-weight:600;color:var(--text);word-break:break-all;line-height:1.35}
  .file-sub{font-size:11px;color:var(--sub);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .file-open-ico{flex:0 0 auto;font-size:14px;color:var(--sub)}
  .file-card:hover .file-open-ico{color:var(--accent)}
  .link-card{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;
             padding:9px 12px;margin-top:4px;background:var(--card-bg);border:1px solid var(--card-border);
             border-radius:9px;text-decoration:none;color:var(--text);min-width:220px;max-width:460px;
             white-space:normal;transition:background .12s,border-color .12s}
  .link-card:first-child{margin-top:0}
  .msg.self .link-card{background:var(--self-card-bg);border-color:var(--self-dash)}
  .link-card:hover{background:var(--card-hover);border-color:var(--accent)}
  .body a.link-card,.rec-item-body a.link-card{color:var(--text);word-break:normal}
  .link-info{flex:1 1 auto;min-width:0;display:flex;flex-direction:column;gap:3px}
  .link-title{font-size:13px;font-weight:600;color:var(--text);line-height:1.35;word-break:break-word}
  .link-desc{font-size:12px;color:var(--sub);line-height:1.4;word-break:break-word}
  .link-url{font-size:11px;color:var(--link);word-break:break-all;margin-top:1px}
  .link-host{font-size:11px;color:var(--muted);display:flex;align-items:center;gap:4px}
  .link-ico{flex:0 0 auto;font-size:14px;color:var(--sub);padding-top:1px}
  .link-card:hover .link-ico{color:var(--accent)}
  .day{text-align:center;color:var(--sub);font-size:12px;margin:18px 0 12px}
  .empty{color:var(--sub);text-align:center;margin-top:60px}
  .load-more{display:block;margin:0 auto 16px;padding:7px 16px;border:1px solid var(--line);
             background:var(--panel);border-radius:8px;cursor:pointer;font-size:13px;color:var(--text)}
  .load-more:hover{background:var(--hover)}
  .rec-card{background:var(--card-bg);border:1px solid var(--card-border);border-radius:8px;padding:10px 12px;
            cursor:pointer;min-width:240px;max-width:460px;white-space:normal;transition:background .12s,border-color .12s}
  .msg.self .rec-card{background:var(--self-card-bg);border-color:var(--self-dash)}
  .rec-card:hover{background:var(--card-hover);border-color:var(--accent)}
  .rec-title{font-weight:600;font-size:14px;color:var(--text);margin-bottom:4px;
             display:flex;align-items:center;justify-content:space-between;gap:8px}
  .rec-badge{font-size:11px;font-weight:500;color:var(--accent);background:var(--accent-soft);
             border-radius:4px;padding:1px 6px;white-space:nowrap}
  .rec-preview{font-size:12px;color:var(--sub);line-height:1.5;border-top:1px solid var(--card-sep);
               padding-top:6px;margin-top:4px}
  .rec-preview div{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .rec-foot{font-size:12px;color:var(--accent);margin-top:6px;display:flex;align-items:center;
            justify-content:space-between}
  .sel-bar{position:fixed;left:50%;bottom:36px;transform:translateX(-50%);background:var(--bar-dark-bg);
           color:var(--bar-dark-text);padding:8px 14px;border-radius:10px;display:none;align-items:center;gap:10px;
           box-shadow:0 10px 30px rgba(0,0,0,.28);z-index:30;font-size:13px;border:1px solid rgba(255,255,255,.12)}
  body.select-mode .sel-bar{display:flex}
  .sel-bar .btn{background:rgba(255,255,255,.12);border-color:rgba(255,255,255,.18);color:#fff}
  .sel-bar .btn:hover{background:rgba(255,255,255,.22)}
  .sel-bar .btn-primary{background:var(--accent);border-color:var(--accent)}
  .modal-mask{position:fixed;inset:0;background:var(--mask);display:none;align-items:center;
              justify-content:center;z-index:50;padding:20px}
  .modal-mask.open{display:flex}
  .modal{background:var(--panel);width:min(760px,96vw);max-height:86vh;border-radius:12px;
         display:flex;flex-direction:column;overflow:hidden;border:1px solid var(--line);
         box-shadow:0 18px 50px var(--modal-shadow)}
  .modal-sm{width:min(540px,94vw)}
  .modal-hd{padding:12px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:8px;
            background:var(--panel-sub)}
  .modal-back{border:1px solid var(--line);background:var(--btn-bg);border-radius:6px;padding:4px 10px;
              cursor:pointer;font-size:12px;color:var(--text)}
  .modal-back:hover{background:var(--hover)}
  .modal-title-wrap{flex:1;min-width:0}
  .modal-title{font-weight:600;font-size:15px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .modal-crumb{font-size:11px;color:var(--sub);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .modal-close{border:none;background:transparent;font-size:20px;line-height:1;cursor:pointer;
               color:var(--sub);padding:4px 8px;border-radius:6px}
  .modal-close:hover{background:var(--hover);color:var(--text)}
  .modal-bd{flex:1;overflow:auto;padding:14px 18px;background:var(--modal-bd)}
  .exp-box{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:12px}
  .exp-box label{display:flex;align-items:flex-start;gap:8px;margin:8px 0;cursor:pointer;font-size:13px}
  .exp-box .hint{font-size:11px;color:var(--sub);display:block;margin-top:2px}
  .exp-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
  .cmd-box{background:var(--code-bg);border:1px solid var(--line);border-radius:6px;padding:8px 10px;
           font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;word-break:break-all;
           color:var(--code-text);margin-top:6px}
  .rec-item{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:10px 12px;margin-bottom:10px}
  .rec-item-hd{display:flex;justify-content:space-between;align-items:baseline;gap:10px;
               font-size:12px;color:var(--sub);margin-bottom:4px}
  .rec-item-who{font-weight:600;color:var(--who-text);word-break:break-word}
  .rec-item-body{white-space:pre-wrap;word-break:break-word;font-size:14px}
  .rec-item-body img,.rec-item-body video{max-width:100%;max-height:420px;border-radius:8px;
                                          display:block;margin-top:6px}
  .rec-item-body img{cursor:zoom-in}
  .rec-item-body a{color:var(--link);word-break:break-all}
  .rec-quote{font-size:12px;color:var(--sub);background:var(--quote-bg);border-left:3px solid var(--quote-border);
             padding:4px 8px;border-radius:4px;margin-bottom:6px;white-space:pre-wrap}
  .lightbox{position:fixed;inset:0;background:rgba(0,0,0,.88);display:none;align-items:center;
            justify-content:center;z-index:80;user-select:none;overflow:hidden}
  .lightbox.open{display:flex}
  .lb-topbar{position:fixed;top:14px;left:18px;right:18px;z-index:85;display:flex;align-items:center;
             justify-content:space-between;gap:12px;pointer-events:none}
  .lb-counter{color:#f0f2f5;font-size:13px;font-weight:500;background:rgba(20,22,26,.72);
              padding:5px 12px;border-radius:99px;font-variant-numeric:tabular-nums;pointer-events:auto}
  .lb-tools{display:flex;align-items:center;gap:6px;background:rgba(20,22,26,.72);
            padding:4px 8px;border-radius:99px;pointer-events:auto;backdrop-filter:blur(6px)}
  .lb-zoom-label{color:#e6e8ec;font-size:12px;min-width:42px;text-align:center;font-variant-numeric:tabular-nums}
  .lb-btn{border:1px solid rgba(255,255,255,.22);background:rgba(255,255,255,.1);color:#fff;
          border-radius:99px;padding:4px 10px;font-size:12px;line-height:1.2;cursor:pointer;
          transition:background .12s,border-color .12s}
  .lb-btn:hover{background:rgba(255,255,255,.24);border-color:rgba(255,255,255,.45)}
  .lb-btn.lb-close{font-size:16px;padding:2px 10px;margin-left:2px}
  .lb-stage{width:100vw;height:100vh;display:flex;align-items:center;justify-content:center;
            padding:56px 68px 28px;cursor:zoom-out}
  .lightbox img{max-width:92vw;max-height:86vh;border-radius:8px;box-shadow:0 8px 32px rgba(0,0,0,.5);
                transform-origin:center center;transition:transform .08s ease-out;cursor:zoom-in;
                will-change:transform}
  .lightbox.dragging img{transition:none;cursor:grabbing}
  .lb-nav{position:fixed;top:50%;transform:translateY(-50%);z-index:84;width:44px;height:44px;
          border-radius:50%;border:1px solid rgba(255,255,255,.24);background:rgba(20,22,26,.62);
          color:#fff;font-size:28px;line-height:1;display:flex;align-items:center;justify-content:center;
          cursor:pointer;transition:background .12s,opacity .12s}
  .lb-nav:hover:not(:disabled){background:rgba(255,255,255,.24)}
  .lb-nav:disabled{opacity:.25;cursor:not-allowed}
  .lb-prev{left:16px}
  .lb-next{right:16px}
  .toast{position:fixed;top:18px;left:50%;transform:translateX(-50%);background:var(--bar-dark-bg);
         color:var(--bar-dark-text);padding:8px 16px;border-radius:8px;font-size:13px;z-index:100;
         display:none;box-shadow:0 8px 24px rgba(0,0,0,.28);border:1px solid rgba(255,255,255,.12)}
  .toast.show{display:block}
  footer{flex:0 0 auto;padding:6px 20px;border-top:1px solid var(--line);background:var(--panel);
         color:var(--sub);font-size:11px}
  @media (max-width:820px){
    aside{display:none}.msg-col{max-width:90%}.search-wrap{width:100%;margin-left:0}#q{flex:1;width:auto}
    .lb-stage{padding:54px 16px 20px}.lb-nav{width:36px;height:36px;font-size:22px}
  }
</style>
</head>
<body>
<header>
  <div class="bar">
    <h1>微信聊天归档</h1>
    <span class="meta" id="stat"></span>
    <div class="search-wrap">
      <div class="scope-switch" id="scopeSwitch" role="group" aria-label="检索范围">
        <button type="button" class="scope-btn active" id="scopeCurrentBtn" data-scope="current">当前会话</button>
        <button type="button" class="scope-btn" id="scopeAllBtn" data-scope="all">全部会话</button>
      </div>
      <input id="q" type="search" placeholder="搜索文字 / 链接 / 合并转发内容">
    </div>
    <button class="btn" id="themeToggleBtn" type="button" title="切换浅色 / 深色主题">☾ 深色</button>
    <button class="btn btn-toggle" id="toggleSelectBtn" title="勾选任意多条消息（支持 Shift 连选）">☑ 勾选模式</button>
    <button class="btn btn-primary" id="openExportBtn">⬇ 导出 Markdown</button>
  </div>
  <div class="bar-sub">
    <span style="color:var(--sub)">时间：</span>
    <input type="date" id="dateFrom" title="起始日期">
    <span class="date-sep">至</span>
    <input type="date" id="dateTo" title="结束日期">
    <button class="btn-chip active" data-range="all">全部</button>
    <button class="btn-chip" data-range="7">近7天</button>
    <button class="btn-chip" data-range="30">近30天</button>
    <button class="btn-chip" data-range="90">近90天</button>
    <button class="btn-chip" data-range="year">今年</button>
    <span class="bar-sep"></span>
    <span style="color:var(--sub)">类型：</span>
    <button class="btn-chip active" data-type="all">全部</button>
    <button class="btn-chip" data-type="media">图片视频</button>
    <button class="btn-chip" data-type="file">文件</button>
    <button class="btn-chip" data-type="link">链接卡片</button>
    <button class="btn-chip" data-type="record">合并转发</button>
    <button class="btn-chip" data-type="voice">语音</button>
    <span class="filter-stat" id="filterStat"></span>
  </div>
</header>
<div class="wrap">
  <aside id="sidebar">
    <div class="aside-search">
      <input id="sessionQ" type="search" placeholder="搜索会话 / 备注 / ID">
    </div>
    <div class="aside-list" id="sessions"></div>
  </aside>
  <div class="main-pane">
    <main id="stream"></main>
    <button type="button" class="scroll-bottom-btn" id="scrollBottomBtn" title="回到底部最新消息">↓ 回到底部</button>
  </div>
</div>
<footer id="foot"></footer>

<div class="sel-bar" id="selBar">
  <span id="selCount">已选 0 条（提示：Shift+点击可连选一段）</span>
  <button class="btn" id="selAllBtn">全选当前筛选</button>
  <button class="btn" id="selClearBtn">清空</button>
  <button class="btn btn-primary" id="selExportBtn">⬇ 导出所选 MD</button>
</div>

<div class="modal-mask" id="recModal">
  <div class="modal" role="dialog" aria-modal="true">
    <div class="modal-hd">
      <button class="modal-back" id="recBack" style="display:none">‹ 返回上一层</button>
      <div class="modal-title-wrap">
        <div class="modal-title" id="recTitle"></div>
        <div class="modal-crumb" id="recCrumb"></div>
      </div>
      <button class="btn" id="recCopyMdBtn" title="复制本组（含嵌套）为 Markdown">📋 复制 MD</button>
      <button class="btn btn-primary" id="recDownMdBtn" title="下载本组（含嵌套）为 Markdown">⬇ 导出 MD</button>
      <button class="modal-close" id="recClose" title="关闭 (Esc)">×</button>
    </div>
    <div class="modal-bd" id="recBody"></div>
  </div>
</div>

<div class="modal-mask" id="expModal">
  <div class="modal modal-sm" role="dialog" aria-modal="true">
    <div class="modal-hd">
      <div class="modal-title-wrap">
        <div class="modal-title">导出会话为 Markdown（含图片与媒体）</div>
        <div class="modal-crumb" id="expSummary"></div>
      </div>
      <button class="modal-close" id="expClose" title="关闭 (Esc)">×</button>
    </div>
    <div class="modal-bd">
      <div class="exp-box">
        <div style="font-weight:600;margin-bottom:4px">图片与媒体路径格式</div>
        <label>
          <input type="radio" name="pathMode" value="abs" checked>
          <span><strong>本机绝对路径（推荐）</strong>
            <span class="hint">下载的 .md 放在桌面、Downloads、Obsidian、Typora 等任意位置打开都能直接显示图片</span>
          </span>
        </label>
        <label>
          <input type="radio" name="pathMode" value="rel">
          <span><strong>相对路径（<code>media/...</code>）</strong>
            <span class="hint">适合把 .md 放回当前归档目录（与 <code>media/</code> 同级）一起保存</span>
          </span>
        </label>
        <div class="exp-actions">
          <button class="btn btn-primary" id="expDownloadBtn">⬇ 下载 .md 文件</button>
          <button class="btn" id="expCopyBtn">📋 复制全部 Markdown</button>
        </div>
      </div>
      <div class="exp-box" id="cliBundleBox">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <strong style="font-size:12px">想打包成独立文件夹（含本段精简 media/ 发给别人）？</strong>
          <button class="btn" id="expCopyCmdBtn" style="padding:3px 8px">复制命令</button>
        </div>
        <div class="cmd-box" id="expCliCmd"></div>
      </div>
    </div>
  </div>
</div>

<div class="lightbox" id="lightbox" role="dialog" aria-modal="true" aria-label="图片预览">
  <div class="lb-topbar" id="lbTopbar">
    <span class="lb-counter" id="lbCounter"></span>
    <div class="lb-tools">
      <button type="button" class="lb-btn" id="lbZoomOutBtn" title="缩小 (-)">－</button>
      <span class="lb-zoom-label" id="lbZoomLabel">100%</span>
      <button type="button" class="lb-btn" id="lbZoomInBtn" title="放大 (+)">＋</button>
      <button type="button" class="lb-btn" id="lbZoomOneBtn" title="原始比例 1:1">1:1</button>
      <button type="button" class="lb-btn" id="lbZoomResetBtn" title="重置适应窗口 (0)">重置</button>
      <button type="button" class="lb-btn lb-close" id="lbCloseBtn" title="关闭 (Esc)">×</button>
    </div>
  </div>
  <button type="button" class="lb-nav lb-prev" id="lbPrevBtn" title="上一张 (←)">‹</button>
  <div class="lb-stage" id="lbStage"><img id="lightboxImg" alt="预览" draggable="false"></div>
  <button type="button" class="lb-nav lb-next" id="lbNextBtn" title="下一张 (→)">›</button>
</div>
<div class="toast" id="toast"></div>

<script id="payload" type="application/json">__DATA__</script>
<script>
function unpackPayload(raw){
  if (!raw || typeof raw !== 'object'){
    return {platform:'wechat', wxid:'', corp_name:'', base_dir:'', generated:'', sessions:[], messages:[]};
  }
  if (raw.v === 1 && Array.isArray(raw.m)){
    const rawSessions = Array.isArray(raw.s) ? raw.s : [];
    const sessions = rawSessions.map(s => {
      if (Array.isArray(s)){
        return {
          talker: s[0] != null ? s[0] : '',
          name: s[1] != null ? s[1] : '',
          msg_count: s[2] != null ? s[2] : 0,
          first_ts: s[3] != null ? s[3] : 0,
          last_ts: s[4] != null ? s[4] : 0,
        };
      }
      return s;
    });
    const extraPairs = Array.isArray(raw.x) ? raw.x : [];
    const talkerPairs = sessions.map(s => (s && typeof s === 'object') ? [s.talker, s.name] : ['', '']);
    for (let i = 0; i < extraPairs.length; i++){
      const ep = extraPairs[i];
      talkerPairs.push(Array.isArray(ep) ? [ep[0], ep[1]] : ['', '']);
    }
    const messages = raw.m.map(r => {
      if (!Array.isArray(r)) return r;
      const ti = typeof r[1] === 'number' ? r[1] : -1;
      const tp = (ti >= 0 && ti < talkerPairs.length) ? talkerPairs[ti] : ['', ''];
      const msg = {
        uid: r[0] != null ? r[0] : '',
        talker: tp[0] != null ? tp[0] : '',
        talker_name: tp[1] != null ? tp[1] : '',
        sender_name: r[2] != null ? r[2] : '',
        is_self: r[3] ? 1 : 0,
        ts: r[4] != null ? r[4] : 0,
        kind: r[5] != null ? r[5] : '',
        text: r[6] != null ? r[6] : '',
        time: r[7] != null ? r[7] : '',
        url: r[8] != null ? r[8] : '',
        media_path: r[9] != null ? r[9] : '',
        quoted: r[10] != null ? r[10] : '',
        media_kind: r[11] != null ? r[11] : '',
        media_status: r[12] != null ? r[12] : '',
        media_name: r[13] != null ? r[13] : '',
        media_size: r[14] != null ? r[14] : 0,
      };
      if (r[15] && typeof r[15] === 'object') msg.record = r[15];
      return msg;
    });
    return {
      platform: raw.p || 'wechat',
      wxid: raw.w || '',
      corp_name: raw.c || '',
      base_dir: raw.b || '',
      generated: raw.g || '',
      sessions,
      messages,
    };
  }
  return raw;
}

const DATA = unpackPayload(JSON.parse(document.getElementById('payload').textContent));
const PAGE_SIZE = 400;
const MAX_RECORD_DEPTH = 16;
let cur = null, kw = '', sessionKw = '', dateFrom = '', dateTo = '', activeRange = 'all';
let searchScope = 'current';
let typeFilter = 'all';
let highlightUid = '';
let highlightTimer = null;
let searchTimer = null;
let visibleCount = PAGE_SIZE;
let selectMode = false;
let selectedUids = new Set();
let lastClickedUid = null;
let lastFilteredRows = [];
let recordRegistry = new Map();
let recordSeq = 0;
let recordStack = [];
let exportTargetRows = [];
const recordSearchCache = new WeakMap();
let indexedMessagesRef = null;
let messagesByTalker = new Map();
let indexedSessionsRef = null;
let sessionByTalker = new Map();

function ensureTalkerIndex(){
  const msgs = Array.isArray(DATA.messages) ? DATA.messages : [];
  if (indexedMessagesRef !== msgs){
    const next = new Map();
    for (let i = 0; i < msgs.length; i++){
      const m = msgs[i];
      if (!m || typeof m !== 'object') continue;
      const tk = m.talker;
      let bucket = next.get(tk);
      if (!bucket){
        bucket = [];
        next.set(tk, bucket);
      }
      bucket.push(m);
    }
    messagesByTalker = next;
    indexedMessagesRef = msgs;
  }
  const sessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
  if (indexedSessionsRef !== sessions){
    const sMap = new Map();
    for (let i = 0; i < sessions.length; i++){
      const s = sessions[i];
      if (!s || typeof s !== 'object') continue;
      const tk = s.talker;
      if (tk != null && !sMap.has(tk)) sMap.set(tk, s);
    }
    sessionByTalker = sMap;
    indexedSessionsRef = sessions;
  }
}

function getTalkerRows(talker){
  ensureTalkerIndex();
  return messagesByTalker.get(talker) || [];
}

function getTalkerDisplayName(m){
  ensureTalkerIndex();
  if (!m || typeof m !== 'object') return '';
  const s = sessionByTalker.get(m.talker);
  const sName = s ? asText(s.name) : '';
  return sName || asText(m.talker_name) || asText(m.talker);
}

function detectEmbeddedInHub(){
  if (typeof window === 'undefined' || !window) return false;
  try {
    if (window.self === window.top) return false;
  } catch (_e) {
    return false;
  }
  try {
    if (window.name === 'wxarchive-hub-frame') return true;
  } catch (_e) {}
  try {
    const loc = window.location || (typeof location !== 'undefined' ? location : null);
    if (loc && typeof loc.hash === 'string' && /(?:^#|&)hub=1(?:&|$)/.test(loc.hash)){
      return true;
    }
  } catch (_e) {}
  try {
    if (window.frameElement && window.frameElement.getAttribute){
      if (window.frameElement.getAttribute('data-hub-frame') === '1'
          || (window.frameElement.classList && window.frameElement.classList.contains('hub-frame'))){
        return true;
      }
    }
    if (window.parent && window.parent.document && typeof window.parent.document.querySelector === 'function'){
      return Boolean(window.parent.document.querySelector('[data-hub-shell="1"], #hubStage'));
    }
  } catch (_e) {
    return false;
  }
  return false;
}

function asText(v){ return v == null ? '' : String(v); }
function stripCtrl(s){ return asText(s).replace(/[\x00-\x1f\x7f]/g, ''); }
function esc(s){
  return (s == null ? '' : String(s)).replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}
function escapeRegExp(s){
  return asText(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
function highlightEscaped(raw, term){
  const text = asText(raw);
  const needle = asText(term).trim();
  if (!needle) return esc(text);
  const re = new RegExp(escapeRegExp(needle), 'gi');
  let out = '', last = 0, m;
  while ((m = re.exec(text)) !== null){
    if (m.index > last) out += esc(text.slice(last, m.index));
    out += '<mark class="hl">' + esc(m[0]) + '</mark>';
    last = m.index + m[0].length;
    if (m[0].length === 0) re.lastIndex++;
  }
  if (last < text.length) out += esc(text.slice(last));
  return out;
}
function normalizeTsSec(ts){
  if (ts == null || typeof ts === 'boolean' || ts === '') return 0;
  let n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return 0;
  n = Math.floor(n);
  if (n > 1e14) n = Math.floor(n / 1e6);
  else if (n > 1e11) n = Math.floor(n / 1e3);
  if (n <= 0 || n > 4102444800) return 0;
  return n;
}
function formatSessionDate(ts){
  const sec = normalizeTsSec(ts);
  if (!sec) return '';
  const dt = new Date(sec * 1000);
  if (Number.isNaN(dt.getTime())) return '';
  return localDateStr(dt);
}

function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = asText(msg);
  el.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(()=>el.classList.remove('show'), 2200);
}

function safeHttpUrl(u){
  if (typeof u !== 'string') return '';
  const s = u.trim();
  if (!s) return '';
  if (/[\x00-\x20\x7f\s<>"'`\\]/.test(s)) return '';
  if (!/^https?:\/\/[^/]/i.test(s)) return '';
  try {
    const parsed = new URL(s);
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) return '';
    if (parsed.port === '0') return '';
    return s;
  } catch (e) {
    return '';
  }
}

function normalizeSafeMediaPath(p){
  if (typeof p !== 'string' || !p) return '';
  if (/[\x00-\x1f\x7f\\]/.test(p)) return '';
  if (p.startsWith('/')) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(p)) return '';
  const segs = p.split('/');
  if (segs.length < 2 || segs[0] !== 'media') return '';
  for (const seg of segs){
    if (!seg || seg === '.' || seg === '..') return '';
  }
  return segs.join('/');
}

function safeMediaHref(p){
  const norm = normalizeSafeMediaPath(p);
  if (!norm) return '';
  return norm.split('/').map(seg => encodeURIComponent(seg)).join('/');
}

function shQuote(s){ return "'" + asText(s).replace(/'/g, "'\\''") + "'"; }

function localDateStr(dt){
  return dt.getFullYear() + '-' + String(dt.getMonth() + 1).padStart(2, '0') + '-' + String(dt.getDate()).padStart(2, '0');
}

const THEME_STORAGE_KEY = 'wxarchive-theme';
const LB_MIN_SCALE = 0.25;
const LB_MAX_SCALE = 6;
let themePreference = 'system';
let lbQueue = [];
let lbIndex = -1;
let lbScale = 1;
let lbTx = 0;
let lbTy = 0;
let lbDragging = false;
let lbDragStartX = 0;
let lbDragStartY = 0;
let lbOriginTx = 0;
let lbOriginTy = 0;
let lbSuppressClick = false;
let lbSuppressTimer = null;

function readStoredTheme(){
  try {
    if (typeof localStorage === 'undefined' || !localStorage || typeof localStorage.getItem !== 'function'){
      return 'system';
    }
    const v = localStorage.getItem(THEME_STORAGE_KEY);
    return (v === 'light' || v === 'dark' || v === 'system') ? v : 'system';
  } catch (_e) {
    return 'system';
  }
}

function writeStoredTheme(mode){
  try {
    if (typeof localStorage === 'undefined' || !localStorage || typeof localStorage.setItem !== 'function'){
      return false;
    }
    localStorage.setItem(THEME_STORAGE_KEY, mode);
    return true;
  } catch (_e) {
    return false;
  }
}

function systemPrefersDark(){
  try {
    if (typeof window !== 'undefined' && window && typeof window.matchMedia === 'function'){
      const mql = window.matchMedia('(prefers-color-scheme: dark)');
      return Boolean(mql && mql.matches);
    }
  } catch (_e) {}
  return false;
}

function resolveTheme(pref){
  if (pref === 'dark' || pref === 'light') return pref;
  return systemPrefersDark() ? 'dark' : 'light';
}

function updateThemeButton(resolved){
  const btn = document.getElementById('themeToggleBtn');
  if (!btn) return;
  const isDark = resolved === 'dark';
  btn.textContent = isDark ? '☀ 浅色' : '☾ 深色';
  btn.title = isDark ? '当前深色主题，点击切换为浅色' : '当前浅色主题，点击切换为深色';
}

function applyTheme(pref, persist){
  const nextPref = (pref === 'light' || pref === 'dark' || pref === 'system') ? pref : 'system';
  themePreference = nextPref;
  const resolved = resolveTheme(nextPref);
  const root = document.documentElement;
  if (root){
    if (nextPref === 'system'){
      if (typeof root.removeAttribute === 'function') root.removeAttribute('data-theme');
      else if (root.dataset) delete root.dataset.theme;
    } else {
      if (typeof root.setAttribute === 'function') root.setAttribute('data-theme', nextPref);
      else if (root.dataset) root.dataset.theme = nextPref;
    }
  }
  updateThemeButton(resolved);
  if (persist) writeStoredTheme(nextPref);
  return resolved;
}

function toggleTheme(){
  const curResolved = resolveTheme(themePreference);
  const nextPref = curResolved === 'dark' ? 'light' : 'dark';
  return applyTheme(nextPref, true);
}

function clampLightboxScale(next){
  const n = Number(next);
  if (!Number.isFinite(n) || n <= 0) return 1;
  return Math.min(LB_MAX_SCALE, Math.max(LB_MIN_SCALE, Math.round(n * 100) / 100));
}

function applyLightboxTransform(){
  const img = document.getElementById('lightboxImg');
  if (img && img.style){
    img.style.transform = 'translate(' + lbTx + 'px, ' + lbTy + 'px) scale(' + lbScale + ')';
    img.style.cursor = lbScale > 1 ? (lbDragging ? 'grabbing' : 'grab') : 'zoom-in';
  }
  const lbl = document.getElementById('lbZoomLabel');
  if (lbl) lbl.textContent = Math.round(lbScale * 100) + '%';
}

function resetLightboxTransform(){
  lbScale = 1;
  lbTx = 0;
  lbTy = 0;
  lbDragging = false;
  const lb = document.getElementById('lightbox');
  if (lb && lb.classList && typeof lb.classList.remove === 'function') lb.classList.remove('dragging');
  applyLightboxTransform();
}

function setLightboxZoom(nextScale){
  lbScale = clampLightboxScale(nextScale);
  if (lbScale <= 1){
    lbTx = 0;
    lbTy = 0;
  }
  applyLightboxTransform();
  return lbScale;
}

function setLightboxActualSize(){
  const img = document.getElementById('lightboxImg');
  if (img && img.naturalWidth > 0 && img.clientWidth > 0){
    const ratio = img.naturalWidth / img.clientWidth;
    lbTx = 0;
    lbTy = 0;
    return setLightboxZoom(ratio > 0 ? ratio : 1);
  }
  lbTx = 0;
  lbTy = 0;
  return setLightboxZoom(1);
}

function updateLightboxUi(){
  const counter = document.getElementById('lbCounter');
  const prevBtn = document.getElementById('lbPrevBtn');
  const nextBtn = document.getElementById('lbNextBtn');
  const total = lbQueue.length;
  if (counter){
    counter.textContent = (total > 0 && lbIndex >= 0) ? ((lbIndex + 1) + ' / ' + total) : '';
  }
  if (prevBtn) prevBtn.disabled = (total <= 1 || lbIndex <= 0);
  if (nextBtn) nextBtn.disabled = (total <= 1 || lbIndex < 0 || lbIndex >= total - 1);
}

function isSafeZoomHref(z){
  if (typeof z !== 'string' || !z) return false;
  let decoded = z;
  try {
    decoded = z.split('/').map(seg => decodeURIComponent(seg)).join('/');
  } catch (_e) {
    return false;
  }
  return Boolean(normalizeSafeMediaPath(decoded));
}

function collectLightboxQueue(zoomImg){
  if (!zoomImg) return { queue: [], index: -1 };
  const directZoom = (zoomImg.dataset && typeof zoomImg.dataset.zoom === 'string') ? zoomImg.dataset.zoom : '';
  let container = null;
  if (typeof zoomImg.closest === 'function'){
    container = zoomImg.closest('#recBody') || zoomImg.closest('#stream');
  }
  if (!container){
    container = document.getElementById('stream');
  }
  const nodes = (container && typeof container.querySelectorAll === 'function')
    ? container.querySelectorAll('img[data-zoom]')
    : [];
  const queue = [];
  let index = -1;
  for (let i = 0; i < nodes.length; i++){
    const node = nodes[i];
    const z = (node && node.dataset && typeof node.dataset.zoom === 'string') ? node.dataset.zoom : '';
    if (!isSafeZoomHref(z)) continue;
    if (node === zoomImg) index = queue.length;
    queue.push(z);
  }
  if (queue.length && index < 0 && directZoom){
    index = queue.indexOf(directZoom);
  }
  if (!queue.length && isSafeZoomHref(directZoom)){
    queue.push(directZoom);
    index = 0;
  }
  return { queue, index };
}

function openLightbox(zoomImg){
  const { queue, index } = collectLightboxQueue(zoomImg);
  if (!queue.length || index < 0) return false;
  const lb = document.getElementById('lightbox');
  const img = document.getElementById('lightboxImg');
  lbQueue = queue;
  lbIndex = index;
  if (img) img.src = lbQueue[lbIndex];
  resetLightboxTransform();
  updateLightboxUi();
  if (lb && lb.classList && typeof lb.classList.add === 'function') lb.classList.add('open');
  return true;
}

function stepLightbox(delta){
  if (!lbQueue.length || lbIndex < 0) return false;
  const next = lbIndex + (delta < 0 ? -1 : 1);
  if (next < 0 || next >= lbQueue.length) return false;
  lbIndex = next;
  const img = document.getElementById('lightboxImg');
  if (img) img.src = lbQueue[lbIndex];
  resetLightboxTransform();
  updateLightboxUi();
  return true;
}

function closeLightbox(){
  const lb = document.getElementById('lightbox');
  const img = document.getElementById('lightboxImg');
  if (lb && lb.classList && typeof lb.classList.remove === 'function'){
    lb.classList.remove('open');
    lb.classList.remove('dragging');
  }
  if (img){
    if (typeof img.removeAttribute === 'function') img.removeAttribute('src');
    else img.src = '';
  }
  lbQueue = [];
  lbIndex = -1;
  lbSuppressClick = false;
  clearTimeout(lbSuppressTimer);
  lbSuppressTimer = null;
  resetLightboxTransform();
  updateLightboxUi();
}

function formatBytes(bytes){
  if (bytes == null || typeof bytes === 'boolean' || bytes === '') return '';
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n < 1024) return Math.floor(n) + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = n / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1){
    val /= 1024;
    idx++;
  }
  const s = val >= 100 ? String(Math.round(val)) : val.toFixed(1).replace(/\.0$/, '');
  return s + ' ' + units[idx];
}

function getFileExtBadge(filename){
  const name = stripCtrl(filename).trim();
  const dot = name.lastIndexOf('.');
  let ext = '';
  if (dot > 0 && dot < name.length - 1){
    const rawExt = name.slice(dot + 1);
    if (/^[A-Za-z0-9]{1,5}$/.test(rawExt)) ext = rawExt.toUpperCase();
  }
  const label = ext || 'FILE';
  let cls = 'ext-file';
  if (ext === 'PDF') cls = 'ext-pdf';
  else if (['XLS', 'XLSX', 'CSV', 'NUMBERS', 'ODS'].includes(ext)) cls = 'ext-xls';
  else if (['DOC', 'DOCX', 'RTF', 'PAGES', 'ODT', 'TXT', 'MD'].includes(ext)) cls = 'ext-doc';
  else if (['PPT', 'PPTX', 'KEY', 'ODP'].includes(ext)) cls = 'ext-ppt';
  else if (['ZIP', 'RAR', '7Z', 'TAR', 'GZ', 'BZ2', 'XZ', 'DMG'].includes(ext)) cls = 'ext-zip';
  return { label, cls };
}

function renderFileCard(rawNorm, href, meta){
  const fallbackName = rawNorm.split('/').pop() || '未命名文件';
  const customName = (meta && meta.name != null) ? stripCtrl(meta.name).trim() : '';
  const displayName = customName || fallbackName;
  let badge = getFileExtBadge(displayName);
  if (badge.label === 'FILE' && fallbackName !== displayName){
    badge = getFileExtBadge(fallbackName);
  }
  const sizeText = (meta && meta.size != null) ? formatBytes(meta.size) : '';
  const subParts = [];
  if (sizeText) subParts.push(sizeText);
  subParts.push(badge.label === 'FILE' ? '文件附件' : (badge.label + ' 文件'));
  return '<a class="file-card" href="'+esc(href)+'" target="_blank" rel="noreferrer" title="'+esc(displayName)+'">'
       + '<span class="file-badge '+badge.cls+'">'+esc(badge.label)+'</span>'
       + '<span class="file-info">'
       +   '<span class="file-name">'+highlightEscaped(displayName, kw)+'</span>'
       +   '<span class="file-sub">'+esc(subParts.join(' · '))+'</span>'
       + '</span>'
       + '<span class="file-open-ico" aria-hidden="true">↗</span>'
       + '</a>';
}

function extractUrlHost(safeU){
  try {
    return new URL(safeU).hostname || '';
  } catch (_e) {
    return '';
  }
}

function renderLinkCard(kind, textStr, safeU, term){
  const rawLines = asText(textStr).split(/\r\n|\r|\n/).map(ln => ln.trim()).filter(Boolean);
  let title = '';
  const descLines = [];
  for (let i = 0; i < rawLines.length; i++){
    let ln = rawLines[i];
    if (i === 0){
      ln = ln.replace(/^\[(?:链接|卡片)\]\s*/, '').trim();
    }
    if (!ln || ln === safeU) continue;
    if (!title) title = ln;
    else descLines.push(ln);
  }
  const host = extractUrlHost(safeU);
  if (!title) title = host || safeU;
  const label = kind === 'app' ? '卡片' : '链接';
  const desc = descLines.join(' ');
  return '<a class="link-card" href="'+esc(safeU)+'" target="_blank" rel="noreferrer">'
       + '<span class="link-info">'
       +   '<span class="link-title">'+highlightEscaped(title, term)+'</span>'
       +   (desc ? '<span class="link-desc">'+highlightEscaped(desc, term)+'</span>' : '')
       +   '<span class="link-host"><span class="chip" style="margin:0">'+label+'</span>'
       +     (host ? '<span>'+esc(host)+'</span>' : '')
       +   '</span>'
       +   '<span class="link-url">'+highlightEscaped(safeU, term)+'</span>'
       + '</span>'
       + '<span class="link-ico" aria-hidden="true">↗</span>'
       + '</a>';
}

function isRedundantFilePlaceholder(textStr, rawNorm, customName){
  const t = asText(textStr).trim();
  if (!t) return true;
  if (t === '[文件]') return true;
  const tail = rawNorm.split('/').pop() || '';
  if (tail && t === '[文件] ' + tail) return true;
  if (customName && t === '[文件] ' + customName) return true;
  return false;
}

function linkify(text, term){
  const raw = asText(text);
  const needle = term != null ? asText(term).trim() : '';
  const re = /https?:\/\/[^\x00-\x20\x7f\s\u4e00-\u9fff\u3000-\u303f\uff00-\uffef\u2014\u2018-\u201d\u2026<>"'`\\]+/gi;
  let out = '', last = 0, m;
  while ((m = re.exec(raw)) !== null){
    if (m.index > last) out += highlightEscaped(raw.slice(last, m.index), needle);
    const url = m[0];
    const trimmed = url.replace(/[).,;!?\]"']+$/, '');
    const tail = url.slice(trimmed.length);
    const validU = trimmed ? safeHttpUrl(trimmed) : '';
    if (validU){
      const safeU = esc(validU);
      out += '<a href="'+safeU+'" target="_blank" rel="noreferrer">'+highlightEscaped(validU, needle)+'</a>' + highlightEscaped(tail, needle);
    } else {
      out += highlightEscaped(url, needle);
    }
    last = re.lastIndex;
  }
  if (last < raw.length) out += highlightEscaped(raw.slice(last), needle);
  return out;
}

function registerRecord(rec){
  const id = 'rec_' + (++recordSeq);
  recordRegistry.set(id, rec);
  return id;
}

function countNested(rec, depth, seen){
  const d = depth || 0;
  const s = seen || new Set();
  if (d >= MAX_RECORD_DEPTH || !rec || typeof rec !== 'object' || !Array.isArray(rec.items) || s.has(rec)) return 0;
  s.add(rec);
  let n = 0;
  try {
    for (const it of rec.items){
      if (it && typeof it === 'object' && it.kind === 'record' && it.record && typeof it.record === 'object'){
        n += 1 + countNested(it.record, d + 1, s);
      }
    }
  } finally {
    s.delete(rec);
  }
  return n;
}

function countRecordMedia(rec, depth, seen){
  const d = depth || 0;
  const s = seen || new Set();
  if (d >= MAX_RECORD_DEPTH || !rec || typeof rec !== 'object' || !Array.isArray(rec.items) || s.has(rec)) return 0;
  s.add(rec);
  let n = 0;
  try {
    for (const it of rec.items){
      if (!it || typeof it !== 'object') continue;
      if (normalizeSafeMediaPath(it.media_path)) n++;
      if (it.kind === 'record' && it.record && typeof it.record === 'object'){
        n += countRecordMedia(it.record, d + 1, s);
      }
    }
  } finally {
    s.delete(rec);
  }
  return n;
}

function collectRecordSearchText(rec, depth, seen, out){
  const d = depth || 0;
  const s = seen || new Set();
  const buf = out || [];
  if (d >= MAX_RECORD_DEPTH || !rec || typeof rec !== 'object' || s.has(rec)) return buf;
  s.add(rec);
  try {
    if (rec.title != null) buf.push(String(rec.title));
    if (Array.isArray(rec.items)){
      for (const it of rec.items){
        if (!it || typeof it !== 'object') continue;
        if (it.text != null) buf.push(String(it.text));
        if (it.quoted != null) buf.push(String(it.quoted));
        if (it.title != null) buf.push(String(it.title));
        if (it.url != null) buf.push(String(it.url));
        if (it.kind === 'record' && it.record && typeof it.record === 'object'){
          collectRecordSearchText(it.record, d + 1, s, buf);
        }
      }
    }
  } finally {
    s.delete(rec);
  }
  return buf;
}

function getRecordSearchText(rec){
  if (!rec || typeof rec !== 'object') return '';
  let cached = recordSearchCache.get(rec);
  if (cached === undefined){
    cached = collectRecordSearchText(rec, 0, new Set(), []).join('\n').toLowerCase();
    recordSearchCache.set(rec, cached);
  }
  return cached;
}

function renderMedia(p, meta){
  const rawNorm = normalizeSafeMediaPath(p);
  if (!rawNorm) return '';
  const href = safeMediaHref(rawNorm);
  if (!href) return '';
  if (/\.(mp4|mov|m4v|webm)$/i.test(rawNorm)) return '<video src="'+esc(href)+'" controls preload="metadata"></video>';
  if (/\.(mp3|m4a|wav|ogg|aac|flac)$/i.test(rawNorm)) return '<audio src="'+esc(href)+'" controls preload="metadata"></audio>';
  if (/\.(png|jpe?g|gif|webp|avif|bmp|svg)$/i.test(rawNorm)) return '<img src="'+esc(href)+'" loading="lazy" alt="图片" data-zoom="'+esc(href)+'">';
  return renderFileCard(rawNorm, href, meta);
}

function renderRecordCard(rec){
  if (!rec || typeof rec !== 'object') return '';
  const id = registerRecord(rec);
  const items = Array.isArray(rec.items) ? rec.items : [];
  const nested = countNested(rec);
  const preview = items.slice(0, 4).map(it => {
    if (!it || typeof it !== 'object') return '';
    const sender = asText(it.sender);
    const who = sender ? sender + '：' : '';
    const subRec = (it.kind === 'record' && it.record && typeof it.record === 'object') ? it.record : null;
    const subItems = subRec && Array.isArray(subRec.items) ? subRec.items : [];
    const line = subRec
      ? '[聊天记录] ' + (asText(subRec.title) || asText(it.title) || '聊天记录') + '（' + subItems.length + ' 条）'
      : asText(it.text).replace(/\s+/g, ' ');
    return '<div>' + highlightEscaped(who + line, kw) + '</div>';
  }).join('');
  const badge = '共 ' + items.length + ' 条' + (nested ? ' · 含 ' + nested + ' 组嵌套' : '');
  return '<div class="rec-card" data-rec-id="'+id+'">'
       + '<div class="rec-title"><span>'+highlightEscaped(asText(rec.title) || '聊天记录', kw)+'</span><span class="rec-badge">'+badge+'</span></div>'
       + (preview ? '<div class="rec-preview">'+preview+'</div>' : '')
       + '<div class="rec-foot"><span>点击查看完整聊天记录</span><span>›</span></div>'
       + '</div>';
}

function isInlineMediaPath(rawNorm){
  return /\.(mp4|mov|m4v|webm|mp3|m4a|wav|ogg|aac|flac|png|jpe?g|gif|webp|avif|bmp|svg)$/i.test(rawNorm);
}

function renderBody(m){
  if (!m || typeof m !== 'object') return '';
  if (m.kind === 'record' && m.record && typeof m.record === 'object' && Array.isArray(m.record.items) && m.record.items.length){
    return renderRecordCard(m.record);
  }
  const chips = {image:'图片', video:'视频', file:'文件', voice:'语音', link:'链接',
                 app:'卡片', quote:'引用', system:'系统', emoji:'表情', location:'位置',
                 record:'聊天记录'};
  let out = '';
  const quotedStr = asText(m.quoted);
  if (quotedStr){
    out += '<div class="rec-quote">引用：'+highlightEscaped(quotedStr, kw)+'</div>';
  }
  const textStr = asText(m.text);
  const safeU = safeHttpUrl(m.url);
  const rawMediaNorm = m.media_path ? normalizeSafeMediaPath(m.media_path) : '';
  const isFileCard = Boolean(rawMediaNorm && !isInlineMediaPath(rawMediaNorm));
  const customFileName = stripCtrl(m.media_name).trim();

  if ((m.kind === 'link' || m.kind === 'app') && safeU && !rawMediaNorm){
    out += renderLinkCard(m.kind, textStr, safeU, kw);
    return out;
  }
  if (isFileCard && isRedundantFilePlaceholder(textStr, rawMediaNorm, customFileName)){
    out += renderMedia(m.media_path, { name: customFileName, size: m.media_size });
    if (safeU && !textStr.includes(safeU)){
      out += '<div><a href="'+esc(safeU)+'" target="_blank" rel="noreferrer">'+highlightEscaped(safeU, kw)+'</a></div>';
    }
    return out;
  }
  if (Object.prototype.hasOwnProperty.call(chips, m.kind)) out += '<span class="chip">'+chips[m.kind]+'</span>';
  out += linkify(textStr, kw);
  if (safeU && !textStr.includes(safeU)){
    out += '<div><a href="'+esc(safeU)+'" target="_blank" rel="noreferrer">'+highlightEscaped(safeU, kw)+'</a></div>';
  }
  if (m.media_path){
    out += renderMedia(m.media_path, { name: customFileName, size: m.media_size });
  } else if (m.media_status === 'skipped'){
    out += '<div class="media-warn">（媒体文件超出体积上限，未拷贝到本地）</div>';
  } else if (m.media_kind || ['image', 'video', 'file'].includes(m.kind)){
    out += '<div class="media-warn">（本地未缓存该媒体文件）</div>';
  }
  return out;
}

function matchesTypeFilter(m, type){
  if (!type || type === 'all') return true;
  if (!m || typeof m !== 'object') return false;
  const k = m.kind;
  const mk = m.media_kind;
  if (type === 'media'){
    return k === 'image' || k === 'video' || ((mk === 'image' || mk === 'video') && k !== 'record');
  }
  if (type === 'file'){
    return k === 'file' || (mk === 'file' && k !== 'record');
  }
  if (type === 'link'){
    return k === 'link' || k === 'app';
  }
  if (type === 'record'){
    return k === 'record';
  }
  if (type === 'voice'){
    return k === 'voice';
  }
  return true;
}

function isEffectiveGlobalView(){
  return cur === null || searchScope === 'all';
}

function hasActiveMessageFilter(){
  return Boolean(kw) || (typeFilter && typeFilter !== 'all') || Boolean(dateFrom) || Boolean(dateTo);
}

function filterRows(baseRows){
  let rows = Array.isArray(baseRows) ? baseRows : [];
  if (typeFilter && typeFilter !== 'all'){
    rows = rows.filter(m => matchesTypeFilter(m, typeFilter));
  }
  if (dateFrom || dateTo){
    rows = rows.filter(m => {
      const t = asText(m && m.time);
      if (!/^\d{4}-\d{2}-\d{2}/.test(t)) return false;
      const day = t.slice(0, 10);
      if (dateFrom && day < dateFrom) return false;
      if (dateTo && day > dateTo) return false;
      return true;
    });
  }
  if (kw){
    const k = asText(kw).toLowerCase();
    rows = rows.filter(m => m && (
      asText(m.text).toLowerCase().includes(k) ||
      asText(m.quoted).toLowerCase().includes(k) ||
      asText(m.url).toLowerCase().includes(k) ||
      (m.record && getRecordSearchText(m.record).includes(k))
    ));
  }
  return rows;
}

function getFilteredRows(){
  const baseRows = (cur !== null && searchScope === 'current')
    ? getTalkerRows(cur)
    : (Array.isArray(DATA.messages) ? DATA.messages : []);
  return filterRows(baseRows);
}

function getGlobalHitCounts(precomputedRows){
  const rows = Array.isArray(precomputedRows)
    ? precomputedRows
    : filterRows(Array.isArray(DATA.messages) ? DATA.messages : []);
  const counts = new Map();
  for (let i = 0; i < rows.length; i++){
    const m = rows[i];
    if (!m || typeof m !== 'object') continue;
    const tk = m.talker;
    counts.set(tk, (counts.get(tk) || 0) + 1);
  }
  return { counts, total: rows.length };
}

function updateRangeButtons(){
  document.querySelectorAll('.btn-chip[data-range]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.range === activeRange);
  });
}

function updateTypeButtons(){
  document.querySelectorAll('.btn-chip[data-type]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.type === typeFilter);
  });
}

function updateScopeButtons(){
  const curBtn = document.getElementById('scopeCurrentBtn');
  const allBtn = document.getElementById('scopeAllBtn');
  const sessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
  const isAll = isEffectiveGlobalView();
  if (curBtn){
    if (curBtn.classList && typeof curBtn.classList.toggle === 'function'){
      curBtn.classList.toggle('active', !isAll);
    }
    curBtn.disabled = sessions.length === 0;
  }
  if (allBtn && allBtn.classList && typeof allBtn.classList.toggle === 'function'){
    allBtn.classList.toggle('active', isAll);
  }
}

function updateScrollBottomBtn(){
  const streamEl = document.getElementById('stream');
  const btn = document.getElementById('scrollBottomBtn');
  if (!streamEl || !btn || !btn.classList || typeof btn.classList.toggle !== 'function') return;
  if (typeof streamEl.scrollHeight !== 'number' || typeof streamEl.clientHeight !== 'number' || typeof streamEl.scrollTop !== 'number'){
    btn.classList.toggle('show', false);
    return;
  }
  const dist = streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight;
  btn.classList.toggle('show', dist > 120);
}

function scrollToStreamBottom(){
  const streamEl = document.getElementById('stream');
  if (streamEl && typeof streamEl.scrollHeight === 'number'){
    streamEl.scrollTop = streamEl.scrollHeight;
  }
  updateScrollBottomBtn();
}

function applyQuickRange(kind){
  activeRange = kind;
  if (kind === 'all'){
    dateFrom = ''; dateTo = '';
  } else {
    const scope = (cur !== null && searchScope === 'current')
      ? getTalkerRows(cur)
      : (Array.isArray(DATA.messages) ? DATA.messages : []);
    let latestDay = '';
    for (let i = scope.length - 1; i >= 0; i--){
      const t = asText(scope[i] && scope[i].time);
      if (/^\d{4}-\d{2}-\d{2}/.test(t)){
        const cand = t.slice(0, 10);
        const parsed = new Date(cand + 'T00:00:00');
        if (!Number.isNaN(parsed.getTime())){
          latestDay = cand;
          break;
        }
      }
    }
    if (!latestDay) latestDay = localDateStr(new Date());
    const endDate = new Date(latestDay + 'T00:00:00');
    dateTo = latestDay;
    if (kind === 'year'){
      dateFrom = latestDay.slice(0, 4) + '-01-01';
    } else {
      const days = parseInt(kind, 10);
      const startDate = new Date(endDate.getTime() - (days - 1) * 86400000);
      dateFrom = localDateStr(startDate);
    }
  }
  document.getElementById('dateFrom').value = dateFrom;
  document.getElementById('dateTo').value = dateTo;
  visibleCount = PAGE_SIZE;
  updateRangeButtons();
  renderStream();
  if (isEffectiveGlobalView()) renderSessions(lastFilteredRows);
}

function renderSessions(precomputedGlobalRows){
  const el = document.getElementById('sessions');
  el.innerHTML = '';
  const msgs = Array.isArray(DATA.messages) ? DATA.messages : [];
  const sessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
  const showGlobalHits = isEffectiveGlobalView() && hasActiveMessageFilter();
  const hitInfo = showGlobalHits ? getGlobalHitCounts(precomputedGlobalRows) : null;

  const all = document.createElement('div');
  all.className = 'item' + (isEffectiveGlobalView() ? ' active' : '');
  const allSub = showGlobalHits
    ? (esc(hitInfo.total) + ' 条命中 / 共 ' + esc(msgs.length) + ' 条')
    : (esc(msgs.length) + ' 条');
  all.innerHTML = '<span class="n">全部会话</span><div class="item-sub"><span class="c">' + allSub + '</span></div>';
  all.onclick = ()=>{
    cur = null;
    searchScope = 'all';
    visibleCount = PAGE_SIZE;
    selectedUids.clear();
    lastClickedUid = null;
    updateScopeButtons();
    renderStream();
    renderSessions(lastFilteredRows);
    scrollToStreamBottom();
  };
  el.appendChild(all);

  const sq = asText(sessionKw).trim().toLowerCase();
  let list = sessions.filter(s => {
    if (!s || typeof s !== 'object') return false;
    if (!sq) return true;
    return asText(s.name).toLowerCase().includes(sq) || asText(s.talker).toLowerCase().includes(sq);
  });
  if (showGlobalHits){
    const hitList = [];
    const missList = [];
    for (let i = 0; i < list.length; i++){
      const s = list[i];
      if ((hitInfo.counts.get(s.talker) || 0) > 0) hitList.push(s);
      else missList.push(s);
    }
    list = hitList.concat(missList);
  }
  if (!list.length && sq){
    const empty = document.createElement('div');
    empty.className = 'aside-empty';
    empty.textContent = '未找到匹配的会话';
    el.appendChild(empty);
    return;
  }

  list.forEach(s => {
    const hits = showGlobalHits ? (hitInfo.counts.get(s.talker) || 0) : 0;
    const isActive = (cur === s.talker && !isEffectiveGlobalView());
    const d = document.createElement('div');
    d.className = 'item' + (isActive ? ' active' : '') + (showGlobalHits && hits === 0 ? ' no-hit' : '');
    const lastDate = formatSessionDate(s.last_ts);
    const subText = esc(s.msg_count) + ' 条' + (lastDate ? ' · ' + esc(lastDate) : '');
    const hitBadge = (showGlobalHits && hits > 0)
      ? ('<span class="hit-badge">命中 ' + esc(hits) + '</span>')
      : '';
    d.innerHTML = '<span class="n">' + esc(asText(s.name) || asText(s.talker)) + '</span>'
      + '<div class="item-sub"><span class="c">' + subText + '</span>' + hitBadge + '</div>';
    d.onclick = ()=>{
      cur = s.talker;
      searchScope = 'current';
      visibleCount = PAGE_SIZE;
      selectedUids.clear();
      lastClickedUid = null;
      updateScopeButtons();
      renderSessions();
      renderStream();
      scrollToStreamBottom();
    };
    el.appendChild(d);
  });
}

function updateSelBar(){
  const visibleSelected = lastFilteredRows.reduce((acc, r) => acc + (r && selectedUids.has(asText(r.uid)) ? 1 : 0), 0);
  document.getElementById('selCount').textContent = visibleSelected
    ? ('已选 ' + visibleSelected + ' 条（Shift+点击可连选一段）')
    : '已选 0 条（点击复选框，Shift+点击可连选一段）';
}

function locateMessageContext(uid, talker){
  const targetUid = asText(uid);
  let targetTalker = talker != null ? asText(talker) : '';
  if (!targetTalker && targetUid){
    const msgs = Array.isArray(DATA.messages) ? DATA.messages : [];
    const found = msgs.find(m => m && asText(m.uid) === targetUid);
    if (found && found.talker != null) targetTalker = asText(found.talker);
  }

  cur = targetTalker || null;
  searchScope = targetTalker ? 'current' : 'all';

  clearTimeout(searchTimer);
  kw = '';
  typeFilter = 'all';
  dateFrom = '';
  dateTo = '';
  activeRange = 'all';
  const qEl = document.getElementById('q');
  if (qEl) qEl.value = '';
  const dfEl = document.getElementById('dateFrom');
  if (dfEl) dfEl.value = '';
  const dtEl = document.getElementById('dateTo');
  if (dtEl) dtEl.value = '';

  const talkerRows = cur !== null ? getTalkerRows(cur) : (Array.isArray(DATA.messages) ? DATA.messages : []);
  let idx = -1;
  for (let i = talkerRows.length - 1; i >= 0; i--){
    if (talkerRows[i] && asText(talkerRows[i].uid) === targetUid){
      idx = i;
      break;
    }
  }
  if (idx >= 0){
    const fromEnd = talkerRows.length - idx;
    visibleCount = Math.max(PAGE_SIZE, Math.ceil(fromEnd / PAGE_SIZE) * PAGE_SIZE);
  } else {
    visibleCount = PAGE_SIZE;
  }

  highlightUid = targetUid;
  selectedUids.clear();
  lastClickedUid = null;

  updateScopeButtons();
  updateTypeButtons();
  updateRangeButtons();
  renderSessions();
  renderStream();

  const streamEl = document.getElementById('stream');
  if (streamEl && typeof streamEl.querySelectorAll === 'function'){
    const items = streamEl.querySelectorAll('.msg[data-uid]');
    let targetEl = null;
    for (let i = 0; i < items.length; i++){
      const item = items[i];
      if (item && item.dataset && asText(item.dataset.uid) === targetUid){
        targetEl = item;
        break;
      }
    }
    if (targetEl && typeof targetEl.scrollIntoView === 'function'){
      try { targetEl.scrollIntoView({block: 'center', behavior: 'auto'}); }
      catch (_e) { targetEl.scrollIntoView(); }
    }
  }
  updateScrollBottomBtn();

  clearTimeout(highlightTimer);
  highlightTimer = setTimeout(() => {
    highlightUid = '';
    const sEl = document.getElementById('stream');
    if (sEl && typeof sEl.querySelectorAll === 'function'){
      sEl.querySelectorAll('.msg.locate-highlight').forEach(node => {
        if (node && node.classList && typeof node.classList.remove === 'function'){
          node.classList.remove('locate-highlight');
        }
      });
    }
  }, 2600);
  return idx >= 0;
}

function renderStream(){
  const el = document.getElementById('stream');
  recordRegistry.clear();
  recordSeq = 0;
  const rows = getFilteredRows();
  lastFilteredRows = rows;
  updateSelBar();
  const mediaCnt = rows.reduce((acc, m) => acc + (normalizeSafeMediaPath(m && m.media_path) ? 1 : 0) + (m && m.record ? countRecordMedia(m.record) : 0), 0);
  document.getElementById('filterStat').textContent = '当前命中 ' + rows.length + ' 条消息 · ' + mediaCnt + ' 个媒体';
  if (!rows.length){
    el.innerHTML = '<div class="empty">当前筛选条件下没有消息</div>';
    updateScrollBottomBtn();
    return;
  }

  const showCtx = isEffectiveGlobalView() || hasActiveMessageFilter();
  const total = rows.length;
  const start = Math.max(0, total - visibleCount);
  const slice = rows.slice(start);
  let html = '';
  if (start > 0){
    html += '<button class="load-more" id="loadMoreBtn">加载更早的消息（还有 '+start+' 条未显示）</button>';
  }
  let day = '';
  slice.forEach(m=>{
    if (!m || typeof m !== 'object') return;
    const tStr = asText(m.time);
    const d = /^\d{4}-\d{2}-\d{2}/.test(tStr) ? tStr.slice(0,10) : '';
    if (d && d !== day){ html += '<div class="day">'+esc(d)+'</div>'; day = d; }
    const uidStr = asText(m.uid);
    const checked = selectedUids.has(uidStr);
    const isHl = Boolean(highlightUid && uidStr === highlightUid);
    const who = m.is_self ? '我' : asText(m.sender_name);
    const tmPart = tStr.length > 11 ? tStr.slice(11) : tStr;
    const isSystem = (m.kind === 'system' && !normalizeSafeMediaPath(m.media_path));
    let ctxParts = '';
    if (showCtx){
      const ctxLabel = getTalkerDisplayName(m);
      ctxParts = '<span class="ctx-talker" title="' + esc(ctxLabel) + '">' + esc(ctxLabel) + '</span>'
               + '<button type="button" class="ctx-locate-btn" data-locate-uid="' + esc(uidStr) + '" data-locate-talker="' + esc(asText(m.talker)) + '" title="跳回原会话此消息位置查看前后文">定位上下文</button>';
    }
    const selQuickHtml = '<div class="sel-quick">'
      + '<button class="sel-qbtn" data-sel-below="'+esc(uidStr)+'" title="勾选此条及以下全部消息">↓ 选以下</button>'
      + '<button class="sel-qbtn" data-sel-above="'+esc(uidStr)+'" title="勾选此条及以上全部消息">↑ 选以上</button>'
      + '</div>';
    if (isSystem){
      const sysTextStr = asText(m.text);
      const sysSafeU = safeHttpUrl(m.url);
      let sysBody = '<span class="sys-text">' + linkify(sysTextStr, kw) + '</span>';
      if (sysSafeU && !sysTextStr.includes(sysSafeU)){
        sysBody += ' <a href="'+esc(sysSafeU)+'" target="_blank" rel="noreferrer">'+highlightEscaped(sysSafeU, kw)+'</a>';
      }
      if (tmPart) sysBody += '<span class="sys-time" title="'+esc(tStr)+'">'+esc(tmPart)+'</span>';
      html += '<div class="msg msg-system'+(checked?' selected':'')+(isHl?' locate-highlight':'')+'" data-uid="'+esc(uidStr)+'">'
           +  '<div class="chk-wrap"><input type="checkbox" class="chk" data-uid="'+esc(uidStr)+'"'+(checked?' checked':'')+'></div>'
           +  '<div class="sys-pill">'+sysBody+ctxParts+'</div>'
           +  selQuickHtml
           +  '</div>';
    } else {
      const metaHtml = '<div class="msg-meta">'
        + (who ? '<span class="msg-who" title="'+esc(who)+'">'+esc(who)+'</span>' : '')
        + (tmPart ? '<span class="msg-time" title="'+esc(tStr)+'">'+esc(tmPart)+'</span>' : '')
        + ctxParts
        + '</div>';
      html += '<div class="msg'+(m.is_self?' self':'')+(checked?' selected':'')+(isHl?' locate-highlight':'')+'" data-uid="'+esc(uidStr)+'">'
           +  '<div class="chk-wrap"><input type="checkbox" class="chk" data-uid="'+esc(uidStr)+'"'+(checked?' checked':'')+'></div>'
           +  '<div class="msg-col">'+metaHtml+'<div class="body">'+renderBody(m)+'</div></div>'
           +  selQuickHtml
           +  '</div>';
    }
  });
  el.innerHTML = html;
  const btn = document.getElementById('loadMoreBtn');
  if (btn){
    btn.onclick = ()=>{
      const prevH = el.scrollHeight;
      visibleCount += PAGE_SIZE;
      renderStream();
      el.scrollTop = el.scrollHeight - prevH;
      updateScrollBottomBtn();
    };
  }
  updateScrollBottomBtn();
}

// ---------------- Markdown 生成器 ----------------
function mdSingleLine(s){
  if (s == null) return '';
  return String(s).replace(/\r\n|\r|\n/g, ' ');
}

function mdInlineCode(s){
  const text = mdSingleLine(s);
  const matches = text.match(/`+/g);
  let maxRun = 0;
  if (matches){
    for (const m of matches){
      if (m.length > maxRun) maxRun = m.length;
    }
  }
  const fence = '`'.repeat(maxRun + 1);
  const needPad = text.length > 0 && (
    text.startsWith('`') ||
    text.endsWith('`') ||
    (text.startsWith(' ') && text.endsWith(' ') && /[^ ]/.test(text))
  );
  return needPad ? (fence + ' ' + text + ' ' + fence) : (fence + text + fence);
}

function mdEscapeLabel(s){
  if (s == null) return '';
  return String(s)
    .replace(/\r\n|\r|\n/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]');
}

function mdEscapeDest(p){
  if (p == null) return '';
  return String(p)
    .replace(/%/g, '%25')
    .replace(/</g, '%3C')
    .replace(/>/g, '%3E')
    .replace(/\\/g, '%5C')
    .replace(/#/g, '%23')
    .replace(/\?/g, '%3F')
    .replace(/[\x00-\x1f\x7f]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'));
}

function resolveMdPath(relPath, mode){
  const norm = normalizeSafeMediaPath(relPath);
  if (!norm) return '';
  if (mode === 'abs' && typeof DATA.base_dir === 'string' && DATA.base_dir){
    if (/[\x00-\x1f\x7f]/.test(DATA.base_dir)) return '';
    let base = DATA.base_dir.replace(/[/\\]+$/, '');
    if (!base && DATA.base_dir.startsWith('/')) base = '/';
    if (base === '/') return '/' + norm;
    if (base) return base + '/' + norm;
  }
  return norm;
}

function mdMediaLine(relPath, mode, label){
  const rawNorm = normalizeSafeMediaPath(relPath);
  if (!rawNorm) return '';
  const p = resolveMdPath(rawNorm, mode);
  if (!p) return '';
  const rawName = (label != null && String(label) !== '') ? String(label) : rawNorm.split('/').pop();
  const safeName = mdEscapeLabel(rawName);
  const safeDest = mdEscapeDest(p);
  if (/\.(png|jpe?g|gif|webp|avif|bmp|svg)$/i.test(rawNorm)) return '![' + safeName + '](<' + safeDest + '>)';
  if (/\.(mp4|mov|m4v|webm)$/i.test(rawNorm)) return '[🎬 视频：' + safeName + '](<' + safeDest + '>)';
  return '[📎 ' + safeName + '](<' + safeDest + '>)';
}

function renderRecordMdLines(rec, mode, depth, seen){
  const d = depth || 1;
  const s = seen || new Set();
  const prefix = '> '.repeat(Math.min(d, MAX_RECORD_DEPTH + 1));
  if (!rec || typeof rec !== 'object' || !Array.isArray(rec.items)){
    return [];
  }
  if (d > MAX_RECORD_DEPTH || s.has(rec)){
    return [prefix + '（嵌套层级过深或存在循环引用，已省略）'];
  }
  s.add(rec);
  const items = rec.items;
  const lines = [prefix + '**📦 ' + mdSingleLine(asText(rec.title) || '聊天记录') + '**（共 ' + items.length + ' 条）', prefix.trimEnd()];
  try {
    for (const it of items){
      if (!it || typeof it !== 'object') continue;
      const who = mdSingleLine(asText(it.sender) || '未知');
      const tmStr = asText(it.time);
      const tm = tmStr ? (' ' + mdInlineCode(tmStr)) : '';
      if (it.kind === 'record' && it.record && typeof it.record === 'object'){
        lines.push(prefix + '- **' + who + '**' + tm + ' 转发了聊天记录：');
        lines.push(...renderRecordMdLines(it.record, mode, d + 1, s));
        continue;
      }
      lines.push(prefix + '- **' + who + '**' + tm);
      if (it.quoted != null && asText(it.quoted) !== ''){
        lines.push(prefix + '  > 引用：' + mdSingleLine(it.quoted));
      }
      const mediaMd = it.media_path ? mdMediaLine(it.media_path, mode, it.title != null ? asText(it.title) : '') : '';
      const txt = asText(it.text).trim();
      if (txt && !(it.kind === 'image' && txt === '[图片]' && mediaMd)){
        for (const ln of txt.split(/\r\n|\r|\n/)) lines.push(prefix + '  ' + ln);
      }
      const safeItUrl = safeHttpUrl(it.url);
      if (safeItUrl && !txt.includes(safeItUrl)){
        lines.push(prefix + '  <' + safeItUrl + '>');
      }
      if (mediaMd){
        lines.push(prefix + '  ' + mediaMd);
      }
    }
  } finally {
    s.delete(rec);
  }
  return lines;
}

function buildRowsMarkdown(rows, mode, titleHint){
  if (!Array.isArray(rows) || !rows.length) return '';
  const validRows = rows.filter(r => r && typeof r === 'object');
  if (!validRows.length) return '';
  const talkers = [...new Set(validRows.map(r => asText(r.talker)))];
  const multi = talkers.length > 1;
  const title = mdSingleLine(titleHint || (!multi ? (asText(validRows[0].talker_name) || asText(validRows[0].talker)) : '微信聊天记录'));
  const lines = [
    '# ' + title,
    '',
    '- **时间范围**：' + mdSingleLine(asText(validRows[0].time)) + ' ~ ' + mdSingleLine(asText(validRows[validRows.length - 1].time)),
    '- **消息条数**：' + validRows.length + ' 条',
  ];
  if (kw) lines.push('- **关键词筛选**：' + mdInlineCode(kw));
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  const exportTime = now.getFullYear() + '-' + pad(now.getMonth() + 1) + '-' + pad(now.getDate())
    + ' ' + pad(now.getHours()) + ':' + pad(now.getMinutes());
  lines.push('- **导出时间**：' + exportTime, '');

  let prevDay = '';
  for (const m of validRows){
    const tStr = asText(m.time);
    const day = /^\d{4}-\d{2}-\d{2}/.test(tStr) ? tStr.slice(0, 10) : '';
    if (day && day !== prevDay){
      lines.push('', '## ' + day, '');
      prevDay = day;
    }
    const when = tStr.length > 11 ? tStr.slice(11) : '';
    const who = mdSingleLine(m.is_self ? '我' : (asText(m.sender_name) || '对方'));
    const tlabel = multi ? (' · ' + mdInlineCode(asText(m.talker_name) || asText(m.talker))) : '';
    const headPrefix = when ? (mdInlineCode(when) + ' ') : '';
    lines.push('### ' + headPrefix + who + tlabel, '');
    if (m.quoted != null && asText(m.quoted) !== ''){
      lines.push('> 引用：' + mdSingleLine(m.quoted), '');
    }
    if (m.kind === 'record' && m.record && typeof m.record === 'object' && Array.isArray(m.record.items) && m.record.items.length){
      lines.push(...renderRecordMdLines(m.record, mode, 1), '');
    } else {
      const mediaMd = m.media_path ? mdMediaLine(m.media_path, mode) : '';
      const txt = asText(m.text).trim();
      if (txt && !(m.kind === 'image' && txt === '[图片]' && mediaMd)){
        lines.push(txt, '');
      }
      const safeUrl = safeHttpUrl(m.url);
      if (safeUrl && !txt.includes(safeUrl)){
        lines.push('<' + safeUrl + '>', '');
      }
      if (mediaMd){
        lines.push(mediaMd, '');
      }
    }
  }
  return lines.join('\n').trimEnd() + '\n';
}

function buildRecordMarkdown(rec, mode){
  const title = (rec && typeof rec === 'object') ? mdSingleLine(asText(rec.title) || '聊天记录') : '聊天记录';
  const lines = ['# ' + title, ''];
  lines.push(...renderRecordMdLines(rec, mode, 1));
  return lines.join('\n').trimEnd() + '\n';
}

function downloadText(filename, content){
  const blob = new Blob([content], {type: 'text/markdown;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(()=>URL.revokeObjectURL(url), 1000);
}

async function copyText(text){
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制到剪贴板 ✓');
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    toast('已复制到剪贴板 ✓');
  }
}

function safeFilePart(s){
  const raw = asText(s) || 'chat';
  return raw.replace(/[\\/:*?"<>|\s\x00-\x1f\x7f]+/g, '_').slice(0, 36) || 'chat';
}

function currentPathMode(){
  const checked = document.querySelector('input[name="pathMode"]:checked');
  return checked ? checked.value : 'abs';
}

function openExportModal(rows){
  if (!Array.isArray(rows) || !rows.length){
    toast('当前没有可导出的消息');
    return;
  }
  exportTargetRows = rows;
  const sessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
  const mediaCnt = rows.reduce((acc, m) => acc + (normalizeSafeMediaPath(m && m.media_path) ? 1 : 0) + (m && m.record ? countRecordMedia(m.record) : 0), 0);
  const inSingleSession = (cur !== null && searchScope === 'current');
  const sObj = inSingleSession ? sessions.find(s => s && s.talker === cur) : null;
  const sName = sObj ? (asText(sObj.name) || asText(sObj.talker)) : '全部会话';
  const rangeStr = (dateFrom || dateTo) ? ((dateFrom || '最早') + ' ~ ' + (dateTo || '最新')) : '全部时间';
  document.getElementById('expSummary').textContent = sName + ' · ' + rangeStr + ' · ' + rows.length + ' 条消息 · ' + mediaCnt + ' 个媒体';

  const cliParts = ['python3 -m wxarchive'];
  if (DATA.base_dir){
    const rawBase = stripCtrl(DATA.base_dir);
    let workDir = rawBase.replace(/[\\/]+$/, '');
    if (!workDir && rawBase.startsWith('/')) workDir = '/';
    if (DATA.platform === 'wecom' && DATA.wxid){
      const cleanWxid = stripCtrl(DATA.wxid);
      const parts = workDir.split(/[\\/]/);
      const tail = parts[parts.length - 1];
      if (tail === cleanWxid && parts.length > 1){
        workDir = parts.slice(0, -1).join('/') || '/';
      }
    }
    if (workDir) cliParts.push('--workdir=' + shQuote(workDir));
  }
  if (DATA.platform === 'wecom'){
    cliParts.push('--platform=wecom');
    const cleanVid = stripCtrl(DATA.wxid);
    if (cleanVid) cliParts.push('--vid=' + shQuote(cleanVid));
  }
  cliParts.push('md');
  if (inSingleSession) {
    let talkerArg = sObj ? asText(sObj.talker) : asText(cur);
    if (sObj && typeof sObj.name === 'string' && sObj.name && !/[\x00-\x1f\x7f]/.test(sObj.name)) {
      const hasCollision = sessions.some(
        s => s && s.talker !== sObj.talker && (s.name === sObj.name || s.talker === sObj.name)
      );
      if (!hasCollision) talkerArg = sObj.name;
    }
    const cleanTalker = stripCtrl(talkerArg);
    if (cleanTalker) cliParts.push('--talker=' + shQuote(cleanTalker));
  }
  const cleanFrom = stripCtrl(dateFrom);
  const cleanTo = stripCtrl(dateTo);
  const cleanKw = stripCtrl(kw);
  if (cleanFrom) cliParts.push('--from=' + shQuote(cleanFrom));
  if (cleanTo) cliParts.push('--to=' + shQuote(cleanTo));
  if (cleanKw) cliParts.push('--keyword=' + shQuote(cleanKw));
  document.getElementById('expCliCmd').textContent = cliParts.join(' ');
  document.getElementById('cliBundleBox').style.display = (rows === lastFilteredRows && (!typeFilter || typeFilter === 'all')) ? '' : 'none';
  document.getElementById('expModal').classList.add('open');
}

// ---------------- 合并转发弹窗 ----------------
function renderModal(){
  const mask = document.getElementById('recModal');
  if (!recordStack.length){
    mask.classList.remove('open');
    return;
  }
  const top = recordStack[recordStack.length - 1];
  const items = (top && typeof top === 'object' && Array.isArray(top.items)) ? top.items : [];
  document.getElementById('recTitle').textContent = (top && asText(top.title) ? asText(top.title) : '聊天记录') + '（' + items.length + ' 条）';
  document.getElementById('recCrumb').textContent = recordStack.length > 1
    ? recordStack.map(r => (r && asText(r.title)) || '聊天记录').join(' › ')
    : '';
  document.getElementById('recBack').style.display = recordStack.length > 1 ? '' : 'none';
  const body = document.getElementById('recBody');
  let html = '';
  items.forEach(it => {
    if (!it || typeof it !== 'object') return;
    html += '<div class="rec-item">';
    html += '<div class="rec-item-hd"><span class="rec-item-who">'+esc(asText(it.sender) || '未知发送者')+'</span>'
          + '<span>'+esc(asText(it.time))+'</span></div>';
    html += '<div class="rec-item-body">';
    if (it.quoted != null && asText(it.quoted) !== ''){
      html += '<div class="rec-quote">引用：'+highlightEscaped(asText(it.quoted), kw)+'</div>';
    }
    if (it.kind === 'record' && it.record && typeof it.record === 'object' && Array.isArray(it.record.items) && it.record.items.length){
      html += renderRecordCard(it.record);
    } else {
      const itText = asText(it.text);
      const rawUrl = asText(it.url);
      const safeU = safeHttpUrl(it.url);
      const itNorm = it.media_path ? normalizeSafeMediaPath(it.media_path) : '';
      const itIsFileCard = Boolean(itNorm && !isInlineMediaPath(itNorm));
      const itTitle = stripCtrl(it.title).trim();

      if ((it.kind === 'link' || it.kind === 'app') && safeU && !itNorm){
        html += renderLinkCard(it.kind, itText || itTitle, safeU, kw);
      } else {
        if (!(itIsFileCard && isRedundantFilePlaceholder(itText, itNorm, itTitle))){
          html += linkify(itText, kw);
        }
        if (rawUrl){
          if (safeU){
            if (!itText.includes(safeU)){
              html += '<div><a href="'+esc(safeU)+'" target="_blank" rel="noreferrer">'+highlightEscaped(safeU, kw)+'</a></div>';
            }
          } else if (!itText.includes(rawUrl)){
            html += '<div>'+highlightEscaped(rawUrl, kw)+'</div>';
          }
        }
        if (it.media_path){
          html += renderMedia(it.media_path, { name: itTitle, size: it.media_size });
        } else if (it.kind === 'image' || it.kind === 'video' || it.kind === 'file'){
          const appLabel = DATA.platform === 'wecom' ? '企业微信' : '微信';
          html += '<div class="media-warn">（本地未缓存该媒体文件，需在' + appLabel + '里点开过才会有本地缓存）</div>';
        }
      }
    }
    html += '</div></div>';
  });
  body.innerHTML = html || '<div class="empty">该组记录为空</div>';
  body.scrollTop = 0;
  mask.classList.add('open');
}

// ---------------- 事件绑定 ----------------
document.addEventListener('click', e => {
  const locateBtn = e.target.closest('[data-locate-uid]');
  if (locateBtn){
    const uid = locateBtn.dataset.locateUid != null ? String(locateBtn.dataset.locateUid) : '';
    const talker = locateBtn.dataset.locateTalker != null ? String(locateBtn.dataset.locateTalker) : '';
    locateMessageContext(uid, talker);
    return;
  }
  const belowBtn = e.target.closest('[data-sel-below]');
  if (belowBtn){
    const uid = String(belowBtn.dataset.selBelow);
    const idx = lastFilteredRows.findIndex(r => r && asText(r.uid) === uid);
    if (idx >= 0){
      for (let i = idx; i < lastFilteredRows.length; i++){
        selectedUids.add(asText(lastFilteredRows[i].uid));
      }
      lastClickedUid = uid;
      renderStream();
      updateSelBar();
      toast('已勾选此条及以下共 ' + (lastFilteredRows.length - idx) + ' 条 ✓');
    }
    return;
  }
  const aboveBtn = e.target.closest('[data-sel-above]');
  if (aboveBtn){
    const uid = String(aboveBtn.dataset.selAbove);
    const idx = lastFilteredRows.findIndex(r => r && asText(r.uid) === uid);
    if (idx >= 0){
      for (let i = 0; i <= idx; i++){
        selectedUids.add(asText(lastFilteredRows[i].uid));
      }
      lastClickedUid = uid;
      renderStream();
      updateSelBar();
      toast('已勾选此条及以上共 ' + (idx + 1) + ' 条 ✓');
    }
    return;
  }

  const chk = e.target.closest('input.chk');
  if (chk){
    const uid = String(chk.dataset.uid);
    if (e.shiftKey && lastClickedUid){
      const idxA = lastFilteredRows.findIndex(r => r && asText(r.uid) === lastClickedUid);
      const idxB = lastFilteredRows.findIndex(r => r && asText(r.uid) === uid);
      if (idxA >= 0 && idxB >= 0){
        const lo = Math.min(idxA, idxB), hi = Math.max(idxA, idxB);
        for (let i = lo; i <= hi; i++){
          const rowUid = asText(lastFilteredRows[i].uid);
          if (chk.checked) selectedUids.add(rowUid);
          else selectedUids.delete(rowUid);
        }
        lastClickedUid = uid;
        renderStream();
        updateSelBar();
        return;
      }
    }
    if (chk.checked) selectedUids.add(uid); else selectedUids.delete(uid);
    lastClickedUid = uid;
    const msgEl = chk.closest('.msg');
    if (msgEl) msgEl.classList.toggle('selected', chk.checked);
    updateSelBar();
    return;
  }

  const card = e.target.closest('.rec-card');
  if (card){
    const rec = recordRegistry.get(card.dataset.recId);
    if (rec){
      recordStack.push(rec);
      renderModal();
    }
    return;
  }
  const zoomImg = e.target.closest('img[data-zoom]');
  if (zoomImg){
    openLightbox(zoomImg);
  }
});

document.querySelectorAll('.btn-chip[data-range]').forEach(btn => {
  btn.onclick = () => applyQuickRange(btn.dataset.range);
});
document.querySelectorAll('.btn-chip[data-type]').forEach(btn => {
  btn.onclick = () => {
    typeFilter = btn.dataset.type || 'all';
    visibleCount = PAGE_SIZE;
    updateTypeButtons();
    renderStream();
    if (isEffectiveGlobalView()) renderSessions(lastFilteredRows);
  };
});
document.getElementById('scopeCurrentBtn').onclick = () => {
  const sessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
  if (cur === null){
    if (sessions.length > 0 && sessions[0] && typeof sessions[0] === 'object' && sessions[0].talker != null && sessions[0].talker !== ''){
      cur = sessions[0].talker;
    } else {
      return;
    }
  }
  searchScope = 'current';
  visibleCount = PAGE_SIZE;
  selectedUids.clear();
  lastClickedUid = null;
  updateScopeButtons();
  renderSessions();
  renderStream();
};
document.getElementById('scopeAllBtn').onclick = () => {
  searchScope = 'all';
  visibleCount = PAGE_SIZE;
  selectedUids.clear();
  lastClickedUid = null;
  updateScopeButtons();
  renderStream();
  renderSessions(lastFilteredRows);
};
document.getElementById('dateFrom').addEventListener('change', e => {
  dateFrom = e.target.value; activeRange = 'custom'; visibleCount = PAGE_SIZE; updateRangeButtons(); renderStream();
  if (isEffectiveGlobalView()) renderSessions(lastFilteredRows);
});
document.getElementById('dateTo').addEventListener('change', e => {
  dateTo = e.target.value; activeRange = 'custom'; visibleCount = PAGE_SIZE; updateRangeButtons(); renderStream();
  if (isEffectiveGlobalView()) renderSessions(lastFilteredRows);
});
document.getElementById('stream').addEventListener('scroll', updateScrollBottomBtn);
document.getElementById('scrollBottomBtn').onclick = () => scrollToStreamBottom();

document.getElementById('toggleSelectBtn').onclick = () => {
  selectMode = !selectMode;
  document.body.classList.toggle('select-mode', selectMode);
  document.getElementById('toggleSelectBtn').classList.toggle('active', selectMode);
  if (!selectMode){ selectedUids.clear(); lastClickedUid = null; renderStream(); }
  updateSelBar();
};
document.getElementById('selAllBtn').onclick = () => {
  lastFilteredRows.forEach(r => { if (r) selectedUids.add(asText(r.uid)); });
  renderStream(); updateSelBar();
};
document.getElementById('selClearBtn').onclick = () => {
  selectedUids.clear(); lastClickedUid = null; renderStream(); updateSelBar();
};
document.getElementById('selExportBtn').onclick = () => {
  const picked = lastFilteredRows.filter(r => r && selectedUids.has(asText(r.uid)));
  openExportModal(picked);
};
document.getElementById('openExportBtn').onclick = () => {
  const picked = selectMode ? lastFilteredRows.filter(r => r && selectedUids.has(asText(r.uid))) : [];
  if (picked.length){
    openExportModal(picked);
  } else {
    openExportModal(lastFilteredRows);
  }
};

document.getElementById('expDownloadBtn').onclick = () => {
  const mode = currentPathMode();
  const md = buildRowsMarkdown(exportTargetRows, mode);
  const sessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
  const inSingleSession = (cur !== null && searchScope === 'current');
  const sObj = inSingleSession ? sessions.find(s => s && s.talker === cur) : null;
  const sName = safeFilePart(sObj ? (asText(sObj.name) || asText(sObj.talker)) : '全部会话');
  const rangePart = (dateFrom || dateTo) ? ('_' + (dateFrom || 'start') + '_to_' + (dateTo || 'end')) : '';
  downloadText(sName + rangePart + '.md', md);
  toast('Markdown 已下载 ✓');
};
document.getElementById('expCopyBtn').onclick = () => {
  copyText(buildRowsMarkdown(exportTargetRows, currentPathMode()));
};
document.getElementById('expCopyCmdBtn').onclick = () => {
  copyText(document.getElementById('expCliCmd').textContent);
};
document.getElementById('expClose').onclick = () => document.getElementById('expModal').classList.remove('open');
document.getElementById('expModal').addEventListener('click', e => {
  if (e.target.id === 'expModal') document.getElementById('expModal').classList.remove('open');
});

document.getElementById('recCopyMdBtn').onclick = () => {
  if (!recordStack.length) return;
  copyText(buildRecordMarkdown(recordStack[recordStack.length - 1], currentPathMode()));
};
document.getElementById('recDownMdBtn').onclick = () => {
  if (!recordStack.length) return;
  const top = recordStack[recordStack.length - 1];
  downloadText(safeFilePart((top && top.title) || '聊天记录') + '.md', buildRecordMarkdown(top, currentPathMode()));
  toast('合并转发 Markdown 已下载 ✓');
};

document.getElementById('recBack').onclick = () => {
  if (recordStack.length > 1){ recordStack.pop(); renderModal(); }
};
document.getElementById('recClose').onclick = () => { recordStack = []; renderModal(); };
document.getElementById('recModal').addEventListener('click', e => {
  if (e.target.id === 'recModal'){ recordStack = []; renderModal(); }
});
const lightboxEl = document.getElementById('lightbox');
const lbStageEl = document.getElementById('lbStage');
const lbImgEl = document.getElementById('lightboxImg');
lightboxEl.onclick = e => {
  if (lbSuppressClick){ lbSuppressClick = false; return; }
  if (!e || e.target === lightboxEl || e.target === lbStageEl){
    closeLightbox();
  }
};
const lbCloseBtnEl = document.getElementById('lbCloseBtn');
if (lbCloseBtnEl) lbCloseBtnEl.onclick = closeLightbox;
const lbPrevBtnEl = document.getElementById('lbPrevBtn');
if (lbPrevBtnEl) lbPrevBtnEl.onclick = e => { if (e && e.stopPropagation) e.stopPropagation(); stepLightbox(-1); };
const lbNextBtnEl = document.getElementById('lbNextBtn');
if (lbNextBtnEl) lbNextBtnEl.onclick = e => { if (e && e.stopPropagation) e.stopPropagation(); stepLightbox(1); };
const lbZoomInBtnEl = document.getElementById('lbZoomInBtn');
if (lbZoomInBtnEl) lbZoomInBtnEl.onclick = e => { if (e && e.stopPropagation) e.stopPropagation(); setLightboxZoom(lbScale * 1.25); };
const lbZoomOutBtnEl = document.getElementById('lbZoomOutBtn');
if (lbZoomOutBtnEl) lbZoomOutBtnEl.onclick = e => { if (e && e.stopPropagation) e.stopPropagation(); setLightboxZoom(lbScale / 1.25); };
const lbZoomOneBtnEl = document.getElementById('lbZoomOneBtn');
if (lbZoomOneBtnEl) lbZoomOneBtnEl.onclick = e => { if (e && e.stopPropagation) e.stopPropagation(); setLightboxActualSize(); };
const lbZoomResetBtnEl = document.getElementById('lbZoomResetBtn');
if (lbZoomResetBtnEl) lbZoomResetBtnEl.onclick = e => { if (e && e.stopPropagation) e.stopPropagation(); resetLightboxTransform(); };
if (lightboxEl && typeof lightboxEl.addEventListener === 'function'){
  lightboxEl.addEventListener('wheel', e => {
    if (!lightboxEl.classList.contains('open')) return;
    if (e && typeof e.preventDefault === 'function') e.preventDefault();
    const factor = (e && e.deltaY < 0) ? 1.15 : (1 / 1.15);
    setLightboxZoom(lbScale * factor);
  }, { passive: false });
}
if (lbImgEl && typeof lbImgEl.addEventListener === 'function'){
  lbImgEl.addEventListener('mousedown', e => {
    if (!e || e.button !== 0 || lbScale <= 1) return;
    e.preventDefault();
    clearTimeout(lbSuppressTimer);
    lbSuppressTimer = null;
    lbSuppressClick = false;
    lbDragging = true;
    lbDragStartX = e.clientX;
    lbDragStartY = e.clientY;
    lbOriginTx = lbTx;
    lbOriginTy = lbTy;
    if (lightboxEl && lightboxEl.classList) lightboxEl.classList.add('dragging');
    applyLightboxTransform();
  });
}
if (typeof window !== 'undefined' && window && typeof window.addEventListener === 'function'){
  window.addEventListener('mousemove', e => {
    if (!lbDragging || !e) return;
    lbTx = lbOriginTx + (e.clientX - lbDragStartX);
    lbTy = lbOriginTy + (e.clientY - lbDragStartY);
    if (Math.abs(e.clientX - lbDragStartX) > 3 || Math.abs(e.clientY - lbDragStartY) > 3){
      lbSuppressClick = true;
    }
    applyLightboxTransform();
  });
  window.addEventListener('mouseup', () => {
    if (!lbDragging) return;
    lbDragging = false;
    if (lightboxEl && lightboxEl.classList) lightboxEl.classList.remove('dragging');
    applyLightboxTransform();
    if (lbSuppressClick){
      clearTimeout(lbSuppressTimer);
      lbSuppressTimer = setTimeout(() => {
        lbSuppressClick = false;
        lbSuppressTimer = null;
      }, 0);
    }
  });
  window.addEventListener('message', e => {
    if (!e || !e.data || e.data.type !== 'wxarchive-theme') return;
    const t = e.data.theme;
    if (t !== 'light' && t !== 'dark') return;
    try {
      if (window.parent && e.source !== window.parent) return;
    } catch (_err) {
      return;
    }
    applyTheme(t, false);
  });
  try {
    if (typeof window.matchMedia === 'function'){
      const mql = window.matchMedia('(prefers-color-scheme: dark)');
      if (mql && typeof mql.addEventListener === 'function'){
        mql.addEventListener('change', () => {
          if (themePreference === 'system') applyTheme('system', false);
        });
      }
    }
  } catch (_err) {}
}
const themeToggleBtnEl = document.getElementById('themeToggleBtn');
if (themeToggleBtnEl) themeToggleBtnEl.onclick = toggleTheme;
document.addEventListener('keydown', e => {
  const lbOpen = document.getElementById('lightbox').classList.contains('open');
  if (e.key === 'Escape'){
    if (lbOpen){
      closeLightbox();
    } else if (document.getElementById('expModal').classList.contains('open')){
      document.getElementById('expModal').classList.remove('open');
    } else if (recordStack.length > 1){
      recordStack.pop(); renderModal();
    } else if (recordStack.length === 1){
      recordStack = []; renderModal();
    }
  } else if (lbOpen){
    if (e.key === 'ArrowLeft'){
      if (typeof e.preventDefault === 'function') e.preventDefault();
      stepLightbox(-1);
    } else if (e.key === 'ArrowRight'){
      if (typeof e.preventDefault === 'function') e.preventDefault();
      stepLightbox(1);
    } else if (e.key === '+' || e.key === '='){
      if (typeof e.preventDefault === 'function') e.preventDefault();
      setLightboxZoom(lbScale * 1.25);
    } else if (e.key === '-'){
      if (typeof e.preventDefault === 'function') e.preventDefault();
      setLightboxZoom(lbScale / 1.25);
    } else if (e.key === '0'){
      if (typeof e.preventDefault === 'function') e.preventDefault();
      resetLightboxTransform();
    }
  }
});

let isSearchComposing = false;
function applySearchInput(val, immediate){
  clearTimeout(searchTimer);
  const run = () => {
    kw = asText(val).trim();
    visibleCount = PAGE_SIZE;
    renderStream();
    if (isEffectiveGlobalView()) renderSessions(lastFilteredRows);
  };
  if (immediate) run();
  else searchTimer = setTimeout(run, 150);
}
const qInputEl = document.getElementById('q');
qInputEl.addEventListener('compositionstart', () => { isSearchComposing = true; });
qInputEl.addEventListener('compositionend', e => {
  isSearchComposing = false;
  applySearchInput(e.target.value, true);
});
qInputEl.addEventListener('input', e => {
  if (isSearchComposing || e.isComposing) return;
  applySearchInput(e.target.value, false);
});
qInputEl.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !isSearchComposing && !e.isComposing){
    applySearchInput(e.target.value, true);
  }
});

let isSessionComposing = false;
const sessionQEl = document.getElementById('sessionQ');
sessionQEl.addEventListener('compositionstart', () => { isSessionComposing = true; });
sessionQEl.addEventListener('compositionend', e => {
  isSessionComposing = false;
  sessionKw = asText(e.target.value).trim();
  renderSessions(isEffectiveGlobalView() ? lastFilteredRows : undefined);
});
sessionQEl.addEventListener('input', e => {
  if (isSessionComposing || e.isComposing) return;
  sessionKw = asText(e.target.value).trim();
  renderSessions(isEffectiveGlobalView() ? lastFilteredRows : undefined);
});
const wecomCorpName = DATA.platform === 'wecom'
  ? asText(DATA.corp_name).replace(/[\x00-\x1f\x7f-\x9f]/g, '').trim()
  : '';
if (DATA.platform === 'wecom'){
  const titleText = wecomCorpName
    ? ('企业微信聊天归档 · ' + wecomCorpName)
    : ('企业微信聊天归档' + (DATA.wxid ? (' · ' + DATA.wxid) : ''));
  document.title = titleText;
  const h1 = document.querySelector('header h1');
  if (h1) h1.textContent = wecomCorpName ? ('企业微信聊天归档 · ' + wecomCorpName) : '企业微信聊天归档';
}
const statPrefix = DATA.platform === 'wecom'
  ? ((wecomCorpName ? (wecomCorpName + ' · ') : '') + (DATA.wxid ? ('账号 ' + DATA.wxid + ' · ') : ''))
  : '';
document.getElementById('stat').textContent = statPrefix + (Array.isArray(DATA.messages) ? DATA.messages.length : 0) + ' 条 · ' + (Array.isArray(DATA.sessions) ? DATA.sessions.length : 0) + ' 个会话';
document.getElementById('foot').textContent = '生成于 ' + asText(DATA.generated) + ' · 数据仅存在于本机，请勿上传到公开渠道';
if (detectEmbeddedInHub() && document.body && document.body.classList && typeof document.body.classList.toggle === 'function'){
  document.body.classList.toggle('in-hub', true);
}
applyTheme(readStoredTheme(), false);
updateLightboxUi();
ensureTalkerIndex();
const initSessions = Array.isArray(DATA.sessions) ? DATA.sessions : [];
if (initSessions.length > 0 && initSessions[0] && typeof initSessions[0] === 'object' && initSessions[0].talker != null && initSessions[0].talker !== ''){
  cur = initSessions[0].talker;
  searchScope = 'current';
} else {
  cur = null;
  searchScope = 'all';
}
updateScopeButtons();
updateTypeButtons();
renderSessions();
renderStream();
scrollToStreamBottom();
</script>
</body>
</html>
"""


def build(archive_db: str, out_html: str, limit: int = MAX_MESSAGES) -> str:
    archive_db = os.path.expanduser(archive_db)
    out_html = os.path.expanduser(out_html)
    base_dir = os.path.dirname(os.path.abspath(out_html))
    data = collect(archive_db, limit, base_dir=base_dir)
    packed = pack_payload(data)
    payload = json.dumps(packed, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    page = HTML.replace("__DATA__", payload)
    with archive_mod.atomic_write_file(out_html, mode=0o600) as f:
        f.write(page)
    return out_html
