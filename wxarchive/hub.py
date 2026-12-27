"""双端统一离线浏览导航壳页（archive_hub.html）与账号别名管理。

在不改动个人微信（wxarchive_data/）与企业微信（wecom_data/<vid>/）物理隔离目录及
各自独立 index.html 的前提下，纯只读发现双端已归档账号，并生成零服务端单文件
离线导航壳页，通过相对路径 <iframe> 在同一页面内切换查看全部账号。
"""
from __future__ import annotations

from dataclasses import dataclass
import datetime
import json
import os
import re
import sqlite3
import stat
import subprocess
from typing import Dict, List, Optional, Tuple
import urllib.parse

from . import archive as archive_mod
from . import media as media_mod
from . import paths

_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def _is_safe_single_segment(name: str) -> bool:
    if not isinstance(name, str) or not name:
        return False
    if "\x00" in name or "/" in name or "\\" in name:
        return False
    if name in (".", "..") or os.path.isabs(name):
        return False
    return True


def _is_nonlink_dir(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _is_nonlink_regfile(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _clean_text_inline(val) -> str:
    if val is None:
        return ""
    s = archive_mod.sanitize_terminal_text(str(val))
    s = _CTRL_ALL_RE.sub("", s)
    return s.strip()


def default_wechat_dir(override: Optional[str] = None) -> str:
    raw = override or os.environ.get("WXARCHIVE_DIR") or "wxarchive_data"
    return os.path.abspath(os.path.expanduser(raw))


def default_wecom_dir(override: Optional[str] = None) -> str:
    raw = override or os.environ.get("WECOM_ARCHIVE_DIR") or "wecom_data"
    return os.path.abspath(os.path.expanduser(raw))


def default_hub_path(override: Optional[str] = None) -> str:
    raw = override or os.environ.get("WXARCHIVE_HUB") or "archive_hub.html"
    return os.path.abspath(os.path.expanduser(raw))


@dataclass
class HubAccount:
    """导航壳页中展示的单个已归档账号元数据。"""

    platform: str          # "wechat" | "wecom"
    account_id: str        # 个人微信 wxid / 企微 vid
    profile_id: str        # 企微 profile_id（个人微信为空）
    alias: str             # meta['alias']（可为空）
    self_nick: str         # contacts 表查到的本人昵称（可为空）
    display_name: str      # 最终展示名
    built_at: str          # meta['built_at']
    msg_count: int
    session_count: int
    last_ts: int
    archive_dir: str
    archive_db: str
    index_html: str
    corp_name: str = ""

    @property
    def hash_key(self) -> str:
        return "%s:%s" % (self.platform, self.account_id)


def _resolve_display_name(
    platform: str,
    account_id: str,
    alias: str,
    self_nick: str,
    corp_name: str = "",
) -> str:
    if alias:
        return alias
    if platform == "wecom" and corp_name:
        return corp_name
    if self_nick:
        if platform == "wecom":
            tail = account_id[-4:] if len(account_id) >= 4 else account_id
            return "%s (…%s)" % (self_nick, tail)
        return self_nick
    return account_id


def _compute_display_names(accounts: List[HubAccount]) -> List[str]:
    """计算每个账号的最终展示名（幂等；对无 alias 的同名企微账号自动消歧）。"""
    corp_groups: Dict[str, List[int]] = {}
    for idx, acc in enumerate(accounts):
        if acc.platform == "wecom" and not acc.alias and acc.corp_name:
            corp_groups.setdefault(acc.corp_name, []).append(idx)

    names: List[str] = [
        _resolve_display_name(
            a.platform,
            a.account_id,
            a.alias,
            a.self_nick,
            a.corp_name,
        )
        for a in accounts
    ]
    for corp_name, idxs in corp_groups.items():
        if len(idxs) <= 1:
            continue
        group = [accounts[i] for i in idxs]
        nicks = [a.self_nick for a in group]
        unique_nonempty_nicks = all(nicks) and len(set(nicks)) == len(group)
        for i in idxs:
            a = accounts[i]
            if unique_nonempty_nicks:
                names[i] = "%s · %s" % (corp_name, a.self_nick)
            else:
                tail = a.account_id[-4:] if len(a.account_id) >= 4 else a.account_id
                if a.self_nick:
                    names[i] = "%s · %s (…%s)" % (corp_name, a.self_nick, tail)
                else:
                    names[i] = "%s (…%s)" % (corp_name, tail)
    return names


def _query_self_nick(con: sqlite3.Connection, platform: str, account_id: str) -> str:
    if not account_id:
        return ""
    try:
        has_contacts = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='contacts'"
        ).fetchone()
    except sqlite3.Error:
        return ""
    if not has_contacts:
        return ""

    if platform == "wechat":
        clean_id = paths.clean_wxid(account_id)
        candidates = [account_id]
        if clean_id and clean_id != account_id:
            candidates.append(clean_id)
        raw_ids = set(candidates)
        placeholders = ",".join("?" for _ in candidates)
        sql = "SELECT username, nick, name FROM contacts WHERE username IN (%s)" % placeholders
        params = tuple(candidates)
    else:
        raw_ids = {account_id}
        sql = "SELECT username, nick, name FROM contacts WHERE username = ?"
        params = (account_id,)

    try:
        rows = con.execute(sql, params).fetchall()
    except sqlite3.Error:
        return ""

    # 优先精确匹配 account_id 的行，其次 clean_wxid；同字段优先 nick 再 name
    rows_sorted = sorted(rows, key=lambda r: 0 if r[0] == account_id else 1)
    for _uname, nick, _name in rows_sorted:
        cand = _clean_text_inline(nick)
        if cand and cand not in raw_ids:
            return cand
    for _uname, _nick, name in rows_sorted:
        cand = _clean_text_inline(name)
        if cand and cand not in raw_ids:
            return cand
    return ""


def _inspect_archive_dir(
    archive_dir: str,
    expected_platform: str,
    fallback_id: str = "",
) -> Optional[HubAccount]:
    """纯只读校验并读取单个归档目录的 archive.db 元数据。"""
    if not _is_nonlink_dir(archive_dir):
        return None
    adb = os.path.join(archive_dir, "archive.db")
    idx_html = os.path.join(archive_dir, "index.html")
    if not _is_nonlink_regfile(adb) or not _is_nonlink_regfile(idx_html):
        return None

    con: Optional[sqlite3.Connection] = None
    try:
        con = archive_mod._open_ro_sqlite(adb)
        meta: Dict[str, str] = {}
        try:
            for k, v in con.execute("SELECT k, v FROM meta"):
                if isinstance(k, str):
                    meta[k] = "" if v is None else str(v)
        except sqlite3.Error:
            pass

        msg_row = con.execute(
            "SELECT COUNT(*), COALESCE(MAX(CASE WHEN ts > 0 AND ts <= ? THEN ts END), 0)"
            " FROM messages",
            (media_mod.MAX_VALID_TS,),
        ).fetchone()
        msg_count = int(msg_row[0] or 0) if msg_row else 0
        last_ts = media_mod.normalize_ts(msg_row[1] if msg_row else 0)

        sess_row = con.execute("SELECT COUNT(*) FROM sessions").fetchone()
        session_count = int(sess_row[0] or 0) if sess_row else 0

        platform = expected_platform
        raw_id = _clean_text_inline(meta.get("wxid", "")) or _clean_text_inline(fallback_id)
        if not raw_id:
            raw_id = os.path.basename(archive_dir)
        profile_id = _clean_text_inline(meta.get("profile_id", ""))
        alias = _clean_text_inline(meta.get("alias", ""))
        corp_name = _clean_text_inline(meta.get("corp_name", ""))
        built_at = _clean_text_inline(meta.get("built_at", ""))
        self_nick = _query_self_nick(con, platform, raw_id)
    except (sqlite3.Error, OSError) as exc:
        print(
            "告警：归档库损坏或无法读取，已跳过（%s）：%s"
            % (_clean_text_inline(adb), _clean_text_inline(exc))
        )
        return None
    finally:
        if con is not None:
            try:
                con.close()
            except sqlite3.Error:
                pass

    display_name = _resolve_display_name(platform, raw_id, alias, self_nick, corp_name)
    return HubAccount(
        platform=platform,
        account_id=raw_id,
        profile_id=profile_id,
        alias=alias,
        self_nick=self_nick,
        display_name=display_name,
        built_at=built_at,
        msg_count=msg_count,
        session_count=session_count,
        last_ts=last_ts,
        archive_dir=os.path.abspath(archive_dir),
        archive_db=os.path.abspath(adb),
        index_html=os.path.abspath(idx_html),
        corp_name=corp_name,
    )


def discover_accounts(
    wechat_dir: Optional[str] = None,
    wecom_dir: Optional[str] = None,
) -> List[HubAccount]:
    """纯只读发现双端有效已归档账号（个人微信置顶，企微按 last_ts DESC, msg_count DESC, vid ASC）。"""
    wx_base = default_wechat_dir(wechat_dir)
    wc_base = default_wecom_dir(wecom_dir)

    wx_list: List[HubAccount] = []
    if _is_nonlink_dir(wx_base):
        wx_acc = _inspect_archive_dir(wx_base, expected_platform="wechat")
        if wx_acc is not None:
            wx_list.append(wx_acc)

    wc_list: List[HubAccount] = []
    if _is_nonlink_dir(wc_base):
        try:
            entries = sorted(os.listdir(wc_base))
        except OSError:
            entries = []
        for entry in entries:
            if not _is_safe_single_segment(entry):
                continue
            sub = os.path.join(wc_base, entry)
            if not _is_nonlink_dir(sub):
                continue
            wc_acc = _inspect_archive_dir(sub, expected_platform="wecom", fallback_id=entry)
            if wc_acc is not None:
                wc_list.append(wc_acc)

    wc_list.sort(key=lambda a: (-a.last_ts, -a.msg_count, a.account_id))
    accounts = wx_list + wc_list
    for acc, dname in zip(accounts, _compute_display_names(accounts)):
        acc.display_name = dname
    return accounts


# ------------------------------------------------------------------ 别名管理

def parse_alias_spec(spec: str) -> Tuple[str, str]:
    """解析 --alias <ID>=<名称>；含 NUL 或格式非法时抛出 ValueError。"""
    if not isinstance(spec, str) or "\x00" in spec:
        raise ValueError("别名参数不能包含非法空字符（NUL）")
    if "=" not in spec:
        raise ValueError("别名格式错误（缺少 '='），期望格式：--alias <ID>=<名称>（收到：%s）" % _clean_text_inline(spec))
    raw_id, raw_name = spec.split("=", 1)
    target_id = _clean_text_inline(raw_id)
    alias_name = _clean_text_inline(raw_name)
    if not target_id:
        raise ValueError("别名格式错误（账号 ID 不能为空），期望格式：--alias <ID>=<名称>")
    return target_id, alias_name


def match_alias_target(accounts: List[HubAccount], target_id: str) -> List[HubAccount]:
    """按规则在有效已归档账号中匹配目标，优先精确匹配，其次企微 vid 后缀 / profile_id 前缀。"""
    tid_low = target_id.lower()
    exact: List[HubAccount] = []
    for a in accounts:
        if a.platform == "wechat":
            if a.account_id == target_id or paths.clean_wxid(a.account_id) == target_id:
                exact.append(a)
        else:
            if a.account_id == target_id or (a.profile_id and a.profile_id.lower() == tid_low):
                exact.append(a)
    if exact:
        return exact

    fuzzy: List[HubAccount] = []
    for a in accounts:
        if a.platform == "wecom":
            if a.account_id.endswith(target_id) or (
                a.profile_id and a.profile_id.lower().startswith(tid_low)
            ):
                fuzzy.append(a)
    return fuzzy


def set_account_alias(account: HubAccount, alias_name: str) -> None:
    """将别名直接写入目标账号非软链 archive.db 的 meta 表（空字符串表示清除）。"""
    if not _is_nonlink_dir(account.archive_dir):
        raise OSError("拒绝写入软链接或异常归档目录：%s" % account.archive_dir)
    if not _is_nonlink_regfile(account.archive_db):
        raise OSError("拒绝写入软链接或异常归档库：%s" % account.archive_db)

    con = sqlite3.connect(account.archive_db)
    try:
        con.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
        if alias_name:
            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('alias', ?)", (alias_name,))
        else:
            con.execute("DELETE FROM meta WHERE k='alias'")
        con.commit()
    finally:
        con.close()


def apply_aliases(
    alias_specs: List[str],
    wechat_dir: Optional[str] = None,
    wecom_dir: Optional[str] = None,
) -> Tuple[int, int]:
    """批量应用 --alias 参数；返回 (成功数, 失败数)。"""
    if not alias_specs:
        return 0, 0
    accounts = discover_accounts(wechat_dir=wechat_dir, wecom_dir=wecom_dir)
    updated = 0
    errors = 0
    for spec in alias_specs:
        try:
            target_id, alias_name = parse_alias_spec(spec)
        except ValueError as exc:
            print("错误：%s" % exc)
            errors += 1
            continue

        matches = match_alias_target(accounts, target_id)
        if not matches:
            avail = ", ".join(a.account_id for a in accounts) if accounts else "无"
            print("错误：未找到与 '%s' 匹配的已归档账号（当前可选：%s）" % (target_id, avail))
            errors += 1
            continue
        if len(matches) > 1:
            cands = ", ".join(
                "%s(%s)" % (a.account_id, a.platform) for a in matches
            )
            print("错误：'%s' 匹配到多个已归档账号，请改用更精确的 ID：%s" % (target_id, cands))
            errors += 1
            continue

        target = matches[0]
        try:
            set_account_alias(target, alias_name)
        except (sqlite3.Error, OSError) as exc:
            print("错误：写入账号 %s 别名失败：%s" % (target.account_id, _clean_text_inline(exc)))
            errors += 1
            continue

        updated += 1
        if alias_name:
            print("已设置账号 %s 别名：%s" % (target.account_id, alias_name))
        else:
            print("已清除账号 %s 的自定义别名" % target.account_id)
    return updated, errors


# ------------------------------------------------------------------ 相对路径与壳页生成

def compute_relative_iframe_url(hub_path: str, index_html: str) -> str:
    """计算从 hub_path 所在目录到 index_html 的安全相对 URL 路径。"""
    if not isinstance(hub_path, str) or not isinstance(index_html, str):
        raise ValueError("路径必须为字符串")
    if _CTRL_ALL_RE.search(hub_path) or _CTRL_ALL_RE.search(index_html):
        raise ValueError("路径包含非法控制字符")

    hub_dir = os.path.dirname(os.path.abspath(os.path.expanduser(hub_path)))
    target_abs = os.path.abspath(os.path.expanduser(index_html))
    rel = os.path.relpath(target_abs, hub_dir)
    if os.path.isabs(rel) or _CTRL_ALL_RE.search(rel):
        raise ValueError("无法计算安全的相对路径：%s" % rel)

    raw_segs = rel.replace("\\", "/").split("/")
    if not raw_segs or raw_segs[0] == "" or _SCHEME_RE.match(raw_segs[0]):
        raise ValueError("非法相对路径：%s" % rel)

    encoded_segs = [
        seg if seg in (".", "..") else urllib.parse.quote(seg, safe="")
        for seg in raw_segs
        if seg != ""
    ]
    url = "/".join(encoded_segs)
    if not url.lower().endswith(".html"):
        raise ValueError("目标文件必须为 .html：%s" % url)
    return url


HUB_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>微信 / 企业微信统一离线归档</title>
<style>
  :root{
    color-scheme:light;
    --bg:#f5f6f8; --panel:#fff; --line:#e4e5e9; --text:#1c1c1e; --sub:#6b6b70;
    --accent:#1a7f5a; --accent-bg:#e9f6ef; --badge-wechat-bg:#e7f6ee;
    --wecom:#2563eb; --wecom-bg:#edf3ff; --badge-wecom-bg:#e6efff;
    --hover:#f2f3f5; --btn-bg:#fff; --btn-hover-border:#cfd1d7; --stage-bg:#fff;
    font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Helvetica Neue",Arial,sans-serif;
  }
  @media (prefers-color-scheme: dark){
    :root:not([data-theme="light"]){
      color-scheme:dark;
      --bg:#121316; --panel:#1a1c21; --line:#2e323a; --text:#e6e8ec; --sub:#9aa0aa;
      --accent:#2ea877; --accent-bg:#193026; --badge-wechat-bg:#1b382c;
      --wecom:#669dff; --wecom-bg:#1c2b48; --badge-wecom-bg:#1d3054;
      --hover:#282c34; --btn-bg:#22252b; --btn-hover-border:#454b57; --stage-bg:#121316;
    }
  }
  :root[data-theme="dark"]{
    color-scheme:dark;
    --bg:#121316; --panel:#1a1c21; --line:#2e323a; --text:#e6e8ec; --sub:#9aa0aa;
    --accent:#2ea877; --accent-bg:#193026; --badge-wechat-bg:#1b382c;
    --wecom:#669dff; --wecom-bg:#1c2b48; --badge-wecom-bg:#1d3054;
    --hover:#282c34; --btn-bg:#22252b; --btn-hover-border:#454b57; --stage-bg:#121316;
  }
  *{box-sizing:border-box}
  html,body{margin:0;padding:0;height:100%;overflow:hidden;background:var(--bg);color:var(--text);font-size:13px}
  .shell{display:flex;flex-direction:column;height:100vh;width:100vw}
  .topbar{
    flex:0 0 auto;background:var(--panel);border-bottom:1px solid var(--line);
    padding:8px 14px;display:flex;align-items:center;gap:12px;min-height:54px;
  }
  .brand{
    font-weight:700;font-size:14px;color:var(--text);white-space:nowrap;
    display:flex;align-items:center;gap:6px;padding-right:10px;border-right:1px solid var(--line);
  }
  .brand-dot{width:8px;height:8px;border-radius:50%;background:var(--accent);display:inline-block}
  .tabs{
    flex:1 1 auto;display:flex;align-items:center;gap:8px;overflow-x:auto;
    padding:2px 0;scrollbar-width:thin;
  }
  .tab{
    flex:0 0 auto;display:inline-flex;align-items:center;gap:7px;
    padding:6px 11px;border-radius:8px;border:1px solid var(--line);
    background:var(--btn-bg);color:var(--text);cursor:pointer;transition:background .12s,border-color .12s;
    max-width:280px;
  }
  .tab:hover{background:var(--hover)}
  .tab.active{background:var(--accent-bg);border-color:var(--accent)}
  .tab.active.is-wecom{background:var(--wecom-bg);border-color:var(--wecom)}
  .badge{
    font-size:11px;font-weight:600;padding:1px 6px;border-radius:99px;white-space:nowrap;
  }
  .badge-wechat{background:var(--badge-wechat-bg);color:var(--accent)}
  .badge-wecom{background:var(--badge-wecom-bg);color:var(--wecom)}
  .tab-name{
    font-weight:600;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
    max-width:150px;
  }
  .tab-count{font-size:11px;color:var(--sub);white-space:nowrap}
  .actions{
    flex:0 0 auto;display:flex;align-items:center;gap:10px;
    padding-left:10px;border-left:1px solid var(--line);white-space:nowrap;
  }
  .cur-meta{font-size:12px;color:var(--sub);max-width:240px;overflow:hidden;text-overflow:ellipsis}
  .theme-btn{
    display:inline-flex;align-items:center;gap:4px;padding:5px 10px;border-radius:6px;
    border:1px solid var(--line);background:var(--btn-bg);color:var(--text);cursor:pointer;
    font-size:12px;transition:background .12s,border-color .12s;white-space:nowrap;
  }
  .theme-btn:hover{background:var(--hover);border-color:var(--btn-hover-border)}
  .open-link{
    display:inline-flex;align-items:center;gap:4px;padding:5px 10px;border-radius:6px;
    border:1px solid var(--line);background:var(--btn-bg);color:var(--text);text-decoration:none;
    font-size:12px;transition:background .12s,border-color .12s;
  }
  .open-link:hover{background:var(--hover);border-color:var(--btn-hover-border)}
  .open-link.disabled{pointer-events:none;opacity:.45}
  .stage{flex:1 1 auto;position:relative;background:var(--stage-bg);min-height:0;overflow:hidden}
  .hub-frame{
    position:absolute;inset:0;width:100%;height:100%;border:0;background:var(--stage-bg);
    visibility:hidden;pointer-events:none;z-index:0;
  }
  .hub-frame.active{visibility:visible;pointer-events:auto;z-index:1}
  .empty{
    display:flex;align-items:center;justify-content:center;height:100%;
    color:var(--sub);font-size:14px;padding:24px;text-align:center;
  }
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand"><span class="brand-dot"></span><span>wxarchive</span></div>
    <nav id="tabs" class="tabs" aria-label="已归档账号切换"></nav>
    <div class="actions">
      <span id="curMeta" class="cur-meta"></span>
      <button type="button" id="themeToggleBtn" class="theme-btn" title="切换浅色 / 深色主题">☾ 深色</button>
      <a id="openTab" class="open-link disabled" target="_blank" rel="noopener">↗ 单独打开</a>
    </div>
  </header>
  <main class="stage" id="hubStage" data-hub-shell="1"></main>
</div>
<script>
const HUB_DATA = __HUB_DATA__;
const ACCOUNTS = Array.isArray(HUB_DATA.accounts) ? HUB_DATA.accounts : [];
const MAX_ALIVE_FRAMES = 6;
const THEME_STORAGE_KEY = "wxarchive-theme";
const frameMap = new Map();
let frameLru = [];
let activeKey = "";
let themePreference = "system";

function readStoredTheme(){
  try {
    if (typeof localStorage === "undefined" || !localStorage || typeof localStorage.getItem !== "function"){
      return "system";
    }
    const v = localStorage.getItem(THEME_STORAGE_KEY);
    return (v === "light" || v === "dark" || v === "system") ? v : "system";
  } catch (_e) {
    return "system";
  }
}

function writeStoredTheme(mode){
  try {
    if (typeof localStorage === "undefined" || !localStorage || typeof localStorage.setItem !== "function"){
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
    if (typeof window !== "undefined" && window && typeof window.matchMedia === "function"){
      const mql = window.matchMedia("(prefers-color-scheme: dark)");
      return Boolean(mql && mql.matches);
    }
  } catch (_e) {}
  return false;
}

function resolveTheme(pref){
  if (pref === "dark" || pref === "light") return pref;
  return systemPrefersDark() ? "dark" : "light";
}

function postThemeToFrame(frame, resolved){
  if (!frame || !frame.contentWindow || typeof frame.contentWindow.postMessage !== "function") return;
  try {
    frame.contentWindow.postMessage({ type: "wxarchive-theme", theme: resolved }, "*");
  } catch (_e) {}
}

function broadcastThemeToFrames(resolved){
  frameMap.forEach(frame => postThemeToFrame(frame, resolved));
}

function updateThemeButton(resolved){
  const btn = document.getElementById("themeToggleBtn");
  if (!btn) return;
  const isDark = resolved === "dark";
  btn.textContent = isDark ? "☀ 浅色" : "☾ 深色";
  btn.title = isDark ? "当前深色主题，点击切换为浅色" : "当前浅色主题，点击切换为深色";
}

function applyTheme(pref, persist){
  const nextPref = (pref === "light" || pref === "dark" || pref === "system") ? pref : "system";
  themePreference = nextPref;
  const resolved = resolveTheme(nextPref);
  const root = document.documentElement;
  if (root){
    if (nextPref === "system"){
      if (typeof root.removeAttribute === "function") root.removeAttribute("data-theme");
      else if (root.dataset) delete root.dataset.theme;
    } else {
      if (typeof root.setAttribute === "function") root.setAttribute("data-theme", nextPref);
      else if (root.dataset) root.dataset.theme = nextPref;
    }
  }
  updateThemeButton(resolved);
  if (persist) writeStoredTheme(nextPref);
  broadcastThemeToFrames(resolved);
  return resolved;
}

function toggleTheme(){
  const curResolved = resolveTheme(themePreference);
  return applyTheme(curResolved === "dark" ? "light" : "dark", true);
}

function esc(s){
  return String(s == null ? "" : s)
    .replace(/&/g,"&amp;")
    .replace(/</g,"&lt;")
    .replace(/>/g,"&gt;")
    .replace(/"/g,"&quot;")
    .replace(/'/g,"&#39;");
}

function isSafeRelHtml(src){
  if (typeof src !== "string" || !src) return false;
  if (/[\x00-\x1f\x7f]/.test(src)) return false;
  if (src.startsWith("/") || src.startsWith("\\") || src.startsWith("//")) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(src)) return false;
  return /\.html$/i.test(src);
}

function hashForAccount(acc){
  return "#" + acc.platform + ":" + encodeURIComponent(acc.id);
}

function findAccountByHash(rawHash){
  const h = String(rawHash || "").replace(/^#/, "");
  if (!h) return null;
  const sep = h.indexOf(":");
  if (sep <= 0) return null;
  const plat = h.slice(0, sep);
  let idPart = h.slice(sep + 1);
  try {
    idPart = decodeURIComponent(idPart);
  } catch (_e) {
    return null;
  }
  const key = plat + ":" + idPart;
  return ACCOUNTS.find(a => a.key === key) || null;
}

function renderTabs(){
  const nav = document.getElementById("tabs");
  if (!ACCOUNTS.length){
    nav.innerHTML = "";
    return;
  }
  nav.innerHTML = ACCOUNTS.map(acc => {
    const isAct = acc.key === activeKey;
    const isWecom = acc.platform === "wecom";
    const badgeCls = isWecom ? "badge badge-wecom" : "badge badge-wechat";
    const tabCls = "tab" + (isWecom ? " is-wecom" : "") + (isAct ? " active" : "");
    const tipParts = [
      acc.platform_label + " · " + acc.display_name
    ];
    if (acc.corp_name && acc.corp_name !== acc.display_name) tipParts.push("企业: " + acc.corp_name);
    if (acc.self_nick && acc.self_nick !== acc.display_name && acc.self_nick !== acc.corp_name) {
      tipParts.push("成员: " + acc.self_nick);
    }
    tipParts.push("ID: " + acc.id);
    if (acc.profile_id) tipParts.push("Profile: " + acc.profile_id);
    if (acc.last_time) tipParts.push("最近消息: " + acc.last_time);
    if (acc.built_at) tipParts.push("归档时间: " + acc.built_at);
    return (
      '<button type="button" class="' + tabCls + '" data-key="' + esc(acc.key) + '" title="' + esc(tipParts.join("\n")) + '">' +
        '<span class="' + badgeCls + '">' + esc(acc.platform_label) + '</span>' +
        '<span class="tab-name">' + esc(acc.display_name) + '</span>' +
        '<span class="tab-count">' + esc(acc.msg_count) + '条/' + esc(acc.session_count) + '会话</span>' +
      '</button>'
    );
  }).join("");

  nav.querySelectorAll(".tab").forEach(btn => {
    btn.addEventListener("click", () => {
      const k = btn.getAttribute("data-key");
      const target = ACCOUNTS.find(a => a.key === k);
      if (target) selectAccount(target, true);
    });
  });
}

function touchFrameLru(key){
  frameLru = frameLru.filter(k => k !== key);
  frameLru.push(key);
}

function removeFrame(key){
  const el = frameMap.get(key);
  if (el){
    if (typeof el.removeAttribute === "function") el.removeAttribute("src");
    else el.src = "";
    if (typeof el.remove === "function") el.remove();
    else if (el.parentNode && typeof el.parentNode.removeChild === "function") el.parentNode.removeChild(el);
    frameMap.delete(key);
  }
  frameLru = frameLru.filter(k => k !== key);
}

function pruneFrames(keepKey){
  while (frameMap.size > MAX_ALIVE_FRAMES){
    const victim = frameLru.find(k => k !== keepKey);
    if (!victim) break;
    removeFrame(victim);
  }
}

function showOnlyFrame(targetKey){
  frameMap.forEach((el, k) => {
    const isAct = k === targetKey;
    if (el.classList && typeof el.classList.toggle === "function"){
      el.classList.toggle("active", isAct);
    }
    if (el.style){
      el.style.visibility = isAct ? "visible" : "hidden";
      el.style.pointerEvents = isAct ? "auto" : "none";
      el.style.zIndex = isAct ? "1" : "0";
    }
    if (typeof el.setAttribute === "function"){
      el.setAttribute("aria-hidden", isAct ? "false" : "true");
    }
  });
}

function selectAccount(acc, updateHash){
  if (!acc) return;
  activeKey = acc.key;
  renderTabs();

  const metaEl = document.getElementById("curMeta");
  const metaParts = [acc.platform_label];
  const seenMeta = new Set([acc.platform_label]);
  if (acc.corp_name && !seenMeta.has(acc.corp_name)){
    metaParts.push(acc.corp_name);
    seenMeta.add(acc.corp_name);
  }
  if (acc.self_nick && !seenMeta.has(acc.self_nick)){
    metaParts.push(acc.self_nick);
    seenMeta.add(acc.self_nick);
  }
  if (acc.id && !seenMeta.has(acc.id)){
    metaParts.push(acc.id);
    seenMeta.add(acc.id);
  }
  if (acc.last_time) metaParts.push("最近 " + acc.last_time);
  metaEl.textContent = metaParts.join(" · ");
  metaEl.title = metaParts.join(" · ");

  const stage = document.getElementById("hubStage") || document.querySelector(".stage");
  const openTab = document.getElementById("openTab");
  if (isSafeRelHtml(acc.src)){
    let frame = frameMap.get(acc.key);
    if (!frame || (typeof frame.getAttribute === "function" && frame.getAttribute("data-loaded-src") !== acc.src)){
      if (frame) removeFrame(acc.key);
      frame = document.createElement("iframe");
      frame.className = "hub-frame";
      frame.name = "wxarchive-hub-frame";
      frame.title = "离线聊天归档 · " + (acc.display_name || acc.id || "");
      if (typeof frame.setAttribute === "function"){
        frame.setAttribute("name", "wxarchive-hub-frame");
        frame.setAttribute("data-key", acc.key);
        frame.setAttribute("data-hub-frame", "1");
        frame.setAttribute("data-loaded-src", acc.src);
      }
      frame.src = acc.src + "#hub=1";
      if (typeof frame.addEventListener === "function"){
        frame.addEventListener("load", () => {
          postThemeToFrame(frame, resolveTheme(themePreference));
        });
      }
      if (stage && typeof stage.appendChild === "function"){
        stage.appendChild(frame);
      }
      frameMap.set(acc.key, frame);
    }
    touchFrameLru(acc.key);
    pruneFrames(acc.key);
    showOnlyFrame(acc.key);
    openTab.href = acc.src;
    openTab.classList.remove("disabled");
  } else {
    showOnlyFrame("");
    openTab.removeAttribute("href");
    openTab.classList.add("disabled");
  }

  document.title = acc.display_name + " · wxarchive";
  if (updateHash){
    const nextHash = hashForAccount(acc);
    if (location.hash !== nextHash){
      location.hash = nextHash;
    }
  }
}

window.addEventListener("hashchange", () => {
  const matched = findAccountByHash(location.hash);
  if (matched && matched.key !== activeKey){
    selectAccount(matched, false);
  }
});

try {
  if (typeof window.matchMedia === "function"){
    const mql = window.matchMedia("(prefers-color-scheme: dark)");
    if (mql && typeof mql.addEventListener === "function"){
      mql.addEventListener("change", () => {
        if (themePreference === "system") applyTheme("system", false);
      });
    }
  }
} catch (_e) {}

const themeToggleBtn = document.getElementById("themeToggleBtn");
if (themeToggleBtn && typeof themeToggleBtn.addEventListener === "function"){
  themeToggleBtn.addEventListener("click", toggleTheme);
}

(function init(){
  applyTheme(readStoredTheme(), false);
  if (!ACCOUNTS.length){
    document.querySelector(".stage").innerHTML = '<div class="empty">暂无已归档账号。请先运行 wxarchive sync 生成归档。</div>';
    return;
  }
  const initial = findAccountByHash(location.hash) || ACCOUNTS[0];
  selectAccount(initial, true);
})();
</script>
</body>
</html>
"""


_MAX_HUB_READ_BYTES = 64 * 1024 * 1024


def _hub_matches_existing(target_hub: str, items: List[dict]) -> bool:
    """校验既有非软链 archive_hub.html 除动态 generated 时间外是否与当前账号快照完全一致。"""
    marker = "__HUB_DATA__"
    if marker not in HUB_HTML:
        return False
    prefix, suffix = HUB_HTML.split(marker, 1)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(target_hub, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_HUB_READ_BYTES:
            return False
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            existing = f.read()
    except (OSError, UnicodeDecodeError):
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if not existing.startswith(prefix) or not existing.endswith(suffix):
        return False
    raw_end = len(existing) - len(suffix) if suffix else len(existing)
    raw_json = existing[len(prefix):raw_end]
    try:
        old_data = json.loads(raw_json)
    except (ValueError, TypeError):
        return False
    return isinstance(old_data, dict) and old_data.get("accounts") == items


def build_hub(
    hub_path: Optional[str] = None,
    wechat_dir: Optional[str] = None,
    wecom_dir: Optional[str] = None,
    accounts: Optional[List[HubAccount]] = None,
) -> Optional[str]:
    """生成或刷新单文件离线导航壳页 archive_hub.html（0o600 原子写盘）。无账号时返回 None。"""
    target_hub = default_hub_path(hub_path)
    if accounts is None:
        accounts = discover_accounts(wechat_dir=wechat_dir, wecom_dir=wecom_dir)
    if not accounts:
        return None

    display_names = _compute_display_names(accounts)
    items = []
    for a, dname in zip(accounts, display_names):
        rel_url = compute_relative_iframe_url(target_hub, a.index_html)
        items.append({
            "key": a.hash_key,
            "platform": a.platform,
            "platform_label": "微信" if a.platform == "wechat" else "企微",
            "id": a.account_id,
            "profile_id": a.profile_id,
            "alias": a.alias,
            "corp_name": a.corp_name,
            "self_nick": a.self_nick,
            "display_name": dname,
            "msg_count": a.msg_count,
            "session_count": a.session_count,
            "last_ts": a.last_ts,
            "last_time": archive_mod._safe_fmt_ts(a.last_ts, "%Y-%m-%d %H:%M", fallback=""),
            "built_at": a.built_at,
            "src": rel_url,
        })

    if _is_nonlink_regfile(target_hub) and _hub_matches_existing(target_hub, items):
        return target_hub

    data = {
        "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "accounts": items,
    }
    payload = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    page = HUB_HTML.replace("__HUB_DATA__", payload)
    with archive_mod.atomic_write_file(target_hub, mode=0o600) as f:
        f.write(page)
    return target_hub


def open_in_browser(hub_path: str) -> bool:
    """在 macOS 上用默认浏览器打开壳页；命令缺失或非零退出时仅打印中文告警。"""
    abs_hub = os.path.abspath(os.path.expanduser(hub_path))
    try:
        proc = subprocess.run(["open", abs_hub], check=False)
    except OSError as exc:
        print("告警：无法调用默认浏览器打开壳页（%s）：%s" % (_clean_text_inline(abs_hub), _clean_text_inline(exc)))
        return False
    if proc.returncode != 0:
        print("告警：调用 open 打开壳页返回非零退出码（%d）：%s" % (proc.returncode, _clean_text_inline(abs_hub)))
        return False
    return True


def maybe_refresh_default_hub(explicit_workdir: bool = False) -> Optional[str]:
    """原有单端 run / export 完成后：未显式传 -w 且默认壳页已存在时顺带刷新。"""
    if explicit_workdir:
        return None
    hub_path = default_hub_path()
    if not _is_nonlink_regfile(hub_path):
        return None
    try:
        accounts = discover_accounts()
        if not accounts:
            return None
        out = build_hub(hub_path=hub_path, accounts=accounts)
        if out:
            print("已顺带刷新统一导航壳页：%s（共 %d 个账号）" % (out, len(accounts)))
        return out
    except (OSError, ValueError) as exc:
        print("告警：顺带刷新统一导航壳页失败：%s" % _clean_text_inline(exc))
        return None
