"""企业微信归一化入库构建器：解密后的双套库 + 明文附件缓存 → 标准 ``archive.db``。

直接复用 ``wxarchive.archive.SCHEMA`` 的四张核心表（``messages``、``sessions``、``media``、``contacts``）
及 ``msg_fts`` 中文 trigram 全文索引，使上层 ``viewer.py`` 与 ``export_segment_markdown`` 100% 零改动通用。

同时支持读取并互补融合：
1. ``decrypted/data/{user.db, session.db, message.db}``（5.x 跨平台主库）
2. ``decrypted/profile/Messages1/{Session.db, Info.db}``（macOS Profile 原生库，补充最新未同步帧与同事名录）
"""
from __future__ import annotations

from collections import Counter, defaultdict
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Optional, Set, Tuple
import warnings

from .. import archive as archive_mod
from .. import media as media_mod
from ..markdown import md_inline_code, md_safe_url, md_single_line
from . import media as wecom_media
from . import parser as wecom_parser

_POS_INT_RE = re.compile(r"[1-9][0-9]*")
_MEDIA_KINDS = ("image", "video", "file", "voice", "emoji")


def _valid_server_id(raw: Any) -> str:
    s = str(raw or "").strip()
    return s if _POS_INT_RE.fullmatch(s) else ""


def _quote_ident(ident: str) -> str:
    if not isinstance(ident, str) or not ident or "\x00" in ident:
        raise ValueError("非法 SQL 标识符: %r" % (ident,))
    return '"' + ident.replace('"', '""') + '"'


def _safe_file_size(path: str) -> int:
    if not path:
        return 0
    try:
        return int(os.path.getsize(path))
    except OSError:
        return 0


def _normalize_wecom_ts(raw_ts: Any) -> int:
    """将企业微信原始时间戳（秒/毫秒/微秒/纳秒）安全归一化为秒级整数；非法或超界返回 0。"""
    if raw_ts is None or isinstance(raw_ts, bool):
        return 0
    if isinstance(raw_ts, int):
        ts = raw_ts
    elif isinstance(raw_ts, float):
        if not math.isfinite(raw_ts):
            return 0
        ts = int(raw_ts)
    elif isinstance(raw_ts, str):
        s = raw_ts.strip()
        if not s:
            return 0
        try:
            ts = int(s)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                return 0
            if not math.isfinite(f):
                return 0
            ts = int(f)
    else:
        return 0
    if ts <= 0:
        return 0
    for _ in range(3):
        if ts > 10 ** 11:
            ts //= 1000
        else:
            break
    if ts <= 0 or ts > media_mod.MAX_VALID_TS:
        return 0
    try:
        datetime.datetime.fromtimestamp(ts)
    except (ValueError, OSError, OverflowError):
        return 0
    return ts


def _open_ro(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    con.text_factory = lambda b: b.decode("utf-8", "replace")
    con.row_factory = sqlite3.Row
    return con


def _tables(con: sqlite3.Connection) -> List[str]:
    return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]


def _table_sql(con: sqlite3.Connection, table: str) -> str:
    row = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    return str(row[0] or "") if row else ""


def _cols(con: sqlite3.Connection, table: str) -> List[str]:
    return [r[1] for r in con.execute("PRAGMA table_info(%s)" % _quote_ident(table))]


def _pick_col(cols: List[str], candidates: Tuple[str, ...]) -> Optional[str]:
    low = {c.lower(): c for c in cols}
    for cand in candidates:
        if cand.lower() in low:
            return low[cand.lower()]
    for cand in candidates:
        cl = cand.lower()
        if len(cl) <= 3:
            continue
        for lc, orig in low.items():
            if cl not in lc:
                continue
            if cl == "content" and ("type" in lc or "extra" in lc):
                continue
            return orig
    return None


def _table_tag(tbl: str) -> str:
    clean = re.sub(r"[^\w.-]+", "_", str(tbl or "").strip().lower()).strip("_")
    return clean or "tbl"


def _uid_tag(uid: str) -> str:
    clean = re.sub(r"[^\w.-]+", "_", uid or "")
    if not clean:
        return "msg"
    if len(clean) <= 28:
        return clean
    digest = hashlib.md5((uid or "").encode("utf-8", "replace")).hexdigest()[:8]
    return "%s_%s" % (digest, clean[-20:])


def _normalize_fp_text(val: Any) -> str:
    return re.sub(r"\s+", " ", str(val or "")).strip()


def _msg_fingerprint(
    talker: str, sender: str, ts: int, kind: str,
    text: Any, quoted: Any, url: Any,
) -> Tuple[str, str, int, str, str, str, str]:
    return (
        str(talker or "").strip(),
        str(sender or "").strip(),
        int(ts or 0),
        str(kind or "").strip(),
        _normalize_fp_text(text),
        _normalize_fp_text(quoted),
        str(url or "").strip(),
    )


class WeComBuilder:
    def __init__(self, account, decrypted_dir: str, out_dir: str,
                 archive_db: str, max_media_mb: int = 50):
        if isinstance(max_media_mb, bool) or not isinstance(max_media_mb, int) or max_media_mb < 0:
            raise ValueError("max_media_mb 必须为 >= 0 的整数，收到：%r" % (max_media_mb,))
        self.account = account
        self.dec = os.path.expanduser(decrypted_dir)
        self.out_dir = os.path.expanduser(out_dir)
        self.media_dir = os.path.join(self.out_dir, "media")
        self.db_path = archive_mod._prepare_archive_db_path(archive_db)
        self.warnings: List[str] = []
        self._closed = True
        self.con = sqlite3.connect(self.db_path)
        self._closed = False
        try:
            self.con.executescript(archive_mod.SCHEMA)
            cols = {r[1] for r in self.con.execute("PRAGMA table_info(messages)")}
            if "extra" not in cols:
                self.con.execute("ALTER TABLE messages ADD COLUMN extra TEXT DEFAULT ''")
            self.cur = self.con.cursor()

            # user_id_str -> (priority, display_name)
            self._user_prio: Dict[str, Tuple[int, str]] = {}
            self.users: Dict[str, str] = {}
            # talker_id -> display_name
            self.conv_names: Dict[str, str] = {}
            # 数字会话 ID -> 主库归一化 talker（仅收录非本账号且 >=8 位的远端数字号段）
            self.num_to_talker: Dict[str, str] = {}
            # 仅用于 Info.db（source_tag == "prof"）的局部会话 ID/LID/RID 映射，避免污染全局 num_to_talker
            self._prof_conv_to_talker: Dict[str, str] = {}
            # 主库内容级指纹计数：只读总频次（供自愈）与可扣减预算（供 prof 阶段模糊去重）彻底分离
            self._data_fp_total: Counter = Counter()
            self._prof_dedup_budget: Counter = Counter()
            self._prof_fp_counts: Counter = Counter()
            self._prof_scanned: bool = False
            self._prof_uid_by_fp: Dict[Tuple, List[str]] = defaultdict(list)
            self._bad_svr_uid_by_fp: Dict[Tuple, List[str]] = defaultdict(list)
            self._seen_server_ids: Set[Tuple[str, str]] = set()
            self._svrid_to_uid: Dict[Tuple[str, str], str] = {}
            self._missing_media_uids: Set[str] = set()
            self._run_media_miss_uids: Set[str] = set()
            self._claimed_legacy_uids: Set[str] = set()

            self.media_index = wecom_media.WeComMediaIndex(account, decrypted_dir=decrypted_dir)
            self.max_media_bytes = max_media_mb * 1024 * 1024
            self.stats = {
                "new": 0, "upgraded": 0, "dup": 0,
                "media_ok": 0, "media_miss": 0, "media_skipped": 0,
            }

            # 预加载已有归档里的消息指纹，保证多次增量同步时跨库幂等
            for uid, talker, sender, ts, kind, text, quoted, url, mpath in self.con.execute(
                    "SELECT uid, talker, sender, ts, kind, text, quoted, url, media_path"
                    " FROM messages ORDER BY ts ASC, rowid ASC"):
                uid_s = str(uid or "")
                talker_s = str(talker or "").strip()
                fp = _msg_fingerprint(talker_s, sender, int(ts or 0), kind, text, quoted, url)
                is_bad_svr = False
                if ":svr:" in uid_s:
                    svr_part = _valid_server_id(uid_s.split(":svr:", 1)[1])
                    if svr_part:
                        svr_key = (talker_s, svr_part)
                        self._seen_server_ids.add(svr_key)
                        self._svrid_to_uid[svr_key] = uid_s
                    else:
                        is_bad_svr = True
                if uid_s.startswith("wecom:prof:"):
                    self._prof_uid_by_fp[fp].append(uid_s)
                elif is_bad_svr:
                    self._bad_svr_uid_by_fp[fp].append(uid_s)
                else:
                    self._data_fp_total[fp] += 1
                    self._prof_dedup_budget[fp] += 1
                if str(kind or "") in _MEDIA_KINDS and not str(mpath or "").strip() and not is_bad_svr:
                    self._missing_media_uids.add(uid_s)
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> "WeComBuilder":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _warn(self, msg: str) -> None:
        self.warnings.append(msg)
        warnings.warn(msg, RuntimeWarning, stacklevel=2)

    def _put_user(self, uid: str, name: str, prio: int,
                  remark: str = "", nick: str = "") -> None:
        uid = str(uid or "").strip()
        name = str(name or "").strip()
        if not uid or not name or name.lower() == "null":
            return
        old = self._user_prio.get(uid)
        if old is None or prio >= old[0]:
            self._user_prio[uid] = (prio, name)
            self.users[uid] = name
            self.cur.execute(
                "INSERT OR REPLACE INTO contacts(username, name, remark, nick) VALUES(?,?,?,?)",
                (uid, name, remark or "", nick or name),
            )

    # ---------------------------------------------------------------- 联系人与会话名
    def load_contacts(self) -> None:
        # 1) Profile Messages1/Session.db -> USER(RID, name, alias)
        p_sess = os.path.join(self.dec, "profile", "Messages1", "Session.db")
        if os.path.isfile(p_sess):
            con = None
            try:
                con = _open_ro(p_sess)
                if "USER" in _tables(con):
                    ucols = _cols(con, "USER")
                    rid_c = _pick_col(ucols, ("RID", "id", "user_id"))
                    name_c = _pick_col(ucols, ("name", "nick_name"))
                    alias_c = _pick_col(ucols, ("alias",))
                    if rid_c and name_c:
                        sel_cols = [_quote_ident(rid_c), _quote_ident(name_c)]
                        if alias_c:
                            sel_cols.append(_quote_ident(alias_c))
                        for row in con.execute('SELECT %s FROM "USER"' % ", ".join(sel_cols)):
                            uid = str(row[0] or "")
                            nm = str(row[1] or "").strip()
                            al = str(row[2] or "").strip() if alias_c and len(row) > 2 else ""
                            if al:
                                self._put_user(uid, al, 2, remark=al, nick=nm)
                            if nm:
                                self._put_user(uid, nm, 1, nick=nm)
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取联系人库失败 (%s): %s" % (p_sess, exc))
            finally:
                if con is not None:
                    con.close()

        # 2) Data user.db -> user_table / wechat_contactV1 / room_robot / external_user_relation_v3
        u_db = os.path.join(self.dec, "data", "user.db")
        if os.path.isfile(u_db):
            specs = [
                ("user_table", ("id", "user_id"), (("name", 2), ("real_name", 2), ("account", 1))),
                ("wechat_contactV1", ("wxid", "id"), (("name", 2), ("nick_name", 2))),
                ("room_robot", ("robotid", "id"), (("name", 2),)),
                ("external_user_relation_v3", ("user_id", "id"),
                 (("remarks", 4), ("real_remarks", 3), ("corp_remark", 3))),
            ]
            con = None
            try:
                con = _open_ro(u_db)
                avail = set(_tables(con))
                for tbl, id_cands, col_prios in specs:
                    if tbl not in avail:
                        continue
                    tcols = _cols(con, tbl)
                    idc = _pick_col(tcols, id_cands)
                    if not idc:
                        continue
                    picked = [(_pick_col(tcols, (cname,)), pr) for cname, pr in col_prios]
                    picked = [(c, pr) for c, pr in picked if c]
                    if not picked:
                        continue
                    sel = ", ".join(_quote_ident(c) for c, _ in picked)
                    for row in con.execute("SELECT %s, %s FROM %s" % (_quote_ident(idc), sel, _quote_ident(tbl))):
                        uid = str(row[0] or "")
                        for (_c, pr), val in zip(picked, list(row)[1:]):
                            if val:
                                self._put_user(uid, str(val), pr)
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取联系人库失败 (%s): %s" % (u_db, exc))
            finally:
                if con is not None:
                    con.close()

    def _register_talker_tokens(self, talker: str) -> None:
        for tok in re.findall(r"\d{8,22}", talker):
            if tok != self.account.vid:
                self.num_to_talker.setdefault(tok, talker)

    def load_sessions(self) -> None:
        hints = self.account.conv_name_hints()

        # 1) Data session.db -> conversation_table
        s_db = os.path.join(self.dec, "data", "session.db")
        if os.path.isfile(s_db):
            con = None
            try:
                con = _open_ro(s_db)
                for tbl in _tables(con):
                    if "conversation" not in tbl.lower() or "user" in tbl.lower():
                        continue
                    tcols = _cols(con, tbl)
                    idc = _pick_col(tcols, ("id", "conversation_id", "conv_id"))
                    nmc = _pick_col(tcols, ("name", "roomname_remark", "display_name", "title"))
                    if not idc:
                        continue
                    sel = _quote_ident(idc) + ((", %s" % _quote_ident(nmc)) if nmc else "")
                    for row in con.execute("SELECT %s FROM %s" % (sel, _quote_ident(tbl))):
                        cid = str(row[0] or "").strip()
                        if not cid:
                            continue
                        raw_nm = str(row[1] or "").strip() if (nmc and len(row) > 1 and row[1]) else ""
                        self._register_talker_tokens(cid)
                        resolved = self._resolve_talker_name(cid, raw_nm, hints)
                        if resolved:
                            self.conv_names[cid] = resolved
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取会话库失败 (%s): %s" % (s_db, exc))
            finally:
                if con is not None:
                    con.close()

        # 2) Profile Messages1/Info.db -> CONVERSATION
        p_info = os.path.join(self.dec, "profile", "Messages1", "Info.db")
        if os.path.isfile(p_info):
            con = None
            try:
                con = _open_ro(p_info)
                if "CONVERSATION" in _tables(con):
                    ccols = _cols(con, "CONVERSATION")
                    nmc = _pick_col(ccols, ("name", "title"))
                    col_by_upper = {c.upper(): c for c in ccols}
                    id_cols = [
                        col_by_upper[k]
                        for k in ("RID", "CONV_ID", "CONVID", "LID", "ID")
                        if k in col_by_upper
                    ]
                    if id_cols:
                        for row in con.execute('SELECT * FROM "CONVERSATION"'):
                            d = dict(zip(ccols, row))
                            nm = str(d.get(nmc) or "").strip() if nmc else ""
                            ids: List[str] = []
                            for ic in id_cols:
                                raw_v = d.get(ic)
                                if raw_v is None:
                                    continue
                                v = str(raw_v).strip()
                                if v and v != "0" and v not in ids:
                                    ids.append(v)
                            # 按明确优先级 RID -> CONV_ID/CONVID -> LID -> ID 桥接到主库 talker
                            canonical = next((self.num_to_talker[i] for i in ids if i in self.num_to_talker), "")
                            if not canonical and ids:
                                canonical = ids[0]
                            if canonical:
                                for i in ids:
                                    self._prof_conv_to_talker.setdefault(i, canonical)
                                if nm and (canonical not in self.conv_names or self.conv_names[canonical] == canonical):
                                    self.conv_names[canonical] = nm
            except (sqlite3.Error, ValueError) as exc:
                self._warn("读取会话库失败 (%s): %s" % (p_info, exc))
            finally:
                if con is not None:
                    con.close()

        # 用 hints 再补一轮仍未命名的会话
        for tok, hname in hints.items():
            tk = self.num_to_talker.get(tok) or self._prof_conv_to_talker.get(tok, tok)
            if hname and (tk not in self.conv_names or self.conv_names[tk] == tk):
                self.conv_names[tk] = hname

    def _resolve_talker_name(self, cid: str, raw_name: str, hints: Dict[str, str]) -> str:
        if raw_name and raw_name.lower() != "null":
            return raw_name
        tokens = [t for t in re.split(r"[^0-9A-Za-z]+", cid) if t]
        for t in tokens:
            if t != self.account.vid and t in hints:
                return hints[t]
        for t in tokens:
            if t != self.account.vid and t in self.users:
                return self.users[t]
        return self.conv_names.get(cid, cid)

    def _display_sender(self, sender_id: str) -> str:
        if not sender_id:
            return "系统"
        if self.account.is_me(sender_id):
            return "我"
        if sender_id in self.users:
            return self.users[sender_id]
        if sender_id.isdigit() and 0 < int(sender_id) < 1_000_000:
            return "系统应用(%s)" % sender_id
        return sender_id

    # ---------------------------------------------------------------- 媒体保存
    def _is_safe_archive_media(self, rel_path: Any) -> bool:
        return archive_mod._is_safe_archive_media(rel_path, self.out_dir)

    def _save_media_meta(self, uid_tag: str, meta: Dict[str, Any], ts: int) -> Tuple[str, str]:
        src = self.media_index.resolve(
            size=int(meta.get("size") or 0),
            hashes=meta.get("hashes") or [],
            name=meta.get("name") or "",
            ts=ts,
            kind=meta.get("kind") or "",
        )
        if not src or not os.path.isfile(src):
            return "", ""
        sz = _safe_file_size(src)
        if self.max_media_bytes > 0 and sz > self.max_media_bytes:
            self.stats["media_skipped"] += 1
            return "", src
        out_name = wecom_media.normalize_target_filename(src, meta.get("name") or "", uid_tag)
        try:
            dst = wecom_media.copy_media_file(src, self.media_dir, out_name)
        except (OSError, ValueError) as exc:
            self._warn("复制企业微信媒体失败 (%s -> %s): %s" % (src, out_name, exc))
            return "", ""
        return os.path.relpath(dst, self.out_dir), src

    def _resolve_record_tree_media(
        self,
        uid: str,
        ts: int,
        rec: Any,
        prefix: str = "",
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[int]] = None,
    ) -> None:
        if depth >= max_depth or not isinstance(rec, dict):
            return
        rec_id = id(rec)
        if _seen is None:
            _seen = set()
        if rec_id in _seen:
            return
        next_seen = _seen | {rec_id}
        items = rec.get("items")
        if not isinstance(items, list):
            return
        for idx, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            idx_key = "%s%d" % (prefix, idx)
            if it.get("kind") == "record" and it.get("record"):
                self._resolve_record_tree_media(
                    uid,
                    ts,
                    it["record"],
                    prefix="%s_" % idx_key,
                    depth=depth + 1,
                    max_depth=max_depth,
                    _seen=next_seen,
                )
            meta = it.pop("media_meta", None)
            if meta:
                rel_p, _src = self._save_media_meta("%s_r%s" % (_uid_tag(uid), idx_key), meta, ts)
                if rel_p:
                    it["media_path"] = rel_p
                    self.stats["media_ok"] += 1
                else:
                    self.stats["media_miss"] += 1

    def _merge_record_media(
        self,
        new_rec: Any,
        old_rec: Any,
        depth: int = 0,
        max_depth: int = 16,
        _seen: Optional[Set[Tuple[int, int]]] = None,
    ) -> bool:
        if depth >= max_depth or not isinstance(new_rec, dict) or not isinstance(old_rec, dict):
            return False
        pair_id = (id(new_rec), id(old_rec))
        if _seen is None:
            _seen = set()
        if pair_id in _seen:
            return False
        next_seen = _seen | {pair_id}
        new_items = new_rec.get("items")
        old_items = old_rec.get("items")
        if not isinstance(new_items, list) or not isinstance(old_items, list):
            return False
        changed = False
        for new_it, old_it in zip(new_items, old_items):
            if not isinstance(new_it, dict) or not isinstance(old_it, dict):
                continue
            if new_it.get("kind") != old_it.get("kind"):
                continue
            if new_it.get("kind") == "record":
                if self._merge_record_media(
                    new_it.get("record"),
                    old_it.get("record"),
                    depth=depth + 1,
                    max_depth=max_depth,
                    _seen=next_seen,
                ):
                    changed = True
            else:
                new_mp = str(new_it.get("media_path") or "").strip()
                old_mp = str(old_it.get("media_path") or "").strip()
                if not new_mp and old_mp and self._is_safe_archive_media(old_mp):
                    new_it["media_path"] = old_mp
                    changed = True
        return changed

    def _find_existing_uid(self, uid: str, legacy_uid: str = "") -> str:
        if self.cur.execute("SELECT 1 FROM messages WHERE uid=?", (uid,)).fetchone():
            return uid
        if legacy_uid and legacy_uid != uid and legacy_uid not in self._claimed_legacy_uids:
            if self.cur.execute("SELECT 1 FROM messages WHERE uid=?", (legacy_uid,)).fetchone():
                self._claimed_legacy_uids.add(legacy_uid)
                return legacy_uid
        return ""

    def _process_new_or_upgrade_row(
        self,
        source_tag: str,
        tbl: str,
        talker: str,
        talker_name: str,
        sender_id: str,
        ts: int,
        ctype: int,
        svrid: str,
        uid: str,
        raw_content: Any,
        raw_extra: Any,
        parsed_info: Optional[Dict[str, Any]] = None,
        parsed_fp: Optional[Tuple] = None,
    ) -> int:
        info = parsed_info if parsed_info is not None else wecom_parser.parse_message(ctype, raw_content, raw_extra)
        fp = (
            parsed_fp
            if parsed_fp is not None
            else _msg_fingerprint(
                talker, sender_id, ts, info["kind"],
                info["text"], info["quoted"], info["url"],
            )
        )

        upgrade_uid = ""
        if not svrid:
            bad_cands = self._bad_svr_uid_by_fp.get(fp)
            if bad_cands:
                upgrade_uid = bad_cands.pop(0)
        elif source_tag == "data":
            prof_cands = self._prof_uid_by_fp.get(fp)
            if prof_cands:
                upgrade_uid = prof_cands.pop(0)
            else:
                bad_cands = self._bad_svr_uid_by_fp.get(fp)
                if bad_cands:
                    upgrade_uid = bad_cands.pop(0)

        is_self = 1 if self.account.is_me(sender_id) else 0
        sname = self._display_sender(sender_id)

        is_media_kind = info["kind"] in ("image", "video", "file") or (
            info["kind"] in ("voice", "emoji") and bool(info.get("media_items"))
        )
        media_path, media_src = "", ""
        extra_json = ""
        if info["kind"] == "record" and info.get("record"):
            self._resolve_record_tree_media(uid, ts, info["record"])
            extra_json = json.dumps(info["record"], ensure_ascii=False)
        elif info.get("media_items"):
            for m_item in info["media_items"]:
                mp, ms = self._save_media_meta(_uid_tag(uid), m_item, ts)
                if mp:
                    media_path, media_src = mp, ms
                    break
                if ms and not media_src:
                    media_src = ms

        kept_old_media = False
        if upgrade_uid:
            old_row = self.cur.execute(
                "SELECT media_path, media_kind, extra FROM messages WHERE uid=?",
                (upgrade_uid,),
            ).fetchone()
            if old_row:
                if not media_path and old_row[0] and self._is_safe_archive_media(old_row[0]):
                    media_path = old_row[0]
                    kept_old_media = True
                if info["kind"] == "record" and isinstance(info.get("record"), dict) and old_row[2]:
                    try:
                        old_rec = json.loads(old_row[2])
                    except (TypeError, ValueError, RecursionError):
                        old_rec = None
                    if isinstance(old_rec, dict) and self._merge_record_media(info["record"], old_rec):
                        extra_json = json.dumps(info["record"], ensure_ascii=False)

        media_kind = info["kind"] if (media_path or is_media_kind) else ""
        fts_text = (info["text"] or "") + ("\n" + info["quoted"] if info.get("quoted") else "")

        if upgrade_uid:
            msg_rowid_row = self.cur.execute(
                "SELECT rowid FROM messages WHERE uid=?", (upgrade_uid,)
            ).fetchone()
            self.cur.execute(
                "UPDATE messages SET uid=?, talker_name=?, sender_name=?, local_type=?,"
                " kind=?, text=?, url=?, quoted=?, media_path=?, media_kind=?,"
                " src_table=?, extra=? WHERE uid=?",
                (
                    uid, talker_name, sname, ctype,
                    info["kind"], info["text"], info["url"], info["quoted"],
                    media_path, media_kind, "%s:%s" % (source_tag, tbl),
                    extra_json, upgrade_uid,
                ),
            )
            if msg_rowid_row:
                self._update_fts_row(int(msg_rowid_row[0]), upgrade_uid, uid, fts_text, talker_name)
            if kept_old_media:
                old_m = self.cur.execute(
                    "SELECT src, out, size, name FROM media WHERE uid=?",
                    (upgrade_uid,),
                ).fetchone()
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (upgrade_uid, upgrade_uid))
                abs_mp = os.path.join(self.out_dir, media_path)
                m_name = (old_m[3] if old_m and old_m[3] else os.path.basename(media_path))
                m_src = (old_m[0] if old_m else "")
                m_size = (
                    old_m[2] if old_m and old_m[2]
                    else _safe_file_size(abs_mp)
                )
                self.cur.execute(
                    "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (uid, uid, info["kind"], m_name, m_src, media_path, m_size, "ok"),
                )
            else:
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (upgrade_uid, upgrade_uid))
                if is_media_kind or media_path:
                    self._record_media_status(uid, info, media_path, media_src)
        else:
            self.cur.execute(
                "INSERT OR REPLACE INTO messages("
                "uid, talker, talker_name, sender, sender_name, is_self, ts, local_type,"
                "kind, text, url, quoted, media_path, media_kind, src_table, extra"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    uid, talker, talker_name, sender_id, sname, is_self, ts, ctype,
                    info["kind"], info["text"], info["url"], info["quoted"],
                    media_path, media_kind, "%s:%s" % (source_tag, tbl), extra_json,
                ),
            )
            msg_rowid = self.cur.lastrowid
            self.cur.execute(
                "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
                (msg_rowid, fts_text, talker_name, uid),
            )
            if is_media_kind or media_path:
                self._record_media_status(uid, info, media_path, media_src)

        if upgrade_uid:
            self._missing_media_uids.discard(upgrade_uid)
            self._run_media_miss_uids.discard(upgrade_uid)
        if is_media_kind and not media_path:
            self._missing_media_uids.add(uid)
        if source_tag != "prof":
            self._data_fp_total[fp] += 1
            self._prof_dedup_budget[fp] += 1
        if svrid:
            svr_key = (talker, svrid)
            self._seen_server_ids.add(svr_key)
            self._svrid_to_uid[svr_key] = uid
        if upgrade_uid:
            self.stats["upgraded"] += 1
            return 0
        self.stats["new"] += 1
        return 1

    # ---------------------------------------------------------------- 消息表扫描与入库
    def _ingest_db(self, db_path: str, source_tag: str, hints: Dict[str, str]) -> int:
        if not os.path.isfile(db_path):
            return 0
        if source_tag == "prof":
            self._prof_scanned = True
        shadow_suffixes = ("_content", "_segdir", "_segments", "_docsize", "_idx", "_data", "_config", "_stat")
        added = 0
        deferred_prof_rows: List[Tuple[str, str, str, str, int, int, str, str, str, Any, Any]] = []
        con = _open_ro(db_path)
        try:
            for tbl in _tables(con):
                if tbl.startswith("sqlite_") or any(tbl.endswith(s) for s in shadow_suffixes):
                    continue
                try:
                    sql_def = _table_sql(con, tbl)
                    if sql_def.upper().lstrip().startswith("CREATE VIRTUAL"):
                        continue
                    tcols = _cols(con, tbl)
                    conv_c = _pick_col(tcols, ("conversation_id", "conv_id", "session_id", "talker_id", "chat_id"))
                    sender_c = _pick_col(tcols, ("sender_id", "from_user", "sender", "talker"))
                    time_c = _pick_col(tcols, ("send_time", "create_time", "msg_time", "timestamp"))
                    content_c = _pick_col(tcols, ("content", "msg_content", "message_content", "body"))
                    if not (conv_c and sender_c and time_c and content_c):
                        continue
                    # 排除会话表（如 CONVERSATION 虽有 time 但无独立消息序列；确保表名含 message/msg）
                    if "message" not in tbl.lower() and tbl.upper() != "MESSAGE":
                        continue

                    msgid_c = _pick_col(tcols, ("message_id", "msg_id", "msgid", "local_id", "id"))
                    svrid_c = _pick_col(tcols, ("server_id", "svrid", "remote_id"))
                    ctype_c = _pick_col(tcols, ("content_type", "msg_type", "message_type", "type"))
                    extra_c = _pick_col(tcols, ("extra_content", "local_extra_content", "extra"))
                    tbl_tag = _table_tag(tbl)

                    select_cols = [
                        "rowid AS _rowid",
                        "%s AS _conv" % _quote_ident(conv_c),
                        "%s AS _sender" % _quote_ident(sender_c),
                        "%s AS _ts" % _quote_ident(time_c),
                        "%s AS _content" % _quote_ident(content_c),
                        ("%s AS _msgid" % _quote_ident(msgid_c)) if msgid_c else "rowid AS _msgid",
                        ("%s AS _svrid" % _quote_ident(svrid_c)) if svrid_c else "'' AS _svrid",
                        ("%s AS _ctype" % _quote_ident(ctype_c)) if ctype_c else "0 AS _ctype",
                        ("%s AS _extra" % _quote_ident(extra_c)) if extra_c else "NULL AS _extra",
                    ]
                    query = "SELECT %s FROM %s ORDER BY %s ASC, rowid ASC" % (
                        ", ".join(select_cols), _quote_ident(tbl), _quote_ident(time_c)
                    )
                    src_cur = con.execute(query)
                except (sqlite3.Error, ValueError) as exc:
                    self._warn("扫描消息表失败 (%s / %s): %s" % (db_path, tbl, exc))
                    continue

                while True:
                    try:
                        row = src_cur.fetchone()
                    except sqlite3.Error as exc:
                        self._warn("读取消息表失败 (%s / %s): %s" % (db_path, tbl, exc))
                        break
                    if row is None:
                        break
                    raw_conv = str(row["_conv"] or "").strip()
                    if not raw_conv:
                        continue
                    if source_tag == "prof":
                        talker = (
                            self._prof_conv_to_talker.get(raw_conv)
                            or self.num_to_talker.get(raw_conv, raw_conv)
                        )
                    else:
                        talker = self.num_to_talker.get(raw_conv, raw_conv)
                    self._register_talker_tokens(talker)
                    talker_name = self.conv_names.get(talker) or self._resolve_talker_name(talker, "", hints)
                    self.conv_names[talker] = talker_name

                    sender_id = str(row["_sender"] or "").strip()
                    ts = _normalize_wecom_ts(row["_ts"])
                    if ts <= 0:
                        continue

                    try:
                        ctype = int(row["_ctype"] or 0)
                    except (TypeError, ValueError):
                        ctype = 0

                    svrid = _valid_server_id(row["_svrid"])
                    valid_msgid = _valid_server_id(row["_msgid"])
                    msgid_part = valid_msgid if valid_msgid else ("r%s" % row["_rowid"])

                    uid = (
                        "wecom:%s:svr:%s" % (talker, svrid)
                        if svrid
                        else "wecom:%s:%s:%s:%s" % (source_tag, tbl_tag, talker, msgid_part)
                    )
                    legacy_uid = (
                        ""
                        if svrid
                        else "wecom:%s:%s:%s" % (source_tag, talker, str(row["_msgid"] or row["_rowid"]))
                    )
                    svr_key = (talker, svrid)

                    if svrid and svr_key in self._seen_server_ids:
                        target_uid = self._svrid_to_uid.get(svr_key, uid)
                        need_backfill = target_uid in self._missing_media_uids
                        if source_tag == "prof" or need_backfill:
                            info = wecom_parser.parse_message(ctype, row["_content"], row["_extra"])
                            if source_tag == "prof":
                                fp = _msg_fingerprint(
                                    talker, sender_id, ts, info["kind"],
                                    info["text"], info["quoted"], info["url"],
                                )
                                self._prof_fp_counts[fp] += 1
                                if not target_uid.startswith("wecom:prof:") and self._prof_dedup_budget[fp] > 0:
                                    self._prof_dedup_budget[fp] -= 1
                            if need_backfill:
                                self._try_backfill_media(target_uid, info, ts)
                        self.stats["dup"] += 1
                        continue

                    existing_uid = self._find_existing_uid(uid, legacy_uid)
                    if existing_uid:
                        need_backfill = existing_uid in self._missing_media_uids
                        if source_tag == "prof" or need_backfill:
                            info = wecom_parser.parse_message(ctype, row["_content"], row["_extra"])
                            if source_tag == "prof":
                                fp = _msg_fingerprint(
                                    talker, sender_id, ts, info["kind"],
                                    info["text"], info["quoted"], info["url"],
                                )
                                self._prof_fp_counts[fp] += 1
                                if not existing_uid.startswith("wecom:prof:") and self._prof_dedup_budget[fp] > 0:
                                    self._prof_dedup_budget[fp] -= 1
                            if need_backfill:
                                self._try_backfill_media(existing_uid, info, ts)
                        if svrid:
                            self._seen_server_ids.add(svr_key)
                            self._svrid_to_uid.setdefault(svr_key, existing_uid)
                        self.stats["dup"] += 1
                        continue

                    if source_tag == "prof":
                        deferred_prof_rows.append((
                            tbl, talker, talker_name, sender_id, ts, ctype,
                            svrid, uid, legacy_uid, row["_content"], row["_extra"],
                        ))
                        continue

                    added += self._process_new_or_upgrade_row(
                        source_tag, tbl, talker, talker_name, sender_id, ts, ctype,
                        svrid, uid, row["_content"], row["_extra"],
                    )

            # prof 第二阶段：确定性命中已扣完主库预算后，再对剩余行按指纹预算去重并入库
            for (
                tbl, talker, talker_name, sender_id, ts, ctype,
                svrid, uid, legacy_uid, raw_content, raw_extra,
            ) in deferred_prof_rows:
                svr_key = (talker, svrid)
                if svrid and svr_key in self._seen_server_ids:
                    target_uid = self._svrid_to_uid.get(svr_key, uid)
                    need_backfill = target_uid in self._missing_media_uids
                    info = wecom_parser.parse_message(ctype, raw_content, raw_extra)
                    fp = _msg_fingerprint(
                        talker, sender_id, ts, info["kind"],
                        info["text"], info["quoted"], info["url"],
                    )
                    self._prof_fp_counts[fp] += 1
                    if need_backfill:
                        self._try_backfill_media(target_uid, info, ts)
                    self.stats["dup"] += 1
                    continue

                existing_uid = self._find_existing_uid(uid, legacy_uid)
                if existing_uid:
                    need_backfill = existing_uid in self._missing_media_uids
                    info = wecom_parser.parse_message(ctype, raw_content, raw_extra)
                    fp = _msg_fingerprint(
                        talker, sender_id, ts, info["kind"],
                        info["text"], info["quoted"], info["url"],
                    )
                    self._prof_fp_counts[fp] += 1
                    if need_backfill:
                        self._try_backfill_media(existing_uid, info, ts)
                    if svrid:
                        self._seen_server_ids.add(svr_key)
                        self._svrid_to_uid.setdefault(svr_key, existing_uid)
                    self.stats["dup"] += 1
                    continue

                info = wecom_parser.parse_message(ctype, raw_content, raw_extra)
                fp = _msg_fingerprint(
                    talker, sender_id, ts, info["kind"],
                    info["text"], info["quoted"], info["url"],
                )
                self._prof_fp_counts[fp] += 1
                if self._prof_dedup_budget[fp] > 0:
                    self._prof_dedup_budget[fp] -= 1
                    self.stats["dup"] += 1
                    continue

                added += self._process_new_or_upgrade_row(
                    source_tag, tbl, talker, talker_name, sender_id, ts, ctype,
                    svrid, uid, raw_content, raw_extra, parsed_info=info, parsed_fp=fp,
                )
        finally:
            con.close()
        return added

    def _try_backfill_media(self, target_uid: str, info: Dict[str, Any], ts: int) -> None:
        if target_uid not in self._missing_media_uids:
            return
        if info["kind"] not in _MEDIA_KINDS:
            return
        media_items = info.get("media_items") or []
        if not media_items:
            return
        media_path, media_src = "", ""
        for m_item in media_items:
            mp, ms = self._save_media_meta(_uid_tag(target_uid), m_item, ts)
            if mp:
                media_path, media_src = mp, ms
                break
            if ms and not media_src:
                media_src = ms
        if media_path:
            self.cur.execute(
                "UPDATE messages SET media_path=?, media_kind=? WHERE uid=?",
                (media_path, info["kind"], target_uid),
            )
            self._record_media_status(target_uid, info, media_path, media_src)
            self._missing_media_uids.discard(target_uid)
            if target_uid in self._run_media_miss_uids:
                self._run_media_miss_uids.discard(target_uid)
                self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)
        elif media_src:
            old_m = self.cur.execute(
                "SELECT status FROM media WHERE uid=?", (target_uid,)
            ).fetchone()
            if not old_m or old_m[0] != "skipped":
                self._record_media_status(target_uid, info, "", media_src)
            if target_uid in self._run_media_miss_uids:
                self._run_media_miss_uids.discard(target_uid)
                self.stats["media_miss"] = max(0, self.stats["media_miss"] - 1)

    def _record_media_status(self, uid: str, info: Dict[str, Any],
                             media_path: str, media_src: str) -> None:
        if media_path:
            self.stats["media_ok"] += 1
            m_status = "ok"
            m_name = os.path.basename(media_path)
            m_out = media_path
            abs_mp = os.path.join(self.out_dir, media_path)
            m_size = _safe_file_size(abs_mp)
        elif media_src:
            m_status = "skipped"
            m_name = os.path.basename(media_src)
            m_out = ""
            m_size = _safe_file_size(media_src)
        else:
            self.stats["media_miss"] += 1
            self._run_media_miss_uids.add(uid)
            m_status = "missing"
            m_name = info.get("title") or ""
            m_out = ""
            m_size = 0
        self.cur.execute(
            "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (uid, uid, info["kind"], m_name, media_src, m_out, m_size, m_status),
        )

    def _delete_fts_row(self, msg_rowid: int, uid: str) -> None:
        row = self.cur.execute(
            "SELECT uid FROM msg_fts WHERE rowid=?", (msg_rowid,)
        ).fetchone()
        if row and row[0] == uid:
            self.cur.execute("DELETE FROM msg_fts WHERE rowid=?", (msg_rowid,))
        else:
            self.cur.execute("DELETE FROM msg_fts WHERE uid=?", (uid,))

    def _update_fts_row(self, msg_rowid: int, old_uid: str, new_uid: str,
                        fts_text: str, talker_name: str) -> None:
        row = self.cur.execute(
            "SELECT uid FROM msg_fts WHERE rowid=?", (msg_rowid,)
        ).fetchone()
        if row:
            self.cur.execute("DELETE FROM msg_fts WHERE rowid=?", (msg_rowid,))
        if not row or row[0] != old_uid:
            self.cur.execute("DELETE FROM msg_fts WHERE uid=?", (old_uid,))
            if new_uid != old_uid:
                self.cur.execute("DELETE FROM msg_fts WHERE uid=?", (new_uid,))
        self.cur.execute(
            "INSERT INTO msg_fts(rowid, text, talker_name, uid) VALUES(?,?,?,?)",
            (msg_rowid, fts_text, talker_name, new_uid),
        )

    def _heal_legacy_prof_duplicates(self) -> None:
        """清理存量 archive.db 中已被正式 svr 记录覆盖的孤立 wecom:prof:* 重复行。"""
        if not self._prof_scanned:
            return
        prof_rows = self.cur.execute(
            "SELECT rowid, uid, talker, sender, ts, kind, text, quoted, url, media_path, media_kind, extra"
            " FROM messages WHERE uid LIKE 'wecom:prof:%' ORDER BY ts ASC, rowid ASC"
        ).fetchall()
        if not prof_rows:
            return

        svr_by_fp: Dict[Tuple, List[Tuple[str, str, str, str]]] = defaultdict(list)
        for s_uid, talker, sender, ts, kind, text, quoted, url, s_mpath, s_mkind, s_extra in self.cur.execute(
            "SELECT uid, talker, sender, ts, kind, text, quoted, url, media_path, media_kind, extra"
            " FROM messages WHERE uid LIKE 'wecom:%:svr:%' ORDER BY ts ASC, rowid ASC"
        ):
            s_uid_s = str(s_uid or "")
            if ":svr:" not in s_uid_s or not _valid_server_id(s_uid_s.split(":svr:", 1)[1]):
                continue
            fp = _msg_fingerprint(talker, sender, int(ts or 0), kind, text, quoted, url)
            svr_by_fp[fp].append((s_uid_s, str(s_mpath or ""), str(s_mkind or ""), str(s_extra or "")))

        prof_by_fp: Dict[Tuple, List[Tuple]] = defaultdict(list)
        for row in prof_rows:
            fp = _msg_fingerprint(row[2], row[3], int(row[4] or 0), row[5], row[6], row[7], row[8])
            prof_by_fp[fp].append(row)

        for fp, p_list in prof_by_fp.items():
            matches = svr_by_fp.get(fp)
            if not matches:
                continue
            expected_prof = max(0, self._prof_fp_counts[fp] - self._data_fp_total[fp])
            excess = len(p_list) - expected_prof
            if excess <= 0:
                continue
            for p_rowid, p_uid, talker, sender, ts, kind, text, quoted, url, p_mpath, p_mkind, p_extra in p_list[:excess]:
                if not matches:
                    break
                s_uid, s_mpath, s_mkind, s_extra = matches.pop(0)
                if not s_mpath and p_mpath and self._is_safe_archive_media(p_mpath):
                    new_mkind = s_mkind or p_mkind or kind
                    self.cur.execute(
                        "UPDATE messages SET media_path=?, media_kind=? WHERE uid=?",
                        (p_mpath, new_mkind, s_uid),
                    )
                    old_m = self.cur.execute(
                        "SELECT name, src, out, size FROM media WHERE uid=?", (p_uid,)
                    ).fetchone()
                    abs_mp = os.path.join(self.out_dir, p_mpath)
                    m_name = old_m[0] if old_m and old_m[0] else os.path.basename(p_mpath)
                    m_src = old_m[1] if old_m else ""
                    m_size = (
                        old_m[3] if old_m and old_m[3]
                        else _safe_file_size(abs_mp)
                    )
                    self.cur.execute(
                        "INSERT OR REPLACE INTO media(id, uid, kind, name, src, out, size, status)"
                        " VALUES(?,?,?,?,?,?,?,?)",
                        (s_uid, s_uid, kind, m_name, m_src, p_mpath, m_size, "ok"),
                    )
                if kind == "record" and p_extra and s_extra:
                    try:
                        p_rec = json.loads(p_extra)
                        s_rec = json.loads(s_extra)
                    except (TypeError, ValueError, RecursionError):
                        p_rec, s_rec = None, None
                    if isinstance(p_rec, dict) and isinstance(s_rec, dict):
                        if self._merge_record_media(s_rec, p_rec):
                            self.cur.execute(
                                "UPDATE messages SET extra=? WHERE uid=?",
                                (json.dumps(s_rec, ensure_ascii=False), s_uid),
                            )
                self.cur.execute("DELETE FROM messages WHERE rowid=?", (int(p_rowid),))
                self.cur.execute("DELETE FROM media WHERE uid=? OR id=?", (p_uid, p_uid))
                self._delete_fts_row(int(p_rowid), str(p_uid))

    def _sync_talker_names(self) -> None:
        """会话名更新或回填时，同步刷新 messages 与 msg_fts 中的 talker_name。"""
        for tk, nm in self.conv_names.items():
            if not nm or nm == tk:
                continue
            rows = self.cur.execute(
                "SELECT rowid, uid, text, quoted FROM messages"
                " WHERE talker=? AND (talker_name IS NULL OR talker_name != ?)",
                (tk, nm),
            ).fetchall()
            if not rows:
                continue
            for msg_rowid, uid, mtext, mquoted in rows:
                fts_text = (mtext or "") + ("\n" + mquoted if mquoted else "")
                self._update_fts_row(int(msg_rowid), str(uid), str(uid), fts_text, nm)
            self.cur.execute(
                "UPDATE messages SET talker_name=?"
                " WHERE talker=? AND (talker_name IS NULL OR talker_name != ?)",
                (nm, tk, nm),
            )

    def _rebuild_sessions(self) -> None:
        latest_names: Dict[str, str] = {}
        for tk, tname in self.cur.execute(
            "SELECT talker, talker_name FROM messages"
            " WHERE talker_name IS NOT NULL AND talker_name != '' AND talker_name != talker"
            " ORDER BY ts DESC, rowid DESC"
        ):
            if tk not in latest_names:
                latest_names[tk] = tname

        agg = self.cur.execute(
            "SELECT talker, COUNT(*),"
            " COALESCE(MIN(CASE WHEN ts > 0 THEN ts END), 0),"
            " COALESCE(MAX(CASE WHEN ts > 0 THEN ts END), 0)"
            " FROM messages GROUP BY talker"
        ).fetchall()
        self.cur.execute("DELETE FROM sessions")
        for tk, cnt, first_ts, last_ts in agg:
            conv_nm = self.conv_names.get(tk, "")
            sname = conv_nm if (conv_nm and conv_nm != tk) else (latest_names.get(tk) or tk)
            self.cur.execute(
                "INSERT OR REPLACE INTO sessions(talker, name, msg_count, first_ts, last_ts)"
                " VALUES(?,?,?,?,?)",
                (tk, sname, cnt, first_ts, last_ts),
            )

    def run(self) -> Dict[str, int]:
        data_msg = os.path.join(self.dec, "data", "message.db")
        prof_msg = os.path.join(self.dec, "profile", "Messages1", "Info.db")
        if not os.path.isfile(data_msg) and not os.path.isfile(prof_msg):
            raise SystemExit("找不到解密后的企业微信消息库（%s 或 %s）" % (data_msg, prof_msg))

        try:
            self.load_contacts()
            self.load_sessions()
            archive_mod.ensure_fts_aligned(self.cur)
            hints = self.account.conv_name_hints()

            # 先入主库 data/message.db，再用 profile/Messages1/Info.db 补齐最新未落主库的消息
            self._ingest_db(data_msg, "data", hints)
            self._ingest_db(prof_msg, "prof", hints)

            self._heal_legacy_prof_duplicates()
            self._sync_talker_names()
            self._rebuild_sessions()
            self.cur.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('platform', 'wecom')")
            self.cur.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('wxid', ?)", (self.account.vid,))
            self.cur.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('profile_id', ?)", (self.account.profile_id,))
            self.cur.execute(
                "INSERT OR REPLACE INTO meta(k, v) VALUES('built_at', ?)",
                (datetime.datetime.now().isoformat(timespec="seconds"),),
            )
            self.con.commit()
            return self.stats
        except BaseException:
            self.con.rollback()
            raise

    def export_jsonl(self, path: str, limit: int = 0) -> int:
        return archive_mod.Builder.export_jsonl(self, path, limit=limit)  # type: ignore[arg-type]

    def export_markdown(self, path: str) -> int:
        sessions = list(self.con.execute(
            "SELECT talker, name, msg_count, first_ts, last_ts FROM sessions ORDER BY last_ts DESC"
        ))
        with archive_mod.atomic_write_file(path, mode=0o600) as f:
            f.write("# 企业微信聊天归档（账号 %s）\n\n" % self.account.vid)
            f.write("导出时间：%s\n\n" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
            for talker, name, cnt, first, last in sessions:
                f.write("\n## %s（%d 条）\n\n" % (md_single_line(name or talker), cnt))
                f.write("时间范围：%s ~ %s\n\n" % (
                    archive_mod._safe_fmt_ts(first, "%Y-%m-%d", fallback="未知"),
                    archive_mod._safe_fmt_ts(last, "%Y-%m-%d", fallback="未知"),
                ))
                prev_day = None
                for ts, sender, is_self, _kind, text, url, quoted, mpath in self.con.execute(
                        "SELECT ts, sender_name, is_self, kind, text, url, quoted, media_path"
                        " FROM messages WHERE talker=? ORDER BY ts", (talker,)):
                    day = archive_mod._safe_fmt_ts(ts, "%Y-%m-%d", fallback="未知")
                    if day != prev_day:
                        f.write("\n### %s\n\n" % day)
                        prev_day = day
                    when = archive_mod._safe_fmt_ts(ts, "%H:%M", fallback="未知")
                    who = md_single_line("我" if is_self else (sender or "对方"))
                    text_safe = md_single_line(text)
                    line = "- `%s` **%s**：%s" % (when, who, text_safe)
                    if quoted:
                        line += "（引用：%s）" % md_single_line(quoted)
                    safe_url = md_safe_url(url)
                    if safe_url and safe_url not in text_safe:
                        line += " <%s>" % safe_url
                    if mpath and archive_mod._is_safe_archive_media(mpath, self.out_dir):
                        line += " → %s" % md_inline_code(mpath)
                    f.write(line + "\n")
        return len(sessions)

    def close(self) -> None:
        if getattr(self, "_closed", True):
            return
        self._closed = True
        try:
            self.con.rollback()
        except sqlite3.Error:
            pass
        self.con.close()
