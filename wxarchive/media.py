"""微信 4.x 媒体文件解密（.dat 图片、视频、文件、语音）。

图片（V2 格式，4.1.x 主流）
--------------------------
    offset 0   6   魔数  07 08 56 32 08 07      (\x07\x08V2\x08\x07)
    offset 6   4   AES 段长度（LE u32，实测 1024）
    offset 10  4   XOR 段长度（LE u32）
    offset 14  1   标志位（实测 0x01）
    offset 15  N   AES-128-ECB 加密的图片头部
    offset 15+N 16 分隔尾（版本相关常量，跳过即可，不要硬编码）
    之后       M   单字节 XOR 混淆的剩余部分

    校验式：file_size == 15 + aes_size + 16 + xor_size

密钥是**账号级**的、可以离线派生，不需要微信进程在线：

    code    = kvcomm 文件名里 key_<code>_… 的第一个数字
    aes_key = MD5(f"{code}{wxid}").hexdigest()[:16]   # 16 个 ASCII 字符
    xor_key = code & 0xFF

注意 aes_key 取的是 **hex 字符串的前 16 个字符**，不是解码后的 8 字节——
这一点搞错会得到「第一块看着像图片头、整张图打不开」的假成功。

视频与文件
----------
实测 macOS 4.1.15：``msg/video/<YYYY-MM>/<md5>.mp4`` 是**明文**，封面 ``<md5>_thumb.jpg``
也是明文；``msg/file/<YYYY-MM>/<文件名>`` 同样是明文，只是文件名可能被重命名。
"""
from __future__ import annotations

import datetime
import hashlib
import io
import math
import os
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from Crypto.Cipher import AES

MAGIC = {
    b"\xff\xd8\xff": "jpg",
    b"\x89PNG\r\n\x1a\n": "png",
    b"GIF8": "gif",
    b"wxgf": "wxgf",
}
V2_SIG = b"\x07\x08V2\x08\x07"
V1_SIG = b"\x07\x08V1\x08\x07"
HEX32 = re.compile(r"[0-9a-f]{32}")


@dataclass
class MediaKey:
    aes: bytes          # 16 字节 ASCII
    xor: int            # 单字节异或 key
    code: int
    wxid: str

    def __repr__(self) -> str:  # 不要把 key 打进日志
        return "MediaKey(code=%d, aes=%s…, xor=0x%02x)" % (
            self.code, self.aes[:4].decode("ascii", "ignore"), self.xor)


# ---------------------------------------------------------------- 密钥派生

def _derive(code: int, wxid: str) -> MediaKey:
    aes = hashlib.md5(("%d%s" % (code, wxid)).encode()).hexdigest()[:16].encode()
    return MediaKey(aes=aes, xor=code & 0xFF, code=code, wxid=wxid)


def clean_wxid(wxid: str) -> str:
    """wxid_xxx_1234 -> wxid_xxx（多段后缀要剥掉）。"""
    parts = wxid.split("_")
    return "_".join(parts[:2]) if wxid.startswith("wxid_") and len(parts) >= 3 else wxid


def _v2_files(account, limit: int = 12) -> List[str]:
    out = []
    if not os.path.isdir(account.attach_dir):
        return out
    for base, _, files in os.walk(account.attach_dir):
        for f in files:
            if f.endswith(".dat"):
                p = os.path.join(base, f)
                try:
                    with open(p, "rb") as fh:
                        if fh.read(6) == V2_SIG:
                            out.append(p)
                            if len(out) >= limit:
                                return out
                except OSError:
                    continue
    return out


def _test_key(sample: str, key: MediaKey) -> bool:
    try:
        with open(sample, "rb") as f:
            head = f.read(15 + 1024)
    except OSError:
        return False
    if len(head) < 31 or head[:6] != V2_SIG:
        return False
    aes_size = struct.unpack("<I", head[6:10])[0]
    seg = head[15:15 + min(aes_size, 1024)]
    if len(seg) < 16:
        return False
    pt = AES.new(key.aes, AES.MODE_ECB).decrypt(seg[:16])
    return any(pt.startswith(m) for m in MAGIC)


def derive_media_key(account) -> Optional[MediaKey]:
    """从 kvcomm 文件名里的全部非零 code + wxid 派生，并用真实文件验证。"""
    codes = list(account.media_codes()) if hasattr(account, "media_codes") else []
    if not codes:
        code = account.media_code()
        if code:
            codes.append(code)
    # 兜底：账号目录名里也可能带数字段
    for m in re.finditer(r"\d{6,}", account.wxid):
        val = int(m.group(0))
        if val > 0 and val not in codes:
            codes.append(val)

    samples = _v2_files(account)
    for c in codes:
        for wid in (clean_wxid(account.wxid), account.wxid):
            key = _derive(c, wid)
            if not samples:
                return key          # 没有样本时只能先信它
            if any(_test_key(s, key) for s in samples[:8]):
                return key
    return None


# ---------------------------------------------------------------- .dat 解密

def is_v2(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(6) == V2_SIG
    except OSError:
        return False


def detect_ext(data: bytes) -> str:
    for magic, ext in MAGIC.items():
        if data.startswith(magic):
            return ext
    return "bin"


def decrypt_dat(path: str, key: Optional[MediaKey] = None) -> Tuple[bytes, str]:
    """返回 (明文, 扩展名)。不支持的文件原样返回。"""
    with open(path, "rb") as f:
        data = f.read()

    if data[:6] == V2_SIG:
        if key is None:
            raise ValueError("V2 .dat 需要 MediaKey")
        if len(data) < 31:
            raise ValueError("V2 .dat 长度不足: %d" % len(data))
        aes_size, xor_size = struct.unpack("<II", data[6:14])
        if aes_size % 16 != 0 or 15 + aes_size + 16 > len(data):
            raise ValueError("V2 .dat 段长度异常: aes_size=%d len=%d" % (aes_size, len(data)))
        aes_part = AES.new(key.aes, AES.MODE_ECB).decrypt(data[15:15 + aes_size]) if aes_size else b""
        tail_start = 15 + aes_size + 16
        xor_part = bytes(b ^ key.xor for b in data[tail_start:tail_start + xor_size])
        pt = aes_part + xor_part
        return pt, detect_ext(pt)

    if data[:6] == V1_SIG:  # 老版本：V1 用固定 key，这里保留识别能力
        return data, "bin"

    # V0：整文件单字节 XOR，用完整图像头反推 key 并防止误判
    if len(data) >= 8:
        k_png = data[0] ^ 0x89
        if bytes(b ^ k_png for b in data[:8]) == b"\x89PNG\r\n\x1a\n":
            pt = bytes(b ^ k_png for b in data)
            return pt, detect_ext(pt)
        k_gif = data[0] ^ ord("G")
        if bytes(b ^ k_gif for b in data[:6]) in (b"GIF87a", b"GIF89a"):
            pt = bytes(b ^ k_gif for b in data)
            return pt, detect_ext(pt)
        k_jpg = data[0] ^ 0xFF
        if bytes(b ^ k_jpg for b in data[:3]) == b"\xff\xd8\xff" and 0xC0 <= (data[3] ^ k_jpg) <= 0xFE:
            pt = bytes(b ^ k_jpg for b in data)
            return pt, detect_ext(pt)
    return data, detect_ext(data)


def _is_safe_regular_file(path: str, root_dir: str) -> bool:
    """校验 path 为 root_dir 内部（不含任何软链接跳板）的常规文件。"""
    if not path or not root_dir or "\x00" in path or "\x00" in root_dir:
        return False
    if not os.path.isdir(root_dir):
        return False
    if os.path.islink(path):
        return False
    real_root = os.path.realpath(root_dir)
    abs_root = os.path.abspath(root_dir)
    abs_path = os.path.abspath(path)
    try:
        rel = os.path.relpath(abs_path, abs_root)
    except ValueError:
        return False
    if rel == "." or rel == ".." or rel.startswith(".." + os.sep):
        # 兼容 macOS /var -> /private/var 系统父级软链接：root_dir 未解引用而 path 已是 realpath
        try:
            rel_real = os.path.relpath(abs_path, real_root)
        except ValueError:
            return False
        if rel_real == "." or rel_real == ".." or rel_real.startswith(".." + os.sep):
            return False
        cur = real_root
        parts = rel_real.split(os.sep)
    else:
        cur = abs_root
        parts = rel.split(os.sep)
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return False
    real_path = os.path.realpath(abs_path)
    try:
        if os.path.commonpath([real_root, real_path]) != real_root:
            return False
    except ValueError:
        return False
    return os.path.isfile(real_path)


def wxgf_to_image(data: bytes, out_path_noext: str, timeout: int = 15) -> Optional[str]:
    """wxgf 是微信自研容器，里面是 HEVC。有 ffmpeg 就抽首帧。"""
    if shutil.which("ffmpeg") is None:
        return None
    idx = data.find(b"\x00\x00\x00\x01")
    if idx < 0:
        return None
    hevc = out_path_noext + ".hevc"
    png = out_path_noext + ".png"
    try:
        with open(hevc, "wb") as f:
            f.write(data[idx:])
        r = subprocess.run(
            ["ffmpeg", "-y", "-loglevel", "error", "-f", "hevc",
             "-i", hevc, "-frames:v", "1", png],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
        )
        if r.returncode == 0 and os.path.isfile(png) and os.path.getsize(png) > 0:
            return png
    except (subprocess.TimeoutExpired, OSError):
        pass
    finally:
        if os.path.exists(hevc):
            try:
                os.remove(hevc)
            except OSError:
                pass
    if os.path.exists(png):
        try:
            os.remove(png)
        except OSError:
            pass
    return None


def save_image(src: str, out_dir: str, key: Optional[MediaKey],
               name: Optional[str] = None) -> Optional[str]:
    """解密一张图并落到 out_dir，返回路径；损坏或不可解密文件安全返回 None。"""
    try:
        data, ext = decrypt_dat(src, key)
    except (OSError, ValueError, struct.error):
        return None
    os.makedirs(out_dir, exist_ok=True)
    stem = name or os.path.basename(src).split(".")[0]
    if ext == "wxgf":
        tmp = os.path.join(out_dir, stem)
        conv = wxgf_to_image(data, tmp)
        if conv:
            return conv
        # 没有 ffmpeg：退化为原始 wxgf（浏览器看不了，但数据保住了）
        path = tmp + ".wxgf"
        with open(path, "wb") as f:
            f.write(data)
        return path
    path = os.path.join(out_dir, "%s.%s" % (stem, ext))
    with open(path, "wb") as f:
        f.write(data)
    return path


# ---------------------------------------------------------------- 媒体定位

MAX_VALID_TS = 4102444800


def normalize_ts(raw_ts) -> int:
    """将各种异常原始时间戳安全归一化为秒级整数；无效或越界一律回退为 0。"""
    if raw_ts is None or isinstance(raw_ts, bool):
        return 0
    if isinstance(raw_ts, (int, float)):
        if isinstance(raw_ts, float) and (math.isnan(raw_ts) or math.isinf(raw_ts)):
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
            if math.isnan(f) or math.isinf(f):
                return 0
            ts = int(f)
    else:
        return 0
    if ts <= 0:
        return 0
    if ts > 10 ** 14:
        ts //= 1_000_000
    elif ts > 10 ** 11:
        ts //= 1_000
    if ts <= 0 or ts > MAX_VALID_TS:
        return 0
    try:
        datetime.datetime.fromtimestamp(ts)
    except (ValueError, OSError, OverflowError):
        return 0
    return ts


def _month_dir(ts: int) -> str:
    norm = normalize_ts(ts)
    if norm <= 0:
        return "0000-00"
    try:
        return datetime.datetime.fromtimestamp(norm).strftime("%Y-%m")
    except (ValueError, OSError, OverflowError):
        return "0000-00"


def find_image_variants(account, talker: str, ts: int,
                        packed_hex: List[str]) -> List[str]:
    """返回同一张图的候选文件（按质量从高到低：_h > 原图 > _t）。"""
    if not packed_hex:
        return []
    chat_root = account.chat_attach_dir(talker)
    base = os.path.join(chat_root, _month_dir(ts), "Img")
    cands: List[str] = []
    if not os.path.isdir(base):
        # 月份目录可能对不上，退到会话目录下搜索明确 Hash 文件名，但显式跳过 Rec 子目录
        base = chat_root
        if not os.path.isdir(base):
            return cands
    names = set()
    for h in packed_hex:
        if not h:
            continue
        for suffix in ("_h", "", "_t"):
            names.add(h + suffix + ".dat")
    if not names:
        return []
    for base2, dirs, files in os.walk(base):
        if "Rec" in dirs:
            dirs.remove("Rec")
        for name in names:
            if name in files:
                p = os.path.join(base2, name)
                if _is_safe_regular_file(p, chat_root):
                    cands.append(p)
    order = {"_h.dat": 0, ".dat": 1, "_t.dat": 2}
    return sorted(set(cands), key=lambda p: next(
        (v for k, v in order.items() if os.path.basename(p).endswith(k)), 9))


class MediaDirIndex:
    """单轮归档内对 video_dir / file_dir 按需惰性构建的安全常规文件索引。"""

    def __init__(self, root_dir: str):
        self.root_dir = root_dir
        self._loaded = False
        self._by_name: Dict[str, List[str]] = {}
        self._safe_paths: set = set()

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.root_dir or not os.path.isdir(self.root_dir):
            return
        for base, _dirs, files in os.walk(self.root_dir):
            for fn in files:
                p = os.path.join(base, fn)
                if _is_safe_regular_file(p, self.root_dir):
                    self._by_name.setdefault(fn, []).append(p)
                    self._safe_paths.add(p)

    def get(self, filename: str) -> List[str]:
        self._ensure_loaded()
        return self._by_name.get(filename) or []

    def has_path(self, path: str) -> bool:
        self._ensure_loaded()
        return path in self._safe_paths


def find_video(account, names, ts: int,
               index: Optional[MediaDirIndex] = None) -> Tuple[Optional[str], Optional[str]]:
    """names 可以是多个候选名：XML 里的 md5、packed_info_data 里的文件名。

    返回 (视频, 封面)。
    """
    if isinstance(names, str):
        names = [names]
    names = [
        n for n in names
        if n and n not in (".", "..") and "/" not in n and "\\" not in n and "\x00" not in n
    ]
    if not names:
        return None, None
    if index is not None:
        for md5 in names:
            for ext in (".mp4", ".mov"):
                paths = index.get(md5 + ext)
                if paths:
                    src = paths[0]
                    base = os.path.dirname(src)
                    for t in ("%s_thumb.jpg" % md5, "%s.jpg" % md5):
                        tp = os.path.join(base, t)
                        if index.has_path(tp):
                            return src, tp
                    return src, None
        return None, None
    for md5 in names:
        for base, _, files in os.walk(account.video_dir):
            for ext in (".mp4", ".mov"):
                if md5 + ext in files:
                    src = os.path.join(base, md5 + ext)
                    if not _is_safe_regular_file(src, account.video_dir):
                        continue
                    for t in ("%s_thumb.jpg" % md5, "%s.jpg" % md5):
                        tp = os.path.join(base, t)
                        if _is_safe_regular_file(tp, account.video_dir):
                            return src, tp
                    return src, None
    return None, None


def find_file(account, title: str, ts: int,
              index: Optional[MediaDirIndex] = None) -> Optional[str]:
    if (
        not title
        or title in (".", "..")
        or "/" in title
        or "\\" in title
        or "\x00" in title
    ):
        return None
    months = [_month_dir(ts)]
    for m in months:
        p = os.path.join(account.file_dir, m, title)
        if _is_safe_regular_file(p, account.file_dir):
            return p
    if index is not None:
        paths = index.get(title)
        return paths[0] if paths else None
    for base, _, files in os.walk(account.file_dir):
        if title in files:
            p = os.path.join(base, title)
            if _is_safe_regular_file(p, account.file_dir):
                return p
    return None


def copy_media(src: str, out_dir: str, name: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    dst = os.path.join(out_dir, name)
    if not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src):
        if os.path.exists(dst):
            os.chmod(dst, 0o644)
        shutil.copy2(src, dst)
        os.chmod(dst, 0o644)
    return dst


def guess_title_from_bytes(path: str) -> str:
    """语音/文件没有原始名时的兜底展示名。"""
    return os.path.basename(path)


HEX16 = re.compile(r"[0-9a-f]{16}")


def hex32_in(data: Optional[bytes]) -> List[str]:
    if not data:
        return []
    return HEX32.findall(data.decode("latin-1", "ignore"))


def hex16_in(data: Optional[bytes]) -> List[str]:
    if not data:
        return []
    return HEX16.findall(data.decode("latin-1", "ignore"))


class RecIndex:
    """精准索引合并转发媒体：Rec/<hex16>/（按序号路径）、RecTmp/Bubble、以及 hardlink.db。"""

    def __init__(self, account, decrypted_dir: str = ""):
        # (talker_md5, hex16) -> {"img": {key: [...]}, "vid": {key: [...]}, "file": {key: [...]}}
        self.by_slot: dict = {}
        self.by_file_name: dict = {}
        # (talker_md5, lid_str) -> {idx_key: path}
        self.by_bubble: dict = {}
        # md5 -> [path, ...]
        self.hardlink_img: dict = {}

        root = account.attach_dir
        if os.path.isdir(root):
            for base, _, files in os.walk(root):
                if not files:
                    continue
                rel = os.path.relpath(base, root)
                parts = rel.split(os.sep)
                if len(parts) < 5 or parts[2] != "Rec":
                    continue
                tmd5, h16, cat = parts[0], parts[3], parts[4]
                slot = self.by_slot.setdefault((tmd5, h16), {"img": {}, "vid": {}, "file": {}})
                for f in files:
                    p = os.path.join(base, f)
                    if not _is_safe_regular_file(p, root):
                        continue
                    if cat == "Img":
                        key = f[:-2] if f.endswith("_t") else f.split(".")[0]
                        slot["img"].setdefault(key, []).append(p)
                    elif cat == "V":
                        if f.endswith("_t"):
                            continue
                        key = f.split(".")[0]
                        slot["vid"].setdefault(key, []).append(p)
                    elif cat == "F":
                        key = parts[5] if len(parts) >= 6 else f.split(".")[0]
                        slot["file"].setdefault(key, []).append(p)
                        self.by_file_name.setdefault((tmd5, f), p)
                        self.by_file_name.setdefault(("", f), p)

        cache_root = getattr(account, "cache_dir", "")
        if cache_root and os.path.isdir(cache_root):
            for base, _, files in os.walk(cache_root):
                if not files:
                    continue
                parts = os.path.relpath(base, cache_root).split(os.sep)
                if len(parts) >= 6 and parts[1] == "Message" and parts[3] == "RecTmp" and parts[5] == "Bubble":
                    tmd5 = parts[2]
                    lid_str = parts[4].split("_")[0]
                    bslot = self.by_bubble.setdefault((tmd5, lid_str), {})
                    for f in files:
                        p = os.path.join(base, f)
                        if not _is_safe_regular_file(p, cache_root):
                            continue
                        key = f[:-2] if f.endswith("_b") else f.split(".")[0]
                        bslot[key] = p

        if decrypted_dir:
            self._load_hardlink(account, decrypted_dir)

    def _load_hardlink(self, account, decrypted_dir: str) -> None:
        import sqlite3
        hl_db = os.path.join(decrypted_dir, "hardlink", "hardlink.db")
        if not os.path.isfile(hl_db) or os.path.islink(hl_db):
            return
        con = None
        try:
            con = sqlite3.connect(hl_db)
            dir2id = {r[0]: r[1] for r in con.execute("select rowid, username from dir2id")}
            for md5, fname, d1, d2 in con.execute(
                    "select md5, file_name, dir1, dir2 from image_hardlink_info_v4"):
                u1, u2 = dir2id.get(d1), dir2id.get(d2)
                if not (md5 and fname and u1 and u2):
                    continue
                p = os.path.join(account.attach_dir, u1, u2, "Img", fname)
                if _is_safe_regular_file(p, account.attach_dir):
                    self.hardlink_img.setdefault(md5, []).append(p)
        except Exception:  # noqa: BLE001
            pass
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:  # noqa: BLE001
                    pass

    def get_slot(self, talker_md5: str, packed: bytes):
        for h16 in hex16_in(packed):
            slot = self.by_slot.get((talker_md5, h16))
            if slot is not None:
                return slot
        return None

    def get_bubble(self, talker_md5: str, lid: int):
        return self.by_bubble.get((talker_md5, str(lid)))

    def find_image(self, slot, bslot, idx_key: str, dataid: str = "",
                   md5s: Tuple[str, ...] = ()) -> List[str]:
        cands: List[str] = []
        if slot:
            for k in (idx_key, dataid):
                if k and k in slot["img"]:
                    cands.extend(slot["img"][k])
                    break
        if cands:
            return sorted(cands, key=lambda p: (1 if os.path.basename(p).endswith("_t") else 0, p))
        for m in md5s:
            if m and m in self.hardlink_img:
                return list(self.hardlink_img[m])
        if bslot:
            for k in (idx_key, dataid):
                if k and k in bslot:
                    return [bslot[k]]
        return []

    def find_video(self, slot, idx_key: str, dataid: str = "") -> Optional[str]:
        if not slot:
            return None
        for k in (idx_key, dataid):
            if k and k in slot["vid"]:
                for p in slot["vid"][k]:
                    if p.lower().endswith((".mp4", ".mov")):
                        return p
                return slot["vid"][k][0]
        return None

    def find_file(self, slot, talker_md5: str, idx_key: str, dataid: str = "",
                  title: str = "") -> Optional[str]:
        if slot:
            for k in (idx_key, dataid):
                if k and k in slot["file"]:
                    if title:
                        for p in slot["file"][k]:
                            if os.path.basename(p) == title:
                                return p
                    return slot["file"][k][0]
            if title:
                for paths in slot["file"].values():
                    for p in paths:
                        if os.path.basename(p) == title:
                            return p
        if title:
            return self.by_file_name.get((talker_md5, title)) or self.by_file_name.get(("", title))
        return None
