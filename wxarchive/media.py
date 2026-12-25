"""微信 4.x 媒体文件解密（.dat 图片、视频、文件、语音）。

图片（V2 格式，4.1.x 主流，三段式布局）
----------------------------------------
    offset 0              6   魔数  07 08 56 32 08 07      (\x07\x08V2\x08\x07)
    offset 6              4   AES 段明文长度 aes_size（LE u32，> 0；常规为 1024，极小图可 < 1024 且未必 16 对齐）
    offset 10             4   XOR 段长度 xor_size（LE u32，大图封顶 1 MiB，极小图可为 0）
    offset 14             1   控制字节（实测 0x01）
    offset 15             C   第 1 段：AES-128-ECB + PKCS#7 填充密文，C = (aes_size // 16 + 1) * 16
    offset 15+C           R   第 2 段：中间未加密明文段 raw_mid（原图 > 1024 B + 1 MiB 时 R > 0）
    offset len-xor_size   M   第 3 段：末尾单字节 XOR 混淆段（M = xor_size）

    校验式：file_size >= 15 + C + xor_size（且 xor_size == 0 时 file_size == 15 + C）
            第 1 段解密后末尾 pad_len = C - aes_size 字节必为 PKCS#7 填充 bytes([pad_len]) * pad_len

密钥是**账号级**的、可以离线派生，不需要微信进程在线：

    code    = kvcomm 文件名里 key_<code>_… 的第一个数字
    aes_key = MD5(f"{code}{wxid}").hexdigest()[:16]   # 16 个 ASCII 字符
    xor_key = (code >> shift) & 0xFF 首个非零值（shift = 0..3，全零时为 0）

注意 aes_key 取的是 **hex 字符串的前 16 个字符**，不是解码后的 8 字节——
这一点搞错会得到「第一块看着像图片头、整张图打不开」的假成功。

视频与文件
----------
实测 macOS 4.1.15：``msg/video/<YYYY-MM>/<md5>.mp4`` 是**明文**，封面 ``<md5>_thumb.jpg``
也是明文；``msg/file/<YYYY-MM>/<文件名>`` 同样是明文，只是文件名可能被重命名。
"""
from __future__ import annotations

import ctypes
import datetime
import errno
import filecmp
import hashlib
import io
import math
import os
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

from Crypto.Cipher import AES

from .paths import clean_wxid

MAGIC = {
    b"\xff\xd8\xff": "jpg",
    b"\x89PNG\r\n\x1a\n": "png",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"wxgf": "wxgf",
}
V2_SIG = b"\x07\x08V2\x08\x07"
V1_SIG = b"\x07\x08V1\x08\x07"
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX32_FULL = re.compile(r"^[0-9a-f]{32}$")
_JPEG_FIRST_MARKERS = frozenset(range(0xE0, 0xF0)) | {0xDB, 0xFE, 0xC0, 0xC2, 0xC4}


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
    xor = 0
    for shift in range(4):
        b = (code >> shift) & 0xFF
        if b:
            xor = b
            break
    return MediaKey(aes=aes, xor=xor, code=code, wxid=wxid)


def _is_safe_single_segment(name) -> bool:
    return (
        isinstance(name, str)
        and bool(name)
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
    )


def _validate_output_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or any(ord(c) < 0x20 for c in name)
    ):
        raise ValueError("非法输出文件名: %r" % (name,))
    return name


def _open_regular_ro(path: str) -> int:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise OSError("非法路径: %r" % (path,))
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("非本地常规文件: %r" % (path,))
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_regular_bytes(path: str, limit: Optional[int] = None) -> bytes:
    fd = _open_regular_ro(path)
    with os.fdopen(fd, "rb") as fh:
        return fh.read() if limit is None else fh.read(limit)


def _atomic_write_bytes(dst: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        fd = -1
        os.replace(tmp_path, dst)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _v2_files(account, limit: int = 12) -> List[str]:
    out = []
    if not os.path.isdir(account.attach_dir):
        return out
    for base, _, files in os.walk(account.attach_dir):
        for f in files:
            if f.endswith(".dat"):
                p = os.path.join(base, f)
                if not _is_safe_regular_file(p, account.attach_dir):
                    continue
                try:
                    if _read_regular_bytes(p, 6) == V2_SIG:
                        out.append(p)
                        if len(out) >= limit:
                            return out
                except OSError:
                    continue
    return out


def _test_key(sample: str, key: MediaKey) -> bool:
    try:
        head = _read_regular_bytes(sample, 15 + 16)
    except OSError:
        return False
    if len(head) < 31 or head[:6] != V2_SIG:
        return False
    aes_size = struct.unpack("<I", head[6:10])[0]
    if aes_size == 0:
        return False
    pt = AES.new(key.aes, AES.MODE_ECB).decrypt(head[15:31])
    return detect_ext(pt[:min(aes_size, 16)]) != "bin"


def derive_media_key(account) -> Optional[MediaKey]:
    """从 kvcomm 文件名里的全部非零 code + wxid 派生，并用真实文件验证。"""
    codes = list(account.media_codes()) if hasattr(account, "media_codes") else []
    if not codes:
        code = account.media_code()
        if code:
            codes.append(code)
    # 兜底：账号目录名里也可能带数字段
    for m in re.finditer(r"(?<!\d)\d{6,20}(?!\d)", account.wxid):
        try:
            val = int(m.group(0))
        except ValueError:
            continue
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
        return _read_regular_bytes(path, 6) == V2_SIG
    except OSError:
        return False


def detect_ext(data: bytes) -> str:
    for magic, ext in MAGIC.items():
        if data.startswith(magic):
            return ext
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return "bin"


def decrypt_dat(path: str, key: Optional[MediaKey] = None) -> Tuple[bytes, str]:
    """返回 (明文, 扩展名)。不支持的文件原样返回。"""
    data = _read_regular_bytes(path)

    if data[:6] == V2_SIG:
        if key is None:
            raise ValueError("V2 .dat 需要 MediaKey")
        if len(data) < 31:
            raise ValueError("V2 .dat 长度不足: %d" % len(data))
        aes_size, xor_size = struct.unpack("<II", data[6:14])
        if aes_size == 0:
            raise ValueError("V2 .dat aes_size 不能为 0")
        aes_ct_len = (aes_size // 16 + 1) * 16
        aes_end = 15 + aes_ct_len
        if aes_end + xor_size > len(data):
            raise ValueError(
                "V2 .dat 段长度异常: aes_size=%d xor_size=%d len=%d"
                % (aes_size, xor_size, len(data))
            )
        if xor_size == 0 and aes_end != len(data):
            raise ValueError(
                "V2 .dat 含未声明尾字节: aes_size=%d xor_size=%d len=%d"
                % (aes_size, xor_size, len(data))
            )
        dec_aes = AES.new(key.aes, AES.MODE_ECB).decrypt(data[15:aes_end])
        pad_len = aes_ct_len - aes_size
        if dec_aes[aes_size:] != bytes([pad_len]) * pad_len:
            raise ValueError("V2 .dat PKCS#7 填充校验失败")
        aes_part = dec_aes[:aes_size]
        raw_mid = data[aes_end : len(data) - xor_size]
        if xor_size:
            xor_table = bytes(i ^ (key.xor & 0xFF) for i in range(256))
            xor_part = data[len(data) - xor_size :].translate(xor_table)
        else:
            xor_part = b""
        pt = aes_part + raw_mid + xor_part
        return pt, detect_ext(pt)

    if data[:6] == V1_SIG:  # 老版本：V1 用固定 key，这里保留识别能力
        return data, "bin"

    # V0：整文件单字节 XOR，用完整图像头反推 key 并防止误判
    if len(data) >= 8:
        k_png = data[0] ^ 0x89
        if bytes(b ^ k_png for b in data[:8]) == b"\x89PNG\r\n\x1a\n":
            pt = bytes(b ^ k_png for b in data)
            return pt, detect_ext(pt)
    if len(data) >= 6:
        k_gif = data[0] ^ ord("G")
        if bytes(b ^ k_gif for b in data[:6]) in (b"GIF87a", b"GIF89a"):
            pt = bytes(b ^ k_gif for b in data)
            return pt, detect_ext(pt)
        k_jpg = data[0] ^ 0xFF
        if (
            bytes(b ^ k_jpg for b in data[:3]) == b"\xff\xd8\xff"
            and (data[3] ^ k_jpg) in _JPEG_FIRST_MARKERS
        ):
            seg_len = ((data[4] ^ k_jpg) << 8) | (data[5] ^ k_jpg)
            if 2 <= seg_len <= len(data) - 4:
                pt = bytes(b ^ k_jpg for b in data)
                return pt, detect_ext(pt)
    if len(data) >= 12:
        k_webp = data[0] ^ ord("R")
        if (bytes(b ^ k_webp for b in data[:4]) == b"RIFF"
                and bytes(b ^ k_webp for b in data[8:12]) == b"WEBP"):
            pt = bytes(b ^ k_webp for b in data)
            return pt, detect_ext(pt)
    return data, detect_ext(data)


def inspect_v2_expected_image(
    src_path: str, key: Optional[MediaKey]
) -> Optional[Tuple[str, int]]:
    """轻量读取 V2 .dat 前 31 字节与文件总长，返回 (预期扩展名, 预期完整明文字节数) 或 None。"""
    if key is None or not src_path:
        return None
    try:
        fd = _open_regular_ro(src_path)
        with os.fdopen(fd, "rb") as fh:
            src_size = os.fstat(fh.fileno()).st_size
            head = fh.read(31)
    except OSError:
        return None
    if len(head) < 31 or head[:6] != V2_SIG:
        return None
    aes_size, xor_size = struct.unpack("<II", head[6:14])
    if aes_size == 0:
        return None
    aes_ct_len = (aes_size // 16 + 1) * 16
    aes_end = 15 + aes_ct_len
    if aes_end + xor_size > src_size:
        return None
    if xor_size == 0 and aes_end != src_size:
        return None
    try:
        pt0 = AES.new(key.aes, AES.MODE_ECB).decrypt(head[15:31])
    except ValueError:
        return None
    ext = detect_ext(pt0[:min(aes_size, 16)])
    if ext == "bin":
        return None
    expected_size = src_size - 15 - (aes_ct_len - aes_size)
    return ext, expected_size


def has_valid_image_structure(path: str) -> bool:
    """快速核验已落盘直显图片的文件头与尾部结束标记/容器长度，识别截断损坏产物。"""
    if not path:
        return False
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp"):
        return False
    try:
        fd = _open_regular_ro(path)
        with os.fdopen(fd, "rb") as fh:
            file_size = os.fstat(fh.fileno()).st_size
            head = fh.read(16)
            if ext == ".png":
                if file_size < 20 or not head.startswith(b"\x89PNG\r\n\x1a\n"):
                    return False
                fh.seek(file_size - 12)
                return fh.read(12) == b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
            if ext in (".jpg", ".jpeg"):
                if file_size < 4 or not head.startswith(b"\xff\xd8\xff"):
                    return False
                pos = file_size
                tail = b""
                while pos > 0:
                    chunk_size = min(4096, pos)
                    pos -= chunk_size
                    fh.seek(pos)
                    chunk = fh.read(chunk_size)
                    stripped = chunk.rstrip(b"\x00")
                    if stripped:
                        tail = stripped[-2:]
                        if len(tail) == 1 and pos > 0:
                            fh.seek(pos - 1)
                            tail = fh.read(1) + tail
                        break
                return tail == b"\xff\xd9"
            if ext == ".gif":
                if file_size < 7 or not (head.startswith(b"GIF87a") or head.startswith(b"GIF89a")):
                    return False
                fh.seek(file_size - 1)
                return fh.read(1) == b"\x3b"
            if ext == ".webp":
                if file_size < 16 or head[:4] != b"RIFF" or head[8:12] != b"WEBP":
                    return False
                riff_size = struct.unpack("<I", head[4:8])[0]
                return 8 + riff_size <= file_size
    except OSError:
        return False
    return False


def _split_abs_parts(p: str) -> List[str]:
    norm = p.replace(os.altsep, os.sep) if os.altsep else p
    return [seg for seg in norm.split(os.sep) if seg and seg != "."]


def _is_safe_regular_file(path: str, root_dir: str) -> bool:
    """校验 path 为 root_dir 内部（不含任何软链接跳板）的常规文件。"""
    if not isinstance(path, str) or not isinstance(root_dir, str):
        return False
    if not path or not root_dir or "\x00" in path or "\x00" in root_dir:
        return False
    if path.endswith(os.sep) or (os.altsep and path.endswith(os.altsep)):
        return False
    raw_norm = path.replace(os.altsep, os.sep) if os.altsep else path
    if ".." in raw_norm.split(os.sep):
        return False
    try:
        if not os.path.isdir(root_dir):
            return False
        real_root = os.path.realpath(root_dir)
        if not os.path.isdir(real_root):
            return False
        abs_root = os.path.abspath(root_dir)
        raw_abs_path = path if os.path.isabs(path) else os.path.join(os.getcwd(), path)
    except OSError:
        return False

    abs_root_parts = _split_abs_parts(abs_root)
    real_root_parts = _split_abs_parts(real_root)
    path_parts = _split_abs_parts(raw_abs_path)

    rel_parts: Optional[List[str]] = None
    if len(path_parts) > len(abs_root_parts) and path_parts[:len(abs_root_parts)] == abs_root_parts:
        rel_parts = path_parts[len(abs_root_parts):]
    elif len(path_parts) > len(real_root_parts) and path_parts[:len(real_root_parts)] == real_root_parts:
        rel_parts = path_parts[len(real_root_parts):]
    else:
        for i in range(1, len(path_parts)):
            prefix = os.sep + os.sep.join(path_parts[:i])
            try:
                if os.path.realpath(prefix) == real_root:
                    rel_parts = path_parts[i:]
                    break
            except OSError:
                continue

    if not rel_parts:
        return False

    use_dir_fd = (
        os.open in getattr(os, "supports_dir_fd", set())
        and hasattr(os, "O_NOFOLLOW")
    )
    if use_dir_fd:
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        cur_fd = -1
        try:
            cur_fd = os.open(real_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            for seg in rel_parts[:-1]:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
            file_fd = os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
            try:
                st = os.fstat(file_fd)
                if not stat.S_ISREG(st.st_mode):
                    return False
            finally:
                os.close(file_fd)
        except OSError:
            return False
        finally:
            if cur_fd >= 0:
                try:
                    os.close(cur_fd)
                except OSError:
                    pass
    else:
        cur = real_root
        try:
            for seg in rel_parts[:-1]:
                cur = os.path.join(cur, seg)
                st = os.lstat(cur)
                if not stat.S_ISDIR(st.st_mode):
                    return False
            cur = os.path.join(cur, rel_parts[-1])
            st = os.lstat(cur)
            if not stat.S_ISREG(st.st_mode):
                return False
        except OSError:
            return False

    try:
        real_path = os.path.realpath(path)
        if os.path.commonpath([real_root, real_path]) != real_root:
            return False
    except (ValueError, OSError):
        return False
    return True


def _find_hevc_payload_offsets(data: bytes) -> List[int]:
    """扫描 Annex-B 3/4 字节起始码，优先返回紧跟合法 HEVC 参数集/关键帧 NAL 头的载荷偏移。"""
    first_any: Optional[int] = None
    first_hevc: Optional[int] = None
    pos = 0
    n = len(data)
    while pos < n:
        idx = data.find(b"\x00\x00\x01", pos)
        if idx < 0:
            break
        payload_off = idx + 3
        if first_any is None:
            first_any = payload_off
        if payload_off < n:
            nal_b0 = data[payload_off]
            if (nal_b0 & 0x80) == 0 and ((nal_b0 >> 1) & 0x3F) in (32, 33, 34, 19, 20):
                first_hevc = payload_off
                break
        pos = payload_off
    offsets: List[int] = []
    if first_hevc is not None:
        offsets.append(first_hevc)
    if first_any is not None and first_any not in offsets:
        offsets.append(first_any)
    return offsets


def wxgf_to_image(data: bytes, out_path_noext: str, timeout: int = 15) -> Optional[str]:
    """wxgf 是微信自研容器，里面是 HEVC。有 ffmpeg 就抽首帧。"""
    if shutil.which("ffmpeg") is None:
        return None
    offsets = _find_hevc_payload_offsets(data)
    if not offsets:
        return None
    png = out_path_noext + ".png"
    existed_before = os.path.lexists(png)
    parent_dir = os.path.dirname(os.path.abspath(out_path_noext))
    os.makedirs(parent_dir, mode=0o700, exist_ok=True)

    def _safe_rm(p: str) -> None:
        if p and os.path.lexists(p):
            try:
                os.unlink(p)
            except OSError:
                pass

    for payload_off in offsets:
        hevc_tmp = ""
        png_tmp = ""
        try:
            hevc_fd, hevc_tmp = tempfile.mkstemp(prefix=".wxgf_", suffix=".hevc", dir=parent_dir)
            try:
                os.fchmod(hevc_fd, 0o600)
                with os.fdopen(hevc_fd, "wb") as f:
                    f.write(b"\x00\x00\x00\x01")
                    f.write(data[payload_off:])
                hevc_fd = -1
            finally:
                if hevc_fd >= 0:
                    try:
                        os.close(hevc_fd)
                    except OSError:
                        pass
            png_fd, png_tmp = tempfile.mkstemp(prefix=".wxgf_", suffix=".png", dir=parent_dir)
            try:
                os.fchmod(png_fd, 0o600)
            finally:
                os.close(png_fd)

            r = subprocess.run(
                [
                    "ffmpeg", "-nostdin", "-y", "-loglevel", "error",
                    "-threads", "1", "-protocol_whitelist", "file",
                    "-f", "hevc", "-i", hevc_tmp, "-frames:v", "1", png_tmp,
                ],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
            )
            if (
                r.returncode == 0
                and not os.path.islink(png_tmp)
                and os.path.isfile(png_tmp)
                and os.path.getsize(png_tmp) > 0
            ):
                os.chmod(png_tmp, 0o600)
                os.replace(png_tmp, png)
                png_tmp = ""
                return png
        except (subprocess.SubprocessError, OSError):
            pass
        finally:
            _safe_rm(hevc_tmp)
            _safe_rm(png_tmp)
    if not existed_before:
        _safe_rm(png)
    return None


def save_image(src: str, out_dir: str, key: Optional[MediaKey],
               name: Optional[str] = None) -> Optional[str]:
    """解密一张图并落到 out_dir，返回路径；损坏或不可解密文件安全返回 None。"""
    if name is not None:
        _validate_output_name(name)
    try:
        data, ext = decrypt_dat(src, key)
    except (OSError, ValueError, struct.error):
        return None
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    if name is not None:
        stem = name
    else:
        cand_stem = os.path.splitext(os.path.basename(src))[0]
        if cand_stem and not cand_stem.startswith("."):
            try:
                stem = _validate_output_name(cand_stem)
            except ValueError:
                stem = hashlib.md5(data).hexdigest()[:16]
        else:
            stem = hashlib.md5(data).hexdigest()[:16]
    if ext == "wxgf":
        tmp = os.path.join(out_dir, stem)
        conv = wxgf_to_image(data, tmp)
        if conv:
            return conv
        # 没有 ffmpeg：退化为原始 wxgf（浏览器看不了，但数据保住了）
        path = tmp + ".wxgf"
        _atomic_write_bytes(path, data)
        return path
    path = os.path.join(out_dir, "%s.%s" % (stem, ext))
    _atomic_write_bytes(path, data)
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


def _image_variant_tier(path_or_name: str) -> int:
    """统一图片画质等级：0=高清(_h.dat/_h)，1=标准原图(.dat/Rec原图等)，2=缩略图(_t.dat/_t)。"""
    base = os.path.basename(path_or_name or "").lower()
    if base.endswith("_h.dat") or base.endswith("_h"):
        return 0
    if base.endswith("_t.dat") or base.endswith("_t"):
        return 2
    return 1


def _resolve_chat_attach_dir(account, talker: str) -> str:
    chat_root = account.chat_attach_dir(talker)
    if not os.path.isdir(chat_root) and talker and HEX32_FULL.match(talker):
        attach_dir = getattr(account, "attach_dir", "")
        if attach_dir:
            fallback = os.path.join(attach_dir, talker)
            if os.path.isdir(fallback):
                return fallback
    return chat_root


class ChatImageIndex:
    """单轮归档内按会话目录惰性构建的安全图片 .dat 文件索引（跳过 Rec 子目录）。"""

    def __init__(self) -> None:
        self._by_root: Dict[str, Dict[str, List[str]]] = {}

    def get(self, chat_root: str, filename: str) -> List[str]:
        idx = self._by_root.get(chat_root)
        if idx is None:
            idx = {}
            if chat_root and os.path.isdir(chat_root):
                for base, dirs, files in os.walk(chat_root):
                    if "Rec" in dirs:
                        dirs.remove("Rec")
                    for fn in files:
                        if not fn.endswith(".dat"):
                            continue
                        p = os.path.join(base, fn)
                        if _is_safe_regular_file(p, chat_root):
                            idx.setdefault(fn, []).append(p)
            self._by_root[chat_root] = idx
        return idx.get(filename) or []


def find_image_variants(account, talker: str, ts: int,
                        packed_hex: List[str],
                        index: Optional[ChatImageIndex] = None) -> List[str]:
    """返回同一张图的候选文件（按质量从高到低：_h > 原图 > _t）。"""
    if not packed_hex:
        return []
    hashes: List[str] = []
    seen_h = set()
    for h in packed_hex:
        nh = (h or "").strip().lower()
        if not _is_safe_single_segment(nh) or nh in seen_h:
            continue
        seen_h.add(nh)
        hashes.append(nh)
    if not hashes:
        return []

    chat_root = _resolve_chat_attach_dir(account, talker)
    if not os.path.isdir(chat_root):
        return []

    names: List[str] = []
    hash_order: Dict[str, int] = {}
    for h_idx, h in enumerate(hashes):
        for suffix in ("_h", "", "_t"):
            name = h + suffix + ".dat"
            if name not in hash_order:
                hash_order[name] = h_idx
                names.append(name)

    cands: List[str] = []
    month_img = os.path.join(chat_root, _month_dir(ts), "Img")
    if os.path.isdir(month_img):
        for name in names:
            p = os.path.join(month_img, name)
            if _is_safe_regular_file(p, month_img) and _is_safe_regular_file(p, chat_root):
                cands.append(p)

    need_fallback = (
        not os.path.isdir(month_img)
        or not cands
        or min(_image_variant_tier(p) for p in cands) > 0
    )
    if need_fallback:
        if index is not None:
            for name in names:
                cands.extend(index.get(chat_root, name))
        else:
            name_set = set(names)
            for base2, dirs, files in os.walk(chat_root):
                if "Rec" in dirs:
                    dirs.remove("Rec")
                file_set = set(files)
                for name in name_set:
                    if name in file_set:
                        p = os.path.join(base2, name)
                        if _is_safe_regular_file(p, chat_root):
                            cands.append(p)

    return sorted(
        set(cands),
        key=lambda p: (_image_variant_tier(p), hash_order.get(os.path.basename(p), 999999), p),
    )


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
    candidates: List[Tuple[str, str]] = []
    seen_cands = set()
    for n in names:
        if not _is_safe_single_segment(n):
            continue
        if n.lower().endswith((".mp4", ".mov")):
            stem = os.path.splitext(n)[0]
            if n not in seen_cands:
                seen_cands.add(n)
                candidates.append((n, stem))
        else:
            for ext in (".mp4", ".mov"):
                vn = n + ext
                if vn not in seen_cands:
                    seen_cands.add(vn)
                    candidates.append((vn, n))
    if not candidates:
        return None, None

    def _find_thumb(base_dir: str, stem: str, use_index: bool = False) -> Optional[str]:
        for t in ("%s_thumb.jpg" % stem, "%s.jpg" % stem):
            tp = os.path.join(base_dir, t)
            if use_index:
                if index is not None and index.has_path(tp):
                    return tp
            else:
                if _is_safe_regular_file(tp, account.video_dir):
                    return tp
        return None

    # 优先检查当月目录
    month_dir = os.path.join(account.video_dir, _month_dir(ts))
    if os.path.isdir(month_dir):
        for vid_name, stem in candidates:
            src = os.path.join(month_dir, vid_name)
            if _is_safe_regular_file(src, account.video_dir):
                return src, _find_thumb(month_dir, stem, use_index=False)

    if index is not None:
        for vid_name, stem in candidates:
            paths = index.get(vid_name)
            if paths:
                src = paths[0]
                return src, _find_thumb(os.path.dirname(src), stem, use_index=True)
        return None, None

    # 无 index 时单次遍历 account.video_dir
    cand_set = {vid_name for vid_name, _ in candidates}
    hits: Dict[str, str] = {}
    if os.path.isdir(account.video_dir):
        for base, _, files in os.walk(account.video_dir):
            file_set = set(files)
            for vid_name in cand_set:
                if vid_name not in hits and vid_name in file_set:
                    src = os.path.join(base, vid_name)
                    if _is_safe_regular_file(src, account.video_dir):
                        hits[vid_name] = src
            if len(hits) == len(cand_set):
                break
    for vid_name, stem in candidates:
        src = hits.get(vid_name)
        if src:
            return src, _find_thumb(os.path.dirname(src), stem, use_index=False)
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


_CLONE_NOFOLLOW = 0x0001
_CLONE_NOOWNERCOPY = 0x0002
_LIBC_CLONEFILE = None
_LIBC_CLONEFILE_CHECKED = False


def _get_clonefile_func():
    global _LIBC_CLONEFILE, _LIBC_CLONEFILE_CHECKED
    if _LIBC_CLONEFILE_CHECKED:
        return _LIBC_CLONEFILE
    _LIBC_CLONEFILE_CHECKED = True
    if sys.platform != "darwin":
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = getattr(libc, "clonefile", None)
        if fn is None:
            return None
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
        fn.restype = ctypes.c_int
        _LIBC_CLONEFILE = fn
    except OSError:
        _LIBC_CLONEFILE = None
    return _LIBC_CLONEFILE


def _darwin_clonefile(src: str, dst: str) -> int:
    """调用 macOS libc.clonefile 创建写时复制独立副本；返回 0 成功，否则返回 errno 正整数。"""
    fn = _get_clonefile_func()
    if fn is None:
        return errno.ENOSYS
    ctypes.set_errno(0)
    rc = fn(os.fsencode(src), os.fsencode(dst), _CLONE_NOFOLLOW | _CLONE_NOOWNERCOPY)
    if rc == 0:
        return 0
    err = ctypes.get_errno()
    return err if err else errno.EIO


def _try_clonefile_atomic(
    src: str, out_dir: str, dst: str, src_st: os.stat_result
) -> bool:
    """优先使用 macOS APFS clonefile 克隆至同目录独占随机临时文件并收敛 0o600 后原子发布。"""
    if sys.platform != "darwin":
        return False
    for _ in range(8):
        tmp_path = os.path.join(out_dir, ".tmp_%s" % secrets.token_hex(12))
        if os.path.lexists(tmp_path):
            continue
        err = _darwin_clonefile(src, tmp_path)
        if err == errno.EEXIST:
            continue
        if err != 0:
            return False
        tmp_fd = -1
        try:
            tmp_fd = os.open(
                tmp_path,
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0),
            )
            tmp_st = os.fstat(tmp_fd)
            if (
                not stat.S_ISREG(tmp_st.st_mode)
                or os.path.samestat(src_st, tmp_st)
                or tmp_st.st_size != src_st.st_size
            ):
                raise OSError("clonefile result validation failed")
            os.fchmod(tmp_fd, 0o600)
            os.close(tmp_fd)
            tmp_fd = -1
            os.replace(tmp_path, dst)
            return True
        except OSError:
            if tmp_fd >= 0:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
            return False
    return False


def copy_media(src: str, out_dir: str, name: str) -> str:
    _validate_output_name(name)
    src_fd = _open_regular_ro(src)
    try:
        src_st = os.fstat(src_fd)
        os.makedirs(out_dir, mode=0o700, exist_ok=True)
        dst = os.path.join(out_dir, name)
        try:
            dst_st = os.lstat(dst)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None and stat.S_ISREG(dst_st.st_mode):
            if os.path.samestat(src_st, dst_st):
                if dst_st.st_nlink == 1:
                    os.chmod(dst, 0o600)
                    return dst
                # 硬链接指向源端时绝不 chmod，转为独立写时复制/流式拷贝断开硬链接
            elif dst_st.st_size == src_st.st_size and filecmp.cmp(src, dst, shallow=False):
                os.chmod(dst, 0o600)
                return dst

        if _try_clonefile_atomic(src, out_dir, dst, src_st):
            return dst

        os.lseek(src_fd, 0, os.SEEK_SET)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=out_dir)
        try:
            os.fchmod(tmp_fd, 0o600)
            with os.fdopen(src_fd, "rb") as sf, os.fdopen(tmp_fd, "wb") as df:
                src_fd = -1
                tmp_fd = -1
                shutil.copyfileobj(sf, df, 65536)
            os.replace(tmp_path, dst)
        except Exception:
            if tmp_fd >= 0:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return dst
    finally:
        if src_fd >= 0:
            try:
                os.close(src_fd)
            except OSError:
                pass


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
                        stem = os.path.splitext(f)[0]
                        low_stem = stem.lower()
                        key = stem[:-2] if (low_stem.endswith("_h") or low_stem.endswith("_t")) else stem
                        slot["img"].setdefault(key, []).append(p)
                    elif cat == "V":
                        stem = os.path.splitext(f)[0]
                        low_stem = stem.lower()
                        if low_stem.endswith("_t") or low_stem.endswith("_thumb"):
                            continue
                        slot["vid"].setdefault(stem, []).append(p)
                    elif cat == "F":
                        stem = os.path.splitext(f)[0]
                        key = parts[5] if len(parts) >= 6 else stem
                        slot["file"].setdefault(key, []).append(p)
                        self.by_file_name.setdefault((tmd5, f), p)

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
                        stem = os.path.splitext(f)[0]
                        key = stem[:-2] if stem.lower().endswith("_b") else stem
                        bslot[key] = p

        if decrypted_dir:
            self._load_hardlink(account, decrypted_dir)

    def _load_hardlink(self, account, decrypted_dir: str) -> None:
        import sqlite3
        hl_db = os.path.join(decrypted_dir, "hardlink", "hardlink.db")
        if not _is_safe_regular_file(hl_db, decrypted_dir):
            return
        con = None
        try:
            uri = "file:" + quote(os.path.abspath(hl_db), safe="/") + "?mode=ro"
            try:
                con = sqlite3.connect(uri, uri=True)
                dir2id = {r[0]: r[1] for r in con.execute("select rowid, username from dir2id")}
            except sqlite3.OperationalError:
                if con is not None:
                    try:
                        con.close()
                    except Exception:  # noqa: BLE001
                        pass
                    con = None
                con = sqlite3.connect(uri + "&immutable=1", uri=True)
                dir2id = {r[0]: r[1] for r in con.execute("select rowid, username from dir2id")}
            for md5, fname, d1, d2 in con.execute(
                    "select md5, file_name, dir1, dir2 from image_hardlink_info_v4"):
                try:
                    u1, u2 = dir2id.get(d1), dir2id.get(d2)
                    if not md5:
                        continue
                    if not (
                        _is_safe_single_segment(u1)
                        and _is_safe_single_segment(u2)
                        and _is_safe_single_segment(fname)
                    ):
                        continue
                    md5_key = str(md5).strip().lower()
                    if not md5_key:
                        continue
                    img_dir = os.path.join(account.attach_dir, u1, u2, "Img")
                    p = os.path.join(img_dir, fname)
                    bucket = self.hardlink_img.get(md5_key)
                    if _is_safe_regular_file(p, account.attach_dir):
                        if bucket is None:
                            bucket = []
                            self.hardlink_img[md5_key] = bucket
                        bucket.append(p)
                        low_fn = fname.lower()
                        if low_fn.endswith("_h.dat") or low_fn.endswith("_t.dat"):
                            stem = fname[:-6]
                        elif low_fn.endswith(".dat"):
                            stem = fname[:-4]
                        else:
                            stem = ""
                        if stem:
                            for sib_name in (stem + "_h.dat", stem + ".dat", stem + "_t.dat"):
                                sib_p = os.path.join(img_dir, sib_name)
                                if _is_safe_regular_file(sib_p, account.attach_dir):
                                    bucket.append(sib_p)
                except (TypeError, ValueError, OSError):
                    continue
        except Exception:  # noqa: BLE001
            pass
        finally:
            for md5_key, paths in list(self.hardlink_img.items()):
                self.hardlink_img[md5_key] = sorted(
                    set(paths), key=lambda x: (_image_variant_tier(x), x)
                )
            if con is not None:
                try:
                    con.close()
                except Exception:  # noqa: BLE001
                    pass

    def find_hardlink_images(self, md5s) -> List[str]:
        """按候选 md5 列表查询 hardlink.db 图片路径，去重并按画质等级稳定排序。"""
        if not md5s:
            return []
        first_order: Dict[str, int] = {}
        seen_m = set()
        order_idx = 0
        for raw_m in md5s:
            m = (raw_m or "").strip().lower()
            if not m or m in seen_m:
                continue
            seen_m.add(m)
            for p in self.hardlink_img.get(m) or ():
                if p not in first_order:
                    first_order[p] = order_idx
            order_idx += 1
        return sorted(
            first_order.keys(),
            key=lambda p: (_image_variant_tier(p), first_order[p], p),
        )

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
        ranked: Dict[str, Tuple[int, int, str]] = {}
        if slot:
            for k in (idx_key, dataid):
                if k and k in slot["img"]:
                    for p in slot["img"][k]:
                        key = (_image_variant_tier(p), 0, p)
                        if p not in ranked or key < ranked[p]:
                            ranked[p] = key
                    break
        for p in self.find_hardlink_images(md5s):
            key = (_image_variant_tier(p), 1, p)
            if p not in ranked or key < ranked[p]:
                ranked[p] = key
        if bslot:
            for k in (idx_key, dataid):
                if k and k in bslot:
                    p = bslot[k]
                    tier = 2 if ranked else _image_variant_tier(p)
                    key = (tier, 2, p)
                    if p not in ranked or key < ranked[p]:
                        ranked[p] = key
                    break
        return [p for p, _ in sorted(ranked.items(), key=lambda kv: kv[1])]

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
        if title and not _is_safe_single_segment(title):
            return None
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
            return self.by_file_name.get((talker_md5, title))
        return None
