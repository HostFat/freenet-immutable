#!/usr/bin/env python3
"""
freenet-immutable.py — Zero-dependency Python 3 CLI for Freenet immutable sites.

License: LGPL-3.0-only
Repository: https://github.com/HostFat/freenet-immutable
Hive:       hive://EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/freenet-immutable

Features (using stock `fdev`, zero pip dependencies):
  1. `publish-immutable <DIR>` — Publish a content-addressed immutable website
     (zero signing keys, survives full network eviction).
  2. `freeze <CONTRACT_ID> --key <NAME_OR_PATH>` — Permanently freeze an existing
     Ed25519 website at the same URL by publishing version = u32::MAX (4294967295).
  3. `inspect <CONTRACT_ID>` — Detect MUTABLE, FROZEN (u32::MAX), or
     cryptographically VERIFIED IMMUTABLE sites.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import lzma
import os
import re
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

FROZEN_VERSION = 0xFFFFFFFF  # u32::MAX = 4294967295
MAX_METADATA_SIZE = 1024
MAX_STATE_SIZE = 50 * 1024 * 1024  # 50 MiB Freenet node hard limit

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_IMMUTABLE_WASM = SCRIPT_DIR / "prebuilt" / "immutable_web_container.wasm"

# =============================================================================
# 1. Pure-Python BLAKE3 (reference specification — zero dependencies)
# =============================================================================

_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _b3_g(s: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(
    cv: List[int], block_words: List[int], counter: int, block_len: int, flags: int
) -> List[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _MASK32, (counter >> 32) & _MASK32, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _b3_words(data: bytes) -> List[int]:
    if len(data) < 64:
        data = data + b"\x00" * (64 - len(data))
    return list(struct.unpack("<16I", data))


def _b3_chunk_output(chunk: bytes, chunk_counter: int) -> Tuple[List[int], List[int], int, int, int]:
    cv = list(_B3_IV)
    if not chunk:
        return cv, [0] * 16, chunk_counter, 0, _B3_CHUNK_START | _B3_CHUNK_END
    offset = 0
    blocks_compressed = 0
    total = len(chunk)
    while total - offset > 64:
        block = chunk[offset : offset + 64]
        flags = _B3_CHUNK_START if blocks_compressed == 0 else 0
        cv = _b3_compress(cv, _b3_words(block), chunk_counter, 64, flags)[:8]
        blocks_compressed += 1
        offset += 64
    last_block = chunk[offset:]
    flags = _B3_CHUNK_END | (_B3_CHUNK_START if blocks_compressed == 0 else 0)
    return cv, _b3_words(last_block), chunk_counter, len(last_block), flags


def blake3_hash(data: bytes) -> bytes:
    """Compute the standard 32-byte BLAKE3 digest."""
    if len(data) <= 1024:
        cv, bw, ctr, blen, flags = _b3_chunk_output(data, 0)
        out = _b3_compress(cv, bw, ctr, blen, flags | _B3_ROOT)[:8]
        return struct.pack("<8I", *out)

    cv_stack: List[List[int]] = []
    chunk_counter = 0
    offset = 0
    n = len(data)

    def push_cv(new_cv: List[int], total_chunks: int) -> None:
        while (total_chunks & 1) == 0:
            left = cv_stack.pop()
            new_cv = _b3_compress(list(_B3_IV), left + new_cv, 0, 64, _B3_PARENT)[:8]
            total_chunks >>= 1
        cv_stack.append(new_cv)

    while n - offset > 1024:
        cv, bw, ctr, blen, flags = _b3_chunk_output(data[offset : offset + 1024], chunk_counter)
        chunk_cv = _b3_compress(cv, bw, ctr, blen, flags)[:8]
        chunk_counter += 1
        push_cv(chunk_cv, chunk_counter)
        offset += 1024

    cv, bw, ctr, blen, flags = _b3_chunk_output(data[offset:], chunk_counter)
    cur_cv = _b3_compress(cv, bw, ctr, blen, flags)[:8]
    while len(cv_stack) > 1:
        left = cv_stack.pop()
        cur_cv = _b3_compress(list(_B3_IV), left + cur_cv, 0, 64, _B3_PARENT)[:8]
    left = cv_stack.pop()
    root = _b3_compress(list(_B3_IV), left + cur_cv, 0, 64, _B3_PARENT | _B3_ROOT)[:8]
    return struct.pack("<8I", *root)


# =============================================================================
# 2. Pure-Python Ed25519 (RFC 8032 — zero dependencies)
# =============================================================================

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ZERO = (0, 1, 1, 0)


def _ed_add(
    p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed_mul(pt: Tuple[int, int, int, int], s: int) -> Tuple[int, int, int, int]:
    res = _ED_ZERO
    cur = pt
    while s > 0:
        if s & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        s >>= 1
    return res


def _ed_encode_point(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, -1, _ED_P)
    x = (x * zi) % _ED_P
    y = (y * zi) % _ED_P
    y |= (x & 1) << 255
    return y.to_bytes(32, "little")


def _ed_decode_point(b: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(b) != 32:
        return None
    y_int = int.from_bytes(b, "little")
    sign = (y_int >> 255) & 1
    y = y_int & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def _ed_point_eq(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> bool:
    return (
        (p1[0] * p2[2] - p2[0] * p1[2]) % _ED_P == 0
        and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED_P == 0
    )


def _ed_expand_sk(sk: bytes) -> Tuple[int, bytes]:
    if len(sk) != 32:
        raise ValueError("Ed25519 signing key must be 32 bytes")
    h = hashlib.sha512(sk).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little"), h[32:]


def ed25519_public_key(sk: bytes) -> bytes:
    scalar, _ = _ed_expand_sk(sk)
    return _ed_encode_point(_ed_mul(_ED_B, scalar))


def ed25519_sign(sk: bytes, message: bytes) -> bytes:
    a, prefix = _ed_expand_sk(sk)
    pk = _ed_encode_point(_ed_mul(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pk: bytes, message: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    a_pt = _ed_decode_point(pk)
    r_pt = _ed_decode_point(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + message).digest(), "little") % _ED_L
    lhs = _ed_mul(_ED_B, s)
    rhs = _ed_add(r_pt, _ed_mul(a_pt, k))
    return _ed_point_eq(lhs, rhs)


# =============================================================================
# 3. Base58 (Bitcoin alphabet)
# =============================================================================

_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = bytearray()
    while n > 0:
        n, rem = divmod(n, 58)
        out.append(_B58_ALPHABET[rem])
    for byte in data:
        if byte == 0:
            out.append(_B58_ALPHABET[0])
        else:
            break
    out.reverse()
    return out.decode("ascii")


def b58_decode(text: str) -> bytes:
    n = 0
    for ch in text.encode("ascii"):
        if ch not in _B58_MAP:
            raise ValueError(f"Invalid Base58 character: {chr(ch)!r}")
        n = n * 58 + _B58_MAP[ch]
    pad = 0
    for ch in text:
        if ch == "1":
            pad += 1
        else:
            break
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return b"\x00" * pad + raw


# =============================================================================
# 4. Minimal CBOR Encoder / Decoder (compatible with Rust ciborium)
# =============================================================================

def _cbor_uint(major: int, val: int) -> bytes:
    prefix = major << 5
    if val < 24:
        return bytes([prefix | val])
    if val < 0x100:
        return bytes([prefix | 24, val])
    if val < 0x10000:
        return struct.pack(">BH", prefix | 25, val)
    if val < 0x100000000:
        return struct.pack(">BI", prefix | 26, val)
    return struct.pack(">BQ", prefix | 27, val)


def _cbor_tstr(text: str) -> bytes:
    b = text.encode("utf-8")
    return _cbor_uint(3, len(b)) + b


def encode_signed_metadata_cbor(version: int, signature: bytes) -> bytes:
    if len(signature) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes")
    parts = [
        _cbor_uint(5, 2),
        _cbor_tstr("version"),
        _cbor_uint(0, version),
        _cbor_tstr("signature"),
        _cbor_uint(4, 64),
    ]
    for byte in signature:
        parts.append(_cbor_uint(0, byte))
    return b"".join(parts)


def encode_immutable_metadata_cbor() -> bytes:
    # Matches Rust ciborium::ser::into_writer(&ImmutableWebMetadata { immutable: true, format: 1 })
    return (
        _cbor_uint(5, 2)
        + _cbor_tstr("immutable")
        + b"\xf5"  # CBOR true
        + _cbor_tstr("format")
        + _cbor_uint(0, 1)
    )


def _cbor_read_arg(buf: bytes, pos: int, ai: int) -> Tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        return buf[pos], pos + 1
    if ai == 25:
        return struct.unpack_from(">H", buf, pos)[0], pos + 2
    if ai == 26:
        return struct.unpack_from(">I", buf, pos)[0], pos + 4
    if ai == 27:
        return struct.unpack_from(">Q", buf, pos)[0], pos + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def cbor_decode(buf: bytes) -> Any:
    def _dec(pos: int) -> Tuple[Any, int]:
        if pos >= len(buf):
            raise ValueError("Truncated CBOR input")
        head = buf[pos]
        pos += 1
        major = head >> 5
        ai = head & 0x1F
        if major == 0:
            return _cbor_read_arg(buf, pos, ai)
        if major == 1:
            val, pos = _cbor_read_arg(buf, pos, ai)
            return -1 - val, pos
        if major == 2:
            ln, pos = _cbor_read_arg(buf, pos, ai)
            return buf[pos : pos + ln], pos + ln
        if major == 3:
            ln, pos = _cbor_read_arg(buf, pos, ai)
            return buf[pos : pos + ln].decode("utf-8"), pos + ln
        if major == 4:
            ln, pos = _cbor_read_arg(buf, pos, ai)
            arr = []
            for _ in range(ln):
                item, pos = _dec(pos)
                arr.append(item)
            return arr, pos
        if major == 5:
            ln, pos = _cbor_read_arg(buf, pos, ai)
            obj: Dict[Any, Any] = {}
            for _ in range(ln):
                k, pos = _dec(pos)
                v, pos = _dec(pos)
                obj[k] = v
            return obj, pos
        if major == 7:
            if ai == 20:
                return False, pos
            if ai == 21:
                return True, pos
            if ai == 22:
                return None, pos
        raise ValueError(f"Unsupported CBOR major type {major} (ai={ai})")

    val, end = _dec(0)
    if end != len(buf):
        raise ValueError(f"Trailing CBOR bytes: parsed {end} of {len(buf)}")
    return val


# =============================================================================
# 5. Web-Container Framing, Deterministic tar.xz, Key Loading
# =============================================================================

def signing_message(version: int, webapp_bytes: bytes) -> bytes:
    return struct.pack(">I", version) + webapp_bytes


def parse_any_state(raw: bytes) -> Dict[str, Any]:
    if len(raw) < 16:
        raise ValueError("State too short (< 16 bytes)")
    meta_len = struct.unpack_from(">Q", raw, 0)[0]
    if meta_len > MAX_METADATA_SIZE:
        raise ValueError(f"Metadata size {meta_len} exceeds max {MAX_METADATA_SIZE}")
    off = 8 + meta_len
    if off + 8 > len(raw):
        raise ValueError("Truncated state before web archive length")
    meta_bytes = raw[8:off]
    web_len = struct.unpack_from(">Q", raw, off)[0]
    if web_len > MAX_STATE_SIZE:
        raise ValueError(f"Web archive size {web_len} exceeds 50 MiB limit")
    web_start = off + 8
    web_end = web_start + web_len
    if web_end != len(raw):
        raise ValueError(f"State length mismatch: expected {web_end}, got {len(raw)}")
    webapp_bytes = raw[web_start:web_end]

    kind = "unknown"
    meta_parsed: Any = None
    try:
        obj = cbor_decode(meta_bytes)
        if isinstance(obj, dict) and "version" in obj and "signature" in obj:
            sig = obj["signature"]
            if isinstance(sig, list) and len(sig) == 64:
                sig_bytes = bytes(sig)
            elif isinstance(sig, (bytes, bytearray)) and len(sig) == 64:
                sig_bytes = bytes(sig)
            else:
                raise ValueError("Invalid signature field")
            kind = "signed"
            meta_parsed = {"version": int(obj["version"]), "signature": sig_bytes}
        elif (
            isinstance(obj, dict)
            and obj.get("immutable") is True
            and obj.get("format") == 1
        ):
            kind = "immutable"
            meta_parsed = {"immutable": True, "format": 1}
    except Exception:
        kind = "unknown"

    return {
        "kind": kind,
        "meta": meta_parsed,
        "meta_len": meta_len,
        "webapp_bytes": webapp_bytes,
        "raw_len": len(raw),
        "state_blake3": blake3_hash(raw),
    }


def build_signed_state(version: int, webapp_bytes: bytes, sk: bytes) -> bytes:
    if version == 0 or version > FROZEN_VERSION:
        raise ValueError(f"Invalid u32 version: {version}")
    msg = signing_message(version, webapp_bytes)
    sig = ed25519_sign(sk, msg)
    pk = ed25519_public_key(sk)
    if not ed25519_verify(pk, msg, sig):
        raise RuntimeError("Preflight Ed25519 signature check failed")
    meta_bytes = encode_signed_metadata_cbor(version, sig)
    total = 8 + len(meta_bytes) + 8 + len(webapp_bytes)
    if total > MAX_STATE_SIZE:
        raise ValueError(f"Total state size {total} exceeds 50 MiB limit")
    return (
        struct.pack(">Q", len(meta_bytes))
        + meta_bytes
        + struct.pack(">Q", len(webapp_bytes))
        + webapp_bytes
    )


def build_immutable_state(webapp_bytes: bytes) -> Tuple[bytes, bytes]:
    if not webapp_bytes:
        raise ValueError("Webapp archive cannot be empty")
    meta_bytes = encode_immutable_metadata_cbor()
    total = 8 + len(meta_bytes) + 8 + len(webapp_bytes)
    if total > MAX_STATE_SIZE:
        raise ValueError(f"Total state size {total} exceeds 50 MiB limit")
    state = (
        struct.pack(">Q", len(meta_bytes))
        + meta_bytes
        + struct.pack(">Q", len(webapp_bytes))
        + webapp_bytes
    )
    return state, blake3_hash(state)


def derive_contract_id(wasm_bytes: bytes, params: bytes) -> Tuple[str, str]:
    code_hash = blake3_hash(wasm_bytes)
    instance_id = blake3_hash(code_hash + params)
    return b58_encode(instance_id), b58_encode(code_hash)


def _gnu_tar_header(rel_unix: str, size: int) -> bytes:
    """
    Construct a 512-byte GNU tar header byte-identical to Rust `tar::Header::new_gnu()`
    with mode=0o644, mtime=0, size=size, set_cksum().
    """
    name_bytes = rel_unix.encode("utf-8")
    if len(name_bytes) > 100:
        # Use GNU LongName ('L') extension for paths > 100 bytes
        long_data = name_bytes + b"\x00"
        long_hdr = _gnu_tar_header_short(b"././@LongLink", len(long_data), b"L")
        pad = (-len(long_data)) % 512
        short_hdr = _gnu_tar_header_short(name_bytes[:100], size, b"\x00")
        return long_hdr + long_data + (b"\x00" * pad) + short_hdr
    return _gnu_tar_header_short(name_bytes, size, b"\x00")


def _gnu_tar_header_short(name_bytes: bytes, size: int, typeflag: bytes) -> bytes:
    hdr = bytearray(512)
    hdr[0 : len(name_bytes)] = name_bytes
    # Octal ASCII fields matching Rust `tar::Header::new_gnu()` + set_mode(0o644) + set_size + set_mtime(0)
    hdr[100:108] = b"0000644\x00"  # mode
    # uid (108..116) and gid (116..124) remain zero-filled as in `tar::Header::new_gnu()`
    hdr[124:136] = f"{size:011o}\x00".encode("ascii")
    hdr[136:148] = b"00000000000\x00"  # mtime = 0
    hdr[148:156] = b"        "  # checksum placeholder
    hdr[156:157] = typeflag
    hdr[257:265] = b"ustar  \x00"  # GNU magic + version
    chksum = sum(hdr)
    hdr[148:156] = f"{chksum:07o}\x00".encode("ascii")
    return bytes(hdr)


def pack_directory_tar_xz(directory: Path) -> bytes:
    if not directory.is_dir():
        raise ValueError(f"Directory does not exist: {directory}")
    if not (directory / "index.html").is_file():
        raise ValueError(f"Directory {directory} must contain index.html at its root")

    files: List[Tuple[Path, str]] = []

    def walk_sorted(cur: Path) -> None:
        for entry in sorted(cur.iterdir(), key=lambda p: str(p)):
            if entry.is_dir():
                walk_sorted(entry)
            elif entry.is_file():
                rel = entry.relative_to(directory).as_posix()
                files.append((entry, rel))

    walk_sorted(directory)

    tar_buf = bytearray()
    for abs_path, rel_unix in files:
        data = abs_path.read_bytes()
        tar_buf.extend(_gnu_tar_header(rel_unix, len(data)))
        tar_buf.extend(data)
        pad = (-len(data)) % 512
        if pad:
            tar_buf.extend(b"\x00" * pad)
    tar_buf.extend(b"\x00" * 1024)  # EOF two 512-byte zero blocks

    return lzma.compress(
        bytes(tar_buf), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=6
    )


_WEB_TEXT_EXTS = (".html", ".htm", ".js", ".mjs", ".cjs", ".css")
_REF_CONTAINER_RE = re.compile(r"/contract/web/([1-9A-HJ-NP-Za-km-z]{32,50})")
_CDN_URL_RE = re.compile(r"""url\(\s*['"]?https?://""", re.IGNORECASE)
_CDN_TAG_RE = re.compile(
    r"""<(?:script|link)\b[^>]*(?:src|href)\s*=\s*['"]https?://""", re.IGNORECASE
)
_NON_BLOB_WORKER_RE = re.compile(r"""new\s+Worker\(\s*['"`]""")


def extract_referenced_web_containers(text: str) -> List[str]:
    return sorted(set(_REF_CONTAINER_RE.findall(text)))


def inspect_tar_xz(webapp_bytes: bytes) -> Dict[str, Any]:
    raw_tar = lzma.decompress(webapp_bytes, format=lzma.FORMAT_XZ)
    file_count = 0
    has_index_html = False
    refs: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for member in tf.getmembers():
            if member.isfile():
                file_count += 1
                norm = member.name.replace("\\", "/").lstrip("./")
                if norm == "index.html":
                    has_index_html = True
                if norm.lower().endswith(_WEB_TEXT_EXTS) and member.size <= 4 * 1024 * 1024:
                    f = tf.extractfile(member)
                    if f is not None:
                        text = f.read().decode("utf-8", errors="ignore")
                        refs.update(_REF_CONTAINER_RE.findall(text))
    return {
        "file_count": file_count,
        "has_index_html": has_index_html,
        "blake3_hex": blake3_hash(webapp_bytes).hex(),
        "compressed_len": len(webapp_bytes),
        "referenced_containers": sorted(refs),
    }


def audit_site_directory(directory: Path) -> List[str]:
    warnings: List[str] = []
    if not directory.is_dir():
        return warnings

    stale_files: List[str] = []
    cdn_files: List[str] = []
    localhost_files: List[str] = []
    worker_files: List[str] = []
    ref_containers: set[str] = set()

    all_files: List[Tuple[Path, str]] = []

    def walk(cur: Path) -> None:
        for entry in sorted(cur.iterdir(), key=lambda p: str(p)):
            if entry.is_dir():
                walk(entry)
            elif entry.is_file():
                all_files.append((entry, entry.relative_to(directory).as_posix()))

    walk(directory)

    for abs_path, rel_unix in all_files:
        fname = rel_unix.rsplit("/", 1)[-1].lower()
        if fname in ("webapp-id.txt", "version.txt", "version.json") or fname.endswith(".map"):
            stale_files.append(rel_unix)
        lower_rel = rel_unix.lower()
        if lower_rel.endswith(_WEB_TEXT_EXTS):
            try:
                if abs_path.stat().st_size > 4 * 1024 * 1024:
                    continue
                text = abs_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            is_html = lower_rel.endswith((".html", ".htm"))
            is_css = lower_rel.endswith(".css")
            if ((is_html or is_css) and _CDN_URL_RE.search(text)) or (
                is_html and _CDN_TAG_RE.search(text)
            ):
                cdn_files.append(rel_unix)
            if "http://127.0.0.1" in text or "http://localhost" in text:
                localhost_files.append(rel_unix)
            if lower_rel.endswith((".js", ".mjs", ".html")) and _NON_BLOB_WORKER_RE.search(text):
                worker_files.append(rel_unix)
            ref_containers.update(_REF_CONTAINER_RE.findall(text))

    if stale_files:
        warnings.append(
            f"Mutable deploy leftover file(s) found in directory ({', '.join(stale_files)}) -- consider removing stale ID/version/sourcemap files before freezing or publishing immutable."
        )
    if cdn_files:
        warnings.append(
            f"External CDN/clearnet asset reference detected in {', '.join(cdn_files)} -- a truly immutable Freenet site should bundle all scripts/CSS/fonts locally (Zero-CDN)."
        )
    if localhost_files:
        warnings.append(
            f"Hardcoded http://127.0.0.1 or http://localhost found in {', '.join(localhost_files)} -- prefer relative paths (./... or /v1/contract/web/<ID>/)."
        )
    if worker_files:
        warnings.append(
            f"`new Worker(\"...\")` found in {', '.join(worker_files)} -- path-based Web Workers fail in Freenet's sandboxed iframe (origin: null); use a Blob Worker (URL.createObjectURL)."
        )
    if ref_containers:
        ids = sorted(ref_containers)
        warnings.append(
            f"References {len(ids)} web container ID(s) ({', '.join(ids)}) -- ensure none hardcode this site's own ID, and verify any child code/WASM containers are also immutable."
        )
    return warnings


def default_website_keys_dir() -> Path:
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if not appdata:
            raise RuntimeError("APPDATA environment variable is not set")
        return Path(appdata) / "freenet" / "website-keys"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "freenet" / "website-keys"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "freenet" / "website-keys"


def resolve_key_path(key_arg: str) -> Path:
    direct = Path(key_arg)
    if direct.is_file() or key_arg.endswith(".toml") or "/" in key_arg or "\\" in key_arg:
        return direct
    return default_website_keys_dir() / f"{key_arg}.toml"


def _decode_key_32(raw: str, river_prefix: str) -> bytes:
    s = raw.strip()
    if s.startswith(river_prefix):
        s = s[len(river_prefix) :]
    if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
        b = bytes.fromhex(s)
    else:
        b = b58_decode(s)
    if len(b) != 32:
        raise ValueError(f"Expected 32-byte key, got {len(b)} bytes")
    return b


def load_signing_key(key_path: Path) -> bytes:
    text = key_path.read_text(encoding="utf-8")
    in_keys = False
    sk_raw: Optional[str] = None
    vk_raw: Optional[str] = None
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_keys = stripped == "[keys]"
            continue
        if in_keys:
            m = re.match(r'^(\w+)\s*=\s*"([^"]+)"\s*$', stripped)
            if m:
                if m.group(1) == "signing_key":
                    sk_raw = m.group(2)
                elif m.group(1) == "verifying_key":
                    vk_raw = m.group(2)
    if not sk_raw:
        raise ValueError(f"Missing keys.signing_key in {key_path}")
    sk = _decode_key_32(sk_raw, "river:v1:sk:")
    if vk_raw:
        vk = _decode_key_32(vk_raw, "river:v1:vk:")
        if ed25519_public_key(sk) != vk:
            raise ValueError(f"keys.verifying_key does not match keys.signing_key in {key_path}")
    return sk


# =============================================================================
# 6. Stock `fdev` Subprocess Helpers, Gateway Check & Secure Key Shredding
# =============================================================================

def fdev_execute_get(fdev_bin: str, contract_id: str, timeout: Optional[int]) -> bytes:
    fd, tmp_name = tempfile.mkstemp(prefix="freenet-imm-get-", suffix=".state")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        cmd = [fdev_bin, "execute", "get", contract_id, "-o", str(tmp_path)]
        if timeout is not None:
            cmd.extend(["--timeout", str(timeout)])
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"fdev execute get failed ({res.returncode}):\nstdout: {res.stdout.strip()}\nstderr: {res.stderr.strip()}"
            )
        return tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)


def fdev_execute_update_as_state(
    fdev_bin: str, address: str, contract_id: str, state_path: Path, timeout: Optional[int]
) -> str:
    cmd = [fdev_bin, "execute", "update", "--as-state", "--address", address]
    if timeout is not None:
        cmd.extend(["--timeout", str(timeout)])
    cmd.extend([contract_id, str(state_path)])
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"fdev execute update --as-state failed ({res.returncode}):\nstdout: {res.stdout.strip()}\nstderr: {res.stderr.strip()}"
        )
    return res.stdout.strip()


def fdev_publish_contract(
    fdev_bin: str, wasm_path: Path, params_path: Path, state_path: Path, timeout: Optional[int]
) -> str:
    cmd = [fdev_bin, "publish", "--code", str(wasm_path), "--parameters", str(params_path)]
    if timeout is not None:
        cmd.extend(["--timeout", str(timeout)])
    cmd.extend(["contract", "--state", str(state_path)])
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"fdev publish failed ({res.returncode}):\nstdout: {res.stdout.strip()}\nstderr: {res.stderr.strip()}"
        )
    return res.stdout.strip()


def check_gateway_http(gateway: str, contract_id: str) -> int:
    host, _, port_str = gateway.rpartition(":")
    if not host:
        raise ValueError(f"Expected gateway as host:port, got {gateway!r}")
    port = int(port_str)
    with socket.create_connection((host, port), timeout=15) as sock:
        req = (
            f"GET /v1/contract/web/{contract_id}/ HTTP/1.1\r\n"
            f"Host: {gateway}\r\n"
            f"Connection: close\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        resp = sock.recv(512).decode("latin-1", errors="replace")
    first_line = resp.splitlines()[0] if resp else ""
    parts = first_line.split()
    if len(parts) < 2:
        raise RuntimeError(f"Unexpected HTTP response from {gateway}: {first_line!r}")
    return int(parts[1])


def shred_key_file(path: Path) -> None:
    size = path.stat().st_size
    with open(path, "r+b") as f:
        f.write(b"\x00" * max(size, 256))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()


def format_version_hint(version: int) -> str:
    if version == FROZEN_VERSION:
        return f"{version} (u32::MAX - FROZEN)"
    if 1_577_836_800 <= version <= 4_260_000_000:
        dt = datetime.datetime.fromtimestamp(version, tz=datetime.timezone.utc)
        return f"{version} (~ {dt.strftime('%Y-%m-%d %H:%M:%S UTC')})"
    return str(version)


def load_immutable_wasm(custom: Optional[str]) -> Tuple[Path, bytes]:
    path = Path(custom) if custom else DEFAULT_IMMUTABLE_WASM
    if not path.is_file():
        raise FileNotFoundError(
            f"immutable_web_container.wasm not found at {path}. "
            f"Pass --contract-wasm <path> or keep prebuilt/immutable_web_container.wasm alongside this script."
        )
    return path, path.read_bytes()


# =============================================================================
# 7. CLI Subcommands
# =============================================================================

def cmd_inspect(args: argparse.Namespace) -> None:
    if args.state_file:
        label = args.state_file
        raw = Path(args.state_file).read_bytes()
    elif args.contract_id:
        label = args.contract_id
        raw = fdev_execute_get(args.fdev, args.contract_id, args.timeout)
    else:
        raise SystemExit("Error: provide either <CONTRACT_ID> or --state-file <PATH>")

    parsed = parse_any_state(raw)
    archive = inspect_tar_xz(parsed["webapp_bytes"])

    print(f"Target:        {label}")
    if parsed["kind"] == "signed":
        ver = parsed["meta"]["version"]
        if ver == FROZEN_VERSION:
            print("Status:        FROZEN (Ed25519 contract at version == u32::MAX; updates rejected while hosted)")
        else:
            print("Status:        MUTABLE (Ed25519 contract)")
        print(f"Version:       {format_version_hint(ver)}")
    elif parsed["kind"] == "immutable":
        _, wasm_bytes = load_immutable_wasm(args.contract_wasm)
        params = parsed["state_blake3"] + (args.nonce.encode("utf-8") if args.nonce else b"")
        expected_id, code_hash = derive_contract_id(wasm_bytes, params)
        if args.contract_id:
            if args.contract_id == expected_id:
                print("Status:        IMMUTABLE (VERIFIED content-addressed; zero signing keys, survives eviction)")
            else:
                print("Status:        WARNING - UNVERIFIED IMMUTABLE METADATA (contract ID does NOT match immutable-web-container WASM!)")
                print(f"Expected ID:   {expected_id}")
        else:
            print("Status:        IMMUTABLE (offline state file; format v1)")
            print(f"Derived ID:    {expected_id}")
        print(f"CodeHash:      {code_hash}")
        print(f"State hash:    blake3:{parsed['state_blake3'].hex()}")
    else:
        print("Status:        UNKNOWN (non-standard web container metadata)")
        print(f"State hash:    blake3:{parsed['state_blake3'].hex()}")

    print(f"State size:    {parsed['raw_len']} bytes (metadata: {parsed['meta_len']} bytes)")
    idx_str = "yes" if archive["has_index_html"] else "NO!"
    print(f"Web archive:   {archive['compressed_len']} bytes ({archive['file_count']} files, index.html: {idx_str})")
    print(f"Archive hash:  blake3:{archive['blake3_hex']}")
    if archive["referenced_containers"]:
        refs = archive["referenced_containers"]
        print(
            f"Ref contracts: {len(refs)} web container(s): {', '.join(refs)} (verify child containers if they load code/WASM)"
        )

    if args.key:
        if parsed["kind"] == "signed":
            key_path = resolve_key_path(args.key)
            sk = load_signing_key(key_path)
            pk = ed25519_public_key(sk)
            msg = signing_message(parsed["meta"]["version"], parsed["webapp_bytes"])
            if ed25519_verify(pk, msg, parsed["meta"]["signature"]):
                print(f"Signature:     VALID (matches {key_path})")
            else:
                print(f"Signature:     INVALID for {key_path}")
                raise SystemExit(1)
            if args.contract_wasm:
                wasm_bytes = Path(args.contract_wasm).read_bytes()
                derived_id, code_hash = derive_contract_id(wasm_bytes, pk)
                if args.contract_id:
                    if derived_id == args.contract_id:
                        print(f"Contract WASM: VERIFIED (CodeHash {code_hash} + verifying key derive {args.contract_id})")
                    else:
                        print(f"Contract WASM: MISMATCH (CodeHash {code_hash} derives {derived_id}, expected {args.contract_id})")
                        raise SystemExit(1)
                else:
                    print(f"Derived ID:    {derived_id} (CodeHash {code_hash})")
        else:
            print("Signature:     N/A (not an Ed25519-signed web container)")


def cmd_publish_immutable(args: argparse.Namespace) -> None:
    site_dir = Path(args.dir)
    for w in audit_site_directory(site_dir):
        print(f"Warning: {w}", file=sys.stderr)

    print(f"Packing directory {site_dir} into .tar.xz...")
    webapp_bytes = pack_directory_tar_xz(site_dir)
    archive = inspect_tar_xz(webapp_bytes)
    if not archive["has_index_html"]:
        raise SystemExit("Error: archive does not contain index.html at root.")

    state_bytes, state_hash = build_immutable_state(webapp_bytes)
    params = state_bytes and (state_hash + (args.nonce.encode("utf-8") if args.nonce else b""))

    wasm_path, wasm_bytes = load_immutable_wasm(args.contract_wasm)
    contract_id, code_hash = derive_contract_id(wasm_bytes, params)

    if args.out_state:
        Path(args.out_state).write_bytes(state_bytes)
        print(f"State written to:      {args.out_state}")
    if args.out_params:
        Path(args.out_params).write_bytes(params)
        print(f"Parameters written to: {args.out_params}")

    print()
    print("=========== IMMUTABLE SITE SUMMARY ===========")
    print("Mode:          CONTENT-ADDRESSED IMMUTABLE (no signing key)")
    print(f"Contract ID:   {contract_id}")
    print(f"URL:           http://{args.gateway}/v1/contract/web/{contract_id}/")
    print(f"CodeHash:      {code_hash}")
    print(f"State hash:    blake3:{state_hash.hex()}")
    print(f"Archive:       {archive['compressed_len']} bytes ({archive['file_count']} files, index.html: yes)")
    print(f"Archive hash:  blake3:{archive['blake3_hex']}")
    if archive["referenced_containers"]:
        refs = archive["referenced_containers"]
        print(
            f"Ref contracts: {len(refs)} web container(s): {', '.join(refs)} (verify child containers if they load code/WASM)"
        )
    print(f"State size:    {len(state_bytes)} bytes")
    print(f"Params size:   {len(params)} bytes")
    print("==============================================")

    if args.dry_run:
        print("Dry run complete. Nothing was published to the Freenet node.")
        return

    tmp_files: List[Path] = []
    try:
        if args.out_params:
            params_path = Path(args.out_params)
        else:
            fd, p = tempfile.mkstemp(prefix="freenet-imm-params-", suffix=".bin")
            os.close(fd)
            params_path = Path(p)
            params_path.write_bytes(params)
            tmp_files.append(params_path)

        if args.out_state:
            state_path = Path(args.out_state)
        else:
            fd, p = tempfile.mkstemp(prefix="freenet-imm-state-", suffix=".state")
            os.close(fd)
            state_path = Path(p)
            state_path.write_bytes(state_bytes)
            tmp_files.append(state_path)

        print()
        print("Publishing via stock `fdev publish`...")
        out = fdev_publish_contract(args.fdev, wasm_path, params_path, state_path, args.timeout)
        if out:
            print(out)
    finally:
        for f in tmp_files:
            f.unlink(missing_ok=True)

    print("Verifying on-network state via `fdev execute get`...")
    live_raw = fdev_execute_get(args.fdev, contract_id, args.timeout)
    verified = parse_any_state(live_raw)
    if verified["state_blake3"] != state_hash:
        raise RuntimeError("Readback state BLAKE3 hash mismatch!")
    print(f"Readback OK: blake3:{verified['state_blake3'].hex()} verified on contract {contract_id}.")

    if not args.skip_http_check:
        status = check_gateway_http(args.gateway, contract_id)
        if status != 200:
            raise RuntimeError(f"Gateway HTTP check returned HTTP {status} (expected 200)")
        print(f"Gateway OK:  http://{args.gateway}/v1/contract/web/{contract_id}/ -> HTTP 200")

    print()
    print("Immutable site published permanently at:")
    print(f"  http://{args.gateway}/v1/contract/web/{contract_id}/")


def cmd_freeze(args: argparse.Namespace) -> None:
    if args.confirm_shred_key and not args.shred_key:
        raise SystemExit("Error: --confirm-shred-key requires --shred-key")

    key_path = resolve_key_path(args.key)
    sk = load_signing_key(key_path)
    pk = ed25519_public_key(sk)

    verified_wasm_code_hash: Optional[str] = None
    if args.contract_wasm:
        wasm_bytes = Path(args.contract_wasm).read_bytes()
        derived_id, code_hash = derive_contract_id(wasm_bytes, pk)
        if derived_id != args.contract_id:
            raise SystemExit(
                f"Error: Contract WASM mismatch: {args.contract_wasm} (CodeHash {code_hash}) + verifying key derives {derived_id}, expected {args.contract_id}! Refusing to proceed with an unverified re-seeding WASM."
            )
        verified_wasm_code_hash = code_hash

    live_parsed: Optional[Dict[str, Any]] = None
    if args.skip_preflight_get:
        if not args.dir:
            raise SystemExit("Error: --skip-preflight-get requires --dir <PATH>")
    else:
        print(f"Fetching current live state for {args.contract_id}...")
        live_raw = fdev_execute_get(args.fdev, args.contract_id, args.timeout)
        live_parsed = parse_any_state(live_raw)
        if live_parsed["kind"] != "signed":
            raise SystemExit("Error: target contract is not an Ed25519-signed web container.")
        msg = signing_message(live_parsed["meta"]["version"], live_parsed["webapp_bytes"])
        if not ed25519_verify(pk, msg, live_parsed["meta"]["signature"]):
            raise SystemExit(
                f"Error: key {key_path} does NOT match the live signature on {args.contract_id}! Aborting."
            )
        if live_parsed["meta"]["version"] == FROZEN_VERSION:
            print(f"Contract {args.contract_id} is ALREADY frozen at version {FROZEN_VERSION} (u32::MAX).")
            return

    if args.dir:
        site_dir = Path(args.dir)
        for w in audit_site_directory(site_dir):
            print(f"Warning: {w}", file=sys.stderr)
        print(f"Packing directory {site_dir} into .tar.xz...")
        webapp_bytes = pack_directory_tar_xz(site_dir)
        source_desc = f"directory {site_dir}"
    else:
        assert live_parsed is not None
        webapp_bytes = live_parsed["webapp_bytes"]
        source_desc = f"current live archive (version {live_parsed['meta']['version']})"

    archive = inspect_tar_xz(webapp_bytes)
    if not archive["has_index_html"]:
        raise SystemExit("Error: archive does not contain index.html at root.")

    frozen_bytes = build_signed_state(FROZEN_VERSION, webapp_bytes, sk)
    if args.out:
        Path(args.out).write_bytes(frozen_bytes)
        print(f"Frozen state written to: {args.out}")
    if args.out_params:
        Path(args.out_params).write_bytes(pk)
        print(f"Parameters written to:   {args.out_params}")

    print()
    print("================ FREEZE SUMMARY ================")
    print(f"Contract ID:   {args.contract_id}")
    if verified_wasm_code_hash:
        print(f"Contract WASM: VERIFIED (CodeHash {verified_wasm_code_hash} matches Contract ID)")
    print(f"Key file:      {key_path}")
    print(f"Source:        {source_desc}")
    if live_parsed is not None:
        print(f"Version:       {format_version_hint(live_parsed['meta']['version'])} -> {FROZEN_VERSION} (u32::MAX)")
    else:
        print(f"Version:       (preflight skipped) -> {FROZEN_VERSION} (u32::MAX)")
    print(f"Archive:       {archive['compressed_len']} bytes ({archive['file_count']} files, index.html: yes)")
    print(f"Archive hash:  blake3:{archive['blake3_hex']}")
    if archive["referenced_containers"]:
        refs = archive["referenced_containers"]
        print(
            f"Ref contracts: {len(refs)} web container(s): {', '.join(refs)} (verify child containers if they load code/WASM)"
        )
    print(f"State size:    {len(frozen_bytes)} bytes")
    print(f"Shred key:     {'YES (after verified readback)' if args.shred_key else 'no'}")
    print("================================================")

    if args.dry_run:
        print("Dry run complete. Nothing was sent to the Freenet node.")
        return

    if not args.yes:
        prefix = args.contract_id[:8]
        print()
        print("WARNING: Freezing is IRREVERSIBLE while the contract remains hosted on Freenet.")
        confirm = input(f"Type the first 8 characters of the contract ID ({prefix}) to confirm: ").strip()
        if confirm != prefix:
            raise SystemExit(f"Confirmation did not match '{prefix}'. Freeze aborted.")

    tmp_push: Optional[Path] = None
    try:
        if args.out:
            push_path = Path(args.out)
        else:
            fd, p = tempfile.mkstemp(prefix="freenet-imm-push-", suffix=".state")
            os.close(fd)
            push_path = Path(p)
            push_path.write_bytes(frozen_bytes)
            tmp_push = push_path

        print()
        print("Sending frozen state via `fdev execute update --as-state`...")
        out = fdev_execute_update_as_state(args.fdev, args.address, args.contract_id, push_path, args.timeout)
        if out:
            print(out)
    finally:
        if tmp_push is not None:
            tmp_push.unlink(missing_ok=True)

    print("Verifying on-network state via `fdev execute get`...")
    verify_raw = fdev_execute_get(args.fdev, args.contract_id, args.timeout)
    verified = parse_any_state(verify_raw)
    if verified["kind"] != "signed" or verified["meta"]["version"] != FROZEN_VERSION:
        raise RuntimeError("Readback verification FAILED: contract is not at version u32::MAX!")
    v_msg = signing_message(FROZEN_VERSION, verified["webapp_bytes"])
    if not ed25519_verify(pk, v_msg, verified["meta"]["signature"]):
        raise RuntimeError("Readback signature verification FAILED!")
    v_hash = blake3_hash(verified["webapp_bytes"]).hex()
    if v_hash != archive["blake3_hex"]:
        raise RuntimeError(f"Readback archive hash mismatch: {v_hash} != {archive['blake3_hex']}")
    print(f"Readback OK: version == {FROZEN_VERSION} (u32::MAX), blake3:{v_hash} verified.")

    if not args.skip_http_check:
        status = check_gateway_http(args.gateway, args.contract_id)
        if status != 200:
            raise RuntimeError(f"Gateway HTTP check returned HTTP {status} (expected 200)")
        print(f"Gateway OK:  http://{args.gateway}/v1/contract/web/{args.contract_id}/ -> HTTP 200")

    if args.shred_key:
        if not args.confirm_shred_key:
            print()
            print(f"WARNING: About to zeroize and DELETE local key file: {key_path}")
            ans = input("Type DELETE KEY to permanently erase the local key file: ").strip()
            if ans != "DELETE KEY":
                print("Key deletion skipped. The site IS frozen on-network, key file left intact.")
                return
        shred_key_file(key_path)
        print(f"Local key file zeroed and deleted: {key_path}")

    print()
    print(f"Site {args.contract_id} is now FROZEN.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="freenet-immutable.py",
        description="Publish natively immutable Freenet sites and inspect/freeze existing sites using stock fdev (zero pip deps).",
    )
    p.add_argument("--fdev", default="fdev", help="Path or binary name for stock fdev")
    p.add_argument("--address", default="127.0.0.1", help="Freenet node IP for execute update")
    p.add_argument("--gateway", default="127.0.0.1:7509", help="Gateway host:port for HTTP check")
    p.add_argument("--timeout", type=int, default=None, help="Timeout in seconds passed to fdev")

    sub = p.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect whether a site is MUTABLE, FROZEN, or IMMUTABLE")
    p_ins.add_argument("contract_id", nargs="?", help="Contract ID in Base58")
    p_ins.add_argument("--state-file", help="Inspect a local .state file offline")
    p_ins.add_argument("--key", "-k", help="Optional key name or .toml path to verify Ed25519 signature")
    p_ins.add_argument("--contract-wasm", help="Custom immutable_web_container.wasm path")
    p_ins.add_argument("--nonce", help="Optional vanity nonce string for immutable verification")
    p_ins.set_defaults(func=cmd_inspect)

    p_pub = sub.add_parser("publish-immutable", help="Publish a content-addressed immutable website (zero keys)")
    p_pub.add_argument("dir", help="Directory containing static website files (must contain index.html)")
    p_pub.add_argument("--contract-wasm", help="Custom immutable_web_container.wasm path")
    p_pub.add_argument("--nonce", help="Optional trailing UTF-8 nonce bytes appended to parameters")
    p_pub.add_argument("--dry-run", action="store_true", help="Compute ID & hash locally without publishing")
    p_pub.add_argument("--out-state", help="Save generated state file to this path")
    p_pub.add_argument("--out-params", help="Save generated parameters file to this path")
    p_pub.add_argument("--skip-http-check", action="store_true", help="Skip HTTP 200 gateway check")
    p_pub.set_defaults(func=cmd_publish_immutable)

    p_frz = sub.add_parser("freeze", help="Permanently freeze an existing Ed25519 site at version u32::MAX")
    p_frz.add_argument("contract_id", help="Contract ID in Base58")
    p_frz.add_argument("--key", "-k", required=True, help="Key name (from fdev website init) or .toml path")
    p_frz.add_argument("--dir", "-d", help="Optional final site directory (default: freezes current live archive)")
    p_frz.add_argument("--dry-run", action="store_true", help="Validate locally without updating network")
    p_frz.add_argument("--out", "-o", help="Save generated frozen state file to this path")
    p_frz.add_argument("--out-params", help="Save the 32-byte Ed25519 verifying key parameters (for re-seeding after --shred-key)")
    p_frz.add_argument("--contract-wasm", help="Archived website_contract.wasm to verify mathematically against <CONTRACT_ID> before freezing/shredding")
    p_frz.add_argument("--skip-preflight-get", action="store_true", help="Skip fetching current live state")
    p_frz.add_argument("--skip-http-check", action="store_true", help="Skip HTTP 200 gateway check")
    p_frz.add_argument("--yes", action="store_true", help="Skip interactive freeze confirmation prompt")
    p_frz.add_argument("--shred-key", action="store_true", help="Zeroize and delete local key file AFTER verified readback")
    p_frz.add_argument("--confirm-shred-key", action="store_true", help="Confirm key deletion non-interactively")
    p_frz.set_defaults(func=cmd_freeze)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
