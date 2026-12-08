"""Формат контейнера та шифрування/розшифрування.

Двійковий заголовок (повністю автентифікується):
    "KVLT" | ver(1) | mode(1) | len(kid)(1) kid | salt(16) | len(nonce)(1) nonce | seg(4) | len(aad)(2) aad

Режим 1 — AES-GCM-STREAM (основний):
    файл ділиться на сегменти по seg байтів; кожен сегмент — окреме AES-GCM з
    nonce = prefix(7 Б) || номер сегмента(4 Б) || ознака останнього(1 Б) і AAD = заголовок.
    Ключ файлу = HKDF(DEK, salt), тож навіть однаковий prefix у різних файлах не дає повтору пари
    (ключ, nonce). Схема (online AEAD «STREAM», як у Google Tink / age) виявляє зміну, перестановку,
    видалення та дописування сегментів і обрізання файлу; пам'ять — O(seg).
Режим 2 — AES-CBC + HMAC-SHA256 (сумісність): encrypt-then-MAC, PKCS#7, IV 16 Б,
    окремі ключі шифрування та MAC (HKDF), HMAC перевіряється до розшифрування.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import os
import re
import secrets
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import FormatError, IntegrityError, PolicyError
from .keyring import Keyring

MAGIC = b"KVLT"
VERSION = 1
MODES = {"gcm": 1, "cbc": 2}
MODE_NAMES = {1: "AES-GCM-STREAM", 2: "AES-CBC+HMAC-SHA256"}
DEFAULT_SEG = 64 * 1024
TAG = 16
AUTH_FAIL = "Container defect: authentication failed"


@dataclass
class Header:
    mode: int
    kid: str
    salt: bytes
    nonce: bytes
    seg: int
    aad: bytes
    raw: bytes = b""

    def pack(self) -> bytes:
        kid = self.kid.encode()
        self.raw = (MAGIC + bytes([VERSION, self.mode, len(kid)]) + kid + self.salt + bytes([len(self.nonce)])
                    + self.nonce + struct.pack(">IH", self.seg, len(self.aad)) + self.aad)
        return self.raw


def read_header(f) -> Header:
    def need(n):
        b = f.read(n)
        if len(b) != n:
            raise FormatError("Container defect: invalid header")
        return b
    if need(4) != MAGIC:
        raise FormatError("Container defect: invalid header")
    ver, mode, kl = need(3)
    if ver != VERSION or mode not in MODE_NAMES or not 3 <= kl <= 40:
        raise FormatError("Container defect: invalid header")
    kid = need(kl).decode("ascii", "replace")
    if not re.fullmatch(r"[a-z0-9_-]{1,32}:v\d{1,6}", kid):
        raise FormatError("Container defect: invalid header")
    salt = need(16)
    nl = need(1)[0]
    if nl != {1: 7, 2: 16}[mode]:
        raise FormatError("Container defect: invalid header")
    nonce = need(nl)
    seg, al = struct.unpack(">IH", need(6))
    if mode == 1 and not 4096 <= seg <= 16 << 20:
        raise FormatError("Container defect: invalid header")
    aad = need(al)
    h = Header(mode, kid, salt, nonce, seg, aad)
    h.pack()
    return h


def _file_keys(dek: bytes, h: Header) -> bytes:
    info = b"keyvault/v1|" + MODE_NAMES[h.mode].encode() + b"|" + h.kid.encode()
    n = len(dek) if h.mode == 1 else len(dek) + 32
    return HKDF(hashes.SHA256(), n, h.salt, info).derive(dek)


def _seg_nonce(prefix: bytes, i: int, last: bool) -> bytes:
    if i >= 2 ** 32:
        raise PolicyError("забагато сегментів")
    return prefix + struct.pack(">I", i) + (b"\x01" if last else b"\x00")


# ---------------------------------------------------------------- шифрування
def encrypt_stream(kr: Keyring, label: str, fin, fout, mode: str = "gcm", aad: bytes = b"",
                   seg: int = DEFAULT_SEG) -> dict:
    if mode not in MODES:
        raise PolicyError(f"режим: {', '.join(MODES)} (ECB/CFB/OFB свідомо не підтримуються)")
    if len(aad) > 1024:
        raise PolicyError("AAD до 1024 байтів")
    dk, note = kr.key_for_encrypt(label)
    m = MODES[mode]
    h = Header(m, dk.kid, secrets.token_bytes(16), secrets.token_bytes(7 if m == 1 else 16), seg if m == 1 else 0, aad)
    hb = h.pack()
    fout.write(hb)
    fk = _file_keys(dk.key, h)
    n_in = n_out = 0
    if m == 1:
        g = AESGCM(fk)
        i = 0
        cur = fin.read(seg)
        while True:
            nxt = fin.read(seg) if len(cur) == seg else b""
            last = not nxt
            ct = g.encrypt(_seg_nonce(h.nonce, i, last), cur, hb)
            fout.write(ct)
            n_in += len(cur)
            n_out += len(ct)
            if last:
                break
            cur, i = nxt, i + 1
        segs = i + 1
    else:
        data = fin.read()
        ek, mk = fk[:-32], fk[-32:]
        p = padding.PKCS7(128).padder()
        e = Cipher(algorithms.AES(ek), modes.CBC(h.nonce)).encryptor()
        ct = e.update(p.update(data) + p.finalize()) + e.finalize()
        tag = hmac.new(mk, hb + ct, hashlib.sha256).digest()
        fout.write(ct + tag)
        n_in, n_out, segs = len(data), len(ct) + 32, 1
    return {"kid": dk.kid, "mode": MODE_NAMES[m], "bits": len(dk.key) * 8, "in": n_in,
            "out": n_out + len(hb), "segments": segs, "header": len(hb), "note": note}


def decrypt_stream(kr: Keyring, fin, fout) -> dict:
    h = read_header(fin)
    dk = kr.key_for_decrypt(h.kid)
    fk = _file_keys(dk.key, h)
    n = 0
    if h.mode == 1:
        g = AESGCM(fk)
        size = h.seg + TAG
        i = 0
        cur = fin.read(size)
        while True:
            nxt = fin.read(size) if len(cur) == size else b""
            last = not nxt
            if len(cur) < TAG:
                raise IntegrityError(AUTH_FAIL)
            try:
                pt = g.decrypt(_seg_nonce(h.nonce, i, last), cur, h.raw)
            except InvalidTag:
                raise IntegrityError(AUTH_FAIL) from None
            fout.write(pt)
            n += len(pt)
            if last:
                break
            cur, i = nxt, i + 1
        segs = i + 1
    else:
        blob = fin.read()
        if len(blob) < 48 or (len(blob) - 32) % 16:
            raise IntegrityError(AUTH_FAIL)
        ct, tag = blob[:-32], blob[-32:]
        ek, mk = fk[:-32], fk[-32:]
        if not hmac.compare_digest(hmac.new(mk, h.raw + ct, hashlib.sha256).digest(), tag):
            raise IntegrityError(AUTH_FAIL)
        d = Cipher(algorithms.AES(ek), modes.CBC(h.nonce)).decryptor()
        u = padding.PKCS7(128).unpadder()
        pt = u.update(d.update(ct) + d.finalize()) + u.finalize()
        fout.write(pt)
        n, segs = len(pt), 1
    return {"kid": h.kid, "mode": MODE_NAMES[h.mode], "bits": len(dk.key) * 8, "out": n,
            "segments": segs, "aad": h.aad.decode("utf-8", "replace")}


# --------------------------------------------------------------- файли/байти
def _atomic(out_path: str, fn):
    tmp = out_path + ".part"
    try:
        with open(tmp, "wb") as fo:
            res = fn(fo)
        os.replace(tmp, out_path)
        return res
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def encrypt_file(kr, label, in_path, out_path, mode="gcm", aad=None, seg=DEFAULT_SEG) -> dict:
    aad_b = (aad if aad is not None else os.path.basename(in_path)).encode("utf-8")
    t = time.perf_counter()
    with open(in_path, "rb") as fi:
        res = _atomic(out_path, lambda fo: encrypt_stream(kr, label, fi, fo, mode, aad_b, seg))
    res["ms"] = (time.perf_counter() - t) * 1000
    return res


def decrypt_file(kr, in_path, out_path) -> dict:
    t = time.perf_counter()
    with open(in_path, "rb") as fi:
        res = _atomic(out_path, lambda fo: decrypt_stream(kr, fi, fo))
    res["ms"] = (time.perf_counter() - t) * 1000
    return res


def encrypt_bytes(kr, label, data: bytes, mode="gcm", aad=b"", seg=DEFAULT_SEG) -> bytes:
    out = io.BytesIO()
    encrypt_stream(kr, label, io.BytesIO(data), out, mode, aad, seg)
    return out.getvalue()


def decrypt_bytes(kr, blob: bytes) -> bytes:
    out = io.BytesIO()
    decrypt_stream(kr, io.BytesIO(blob), out)
    return out.getvalue()


def inspect(path: str) -> dict:
    with open(path, "rb") as f:
        h = read_header(f)
    size = os.path.getsize(path)
    body = size - len(h.raw)
    segs = (-(-body // (h.seg + TAG))) if h.mode == 1 else 1
    return {"mode": MODE_NAMES[h.mode], "kid": h.kid, "salt": h.salt.hex()[:12] + "…",
            "nonce": h.nonce.hex(), "segment": h.seg, "aad": h.aad.decode("utf-8", "replace"),
            "header_bytes": len(h.raw), "file_bytes": size, "segments": segs,
            "plaintext_bytes": body - segs * TAG if h.mode == 1 else None}


def rekey_file(kr, label, in_path, out_path, mode="gcm") -> dict:
    """Перешифрування файлу активною версією ключа (міграція після ротації)."""
    buf = io.BytesIO()
    with open(in_path, "rb") as fi:
        d = decrypt_stream(kr, fi, buf)
    buf.seek(0)
    res = _atomic(out_path, lambda fo: encrypt_stream(kr, label, buf, fo, mode, d["aad"].encode()))
    res["from"] = d["kid"]
    return res
