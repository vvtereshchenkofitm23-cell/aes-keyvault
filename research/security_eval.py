#!/usr/bin/env python3
"""Тестування модуля на реальних даних і перевірка стійкості до атак (завдання 4).

Частина 1 — коректність: реальні файли (docx, jpg, csv, txt, порожній, 50 МБ) у режимах gcm і cbc,
            порівняння SHA-256 і час.
Частина 2 — атаки на контейнер і сховище ключів (очікується відмова з уніфікованим повідомленням).
Частина 3 — властивості: унікальність nonce/ключів файлів, вартість підбору пароля, швидкодія.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import shutil
import statistics
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from keyvault.container import (MAGIC, decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file,  # noqa: E402
                                read_header)
from keyvault.errors import VaultError  # noqa: E402
from keyvault.keyring import Keyring, derive_kek  # noqa: E402

TTY = sys.stdout.isatty()
B, G, R, Y, N = ("\033[1m", "\033[32m", "\033[31;1m", "\033[33m", "\033[0m") if TTY else ("",) * 5
PW = "Eval-Master-2026"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "research", "out")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def part1(kr, work):
    print(f"{B}Частина 1. Реальні дані: шифрування → розшифрування → порівняння SHA-256{N}")
    files = [os.path.join(ROOT, "data", f) for f in sorted(os.listdir(os.path.join(ROOT, "data")))]
    big = os.path.join(work, "backup_50MB.bin")
    with open(big, "wb") as f:
        for _ in range(50):
            f.write(os.urandom(1 << 20))
    files.append(big)
    rows = []
    print(f"  {'файл':<22}{'розмір':>11}  {'режим':<6}{'шифр., мс':>10}{'розшифр., мс':>13}{'+Б':>6}  SHA-256")
    for p in files:
        src = open(p, "rb").read()
        for mode in ("gcm", "cbc"):
            enc, dec = os.path.join(work, "x.kv"), os.path.join(work, "x.out")
            e = encrypt_file(kr, "eval", p, enc, mode)
            d = decrypt_file(kr, enc, dec)
            same = sha(open(dec, "rb").read()) == sha(src)
            rows.append({"file": os.path.basename(p), "size": len(src), "mode": mode, "enc_ms": e["ms"],
                         "dec_ms": d["ms"], "overhead": e["out"] - e["in"], "ok": same})
            print(f"  {os.path.basename(p)[:21]:<22}{len(src):>11,}  {mode:<6}{e['ms']:>10.1f}{d['ms']:>13.1f}"
                  f"{e['out'] - e['in']:>6}  {(G + 'збіг' if same else R + 'РІЗНІ') + N}".replace(",", " "))
    return rows


def part2(kr, path, work):
    print(f"\n{B}Частина 2. Атаки (очікується відмова){N}")
    data = os.urandom(300_000)                               # 5 сегментів по 64 КіБ
    blob = encrypt_bytes(kr, "eval", data, "gcm", b"contract.pdf")
    hl = len(read_header(io.BytesIO(blob)).raw)
    seg = 65536 + 16
    other = encrypt_bytes(kr, "eval", os.urandom(300_000), "gcm", b"contract.pdf")
    cbc = encrypt_bytes(kr, "eval", data, "cbc", b"contract.pdf")
    rows = []

    def attempt(name, fn):
        try:
            fn()
            rows.append({"attack": name, "detected": False, "error": "—"})
            print(f"  {R}✘ НЕ виявлено{N}  {name}")
        except VaultError as e:
            rows.append({"attack": name, "detected": True, "error": type(e).__name__, "msg": str(e)})
            print(f"  {G}✔ {type(e).__name__:<15}{N}{name}")

    # 1. масовий bit-flip
    rnd = random.Random(7)
    positions = rnd.sample(range(len(blob)), 400)
    det = 0
    for p in positions:
        b = bytearray(blob)
        b[p] ^= 1 << rnd.randrange(8)
        try:
            decrypt_bytes(kr, bytes(b))
        except VaultError:
            det += 1
    rows.append({"attack": "bit-flip у 400 випадкових позиціях", "detected": det == 400, "error": f"{det}/400"})
    print(f"  {(G + '✔') if det == 400 else (R + '✘')} {det}/400 {N}       інвертування 1 біта у 400 випадкових позиціях (заголовок/дані/теги)")

    def swap(b, i, j):
        b = bytearray(b)
        si, sj = b[hl + i * seg: hl + (i + 1) * seg], b[hl + j * seg: hl + (j + 1) * seg]
        b[hl + i * seg: hl + (i + 1) * seg], b[hl + j * seg: hl + (j + 1) * seg] = sj, si
        return bytes(b)

    attempt("перестановка сегментів 1 і 2", lambda: decrypt_bytes(kr, swap(blob, 1, 2)))
    attempt("видалення середнього сегмента", lambda: decrypt_bytes(kr, blob[:hl + seg] + blob[hl + 2 * seg:]))
    attempt("обрізання на межі сегмента (відкинуто останній)", lambda: decrypt_bytes(kr, blob[:hl + 4 * seg]))
    attempt("обрізання на 1 байт", lambda: decrypt_bytes(kr, blob[:-1]))
    attempt("дописування сегмента з іншого файлу", lambda: decrypt_bytes(kr, blob + other[hl:hl + seg]))
    attempt("підстановка сегмента з іншого файлу (той самий ключ)",
            lambda: decrypt_bytes(kr, blob[:hl + seg] + other[hl + seg:hl + 2 * seg] + blob[hl + 2 * seg:]))
    kid = read_header(io.BytesIO(blob)).kid
    alt_kid = "eval:v1" if kid != "eval:v1" else "eval:v2"
    attempt(f"заголовок: kid {kid} → {alt_kid} (плутанина ключів)",
            lambda: decrypt_bytes(kr, blob.replace(kid.encode(), alt_kid.encode(), 1)))
    attempt("заголовок: зміна AAD (ім'я файлу)", lambda: decrypt_bytes(kr, blob.replace(b"contract.pdf", b"contract.pdx", 1)))
    attempt("заголовок: режим 1 (GCM) → 2 (CBC)", lambda: decrypt_bytes(kr, blob[:5] + b"\x02" + blob[6:]))
    attempt("не контейнер (довільний файл)", lambda: decrypt_bytes(kr, b"PK\x03\x04" + os.urandom(500)))
    b = bytearray(cbc)
    b[-40] ^= 1
    attempt("CBC+HMAC: зміна останнього блока (спроба padding oracle)", lambda: decrypt_bytes(kr, bytes(b)))
    attempt("CBC+HMAC: зміна IV у заголовку", lambda: decrypt_bytes(kr, cbc[:hl + 2] + bytes([cbc[hl + 2] ^ 1]) + cbc[hl + 3:]))
    attempt("невірний майстер-пароль", lambda: Keyring.open(path, "Wrong-Master-2026"))
    db = json.load(open(path))
    vers = db["keys"]["eval"]["versions"]
    alt = json.loads(json.dumps(db))
    alt["keys"]["eval"]["versions"][0]["uses"] = 0
    p2 = os.path.join(work, "ks_uses.json")
    json.dump(alt, open(p2, "w"))
    attempt("keystore: обнулено лічильник використань", lambda: Keyring.open(p2, PW))
    alt = json.loads(json.dumps(db))
    alt["kdf"]["memory_kib"] = 8
    json.dump(alt, open(p2, "w"))
    attempt("keystore: занижено параметри Argon2id", lambda: Keyring.open(p2, PW))
    if len(vers) > 1:
        alt = json.loads(json.dumps(db))
        v = alt["keys"]["eval"]["versions"]
        v[0]["wrapped"], v[1]["wrapped"] = v[1]["wrapped"], v[0]["wrapped"]
        json.dump(alt, open(p2, "w"))
        attempt("keystore: переставлено обгорнуті ключі версій", lambda: Keyring.open(p2, PW))
    # rollback: старий, але справжній keystore
    attempt_rb = os.path.join(work, "ks_old.json")
    shutil.copy(path, attempt_rb)
    kr.rotate("eval", "rollback-test")
    old = Keyring.open(attempt_rb, PW)
    rows.append({"attack": "rollback keystore до старої копії", "detected": False, "error": "обмеження"})
    print(f"  {Y}⚠ не виявлено{N}   rollback keystore до старої справжньої копії (generation {old.db['generation']} "
          f"< {kr.db['generation']}) — потрібен зовнішній якір лічильника")
    old.lock()
    kr.set_state(kid, "disabled")
    attempt("розшифрування ключем у стані disabled", lambda: decrypt_bytes(kr, blob))
    return rows


def part3(kr, path):
    print(f"\n{B}Частина 3. Властивості та швидкодія{N}")
    hs, salts, prefixes = set(), set(), set()
    for _ in range(20_000):
        b = encrypt_bytes(kr, "props", b"", "gcm")
        h = read_header(io.BytesIO(b))
        salts.add(h.salt)
        prefixes.add(h.nonce)
        hs.add(b)
    print(f"  20 000 шифрувань порожнього повідомлення: унікальних salt {len(salts)}, nonce-префіксів {len(prefixes)}, "
          f"шифртекстів {len(hs)}")
    db = json.load(open(path))
    t = []
    for _ in range(5):
        s = time.perf_counter()
        derive_kek("guess-password-1", os.urandom(16), db["kdf"])
        t.append(time.perf_counter() - s)
    per = statistics.median(t)
    space = 62 ** 12
    years = space / 2 / (1 / per) / 3600 / 24 / 365
    print(f"  Argon2id (64 МіБ): {per * 1000:.0f} мс на 1 спробу пароля → ≈{1 / per:.0f} спроб/с на ядро; "
          f"12 символів [A-Za-z0-9]: ≈{years:.1e} років на ядро")
    speed = []
    for mb in (1, 10, 100):
        data = os.urandom(mb << 20)
        for mode in ("gcm", "cbc"):
            te, td = [], []
            for _ in range(3):
                s = time.perf_counter()
                blob = encrypt_bytes(kr, "props", data, mode)
                te.append(time.perf_counter() - s)
                s = time.perf_counter()
                decrypt_bytes(kr, blob)
                td.append(time.perf_counter() - s)
            e, d = mb / statistics.median(te), mb / statistics.median(td)
            speed.append({"mb": mb, "mode": mode, "enc": e, "dec": d, "overhead": len(blob) - len(data)})
            print(f"  {mb:>4} МіБ  {mode:<4} шифр. {e:7.0f} МіБ/с   розшифр. {d:7.0f} МіБ/с   +{len(blob) - len(data)} Б")
    return {"unique": [len(salts), len(prefixes), len(hs)], "argon_ms": per * 1000, "years": years, "speed": speed}


def main():
    work = tempfile.mkdtemp(prefix="kv_eval_")
    path = os.path.join(work, "keystore.json")
    try:
        kr = Keyring.create(path, PW)
        kr.new_key("eval")
        kr.new_key("props")
        kr.db["policy"]["max_uses"] = 10 ** 9
        kr._save()
        r1 = part1(kr, work)
        kr.rotate("eval")                     # друга версія для атак на keystore
        kr2 = Keyring.open(path, PW)
        r2 = part2(kr2, path, work)
        r3 = part3(kr2, path)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "security_eval.json"), "w", encoding="utf-8") as f:
        json.dump({"real_data": r1, "attacks": r2, "props": r3}, f, ensure_ascii=False, indent=2)
    det = sum(1 for r in r2 if r["detected"])
    print(f"\n{B}Підсумок: атак виявлено {det} з {len(r2)}; відкритий текст при відмові не видається.{N}")


if __name__ == "__main__":
    main()
