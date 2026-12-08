#!/usr/bin/env python3
"""Дослідження режимів AES: ECB, CBC, CFB, OFB, CTR, GCM (завдання 1-2).

Експерименти (на «сирих» режимах бібліотеки cryptography, без захисту модуля):
  E1  витік структури в ECB — шифрування растрового зображення;
  E2  поширення помилки — 1 інвертований біт шифртексту → скільки байтів відкритого тексту зіпсовано;
  E3  податливість (malleability) — цілеспрямована зміна суми платежу без знання ключа;
  E4  повтор IV/nonce — що дізнається атакувальник із двох шифртекстів з однаковим IV;
  E5  швидкодія шифрування/розшифрування 32 МіБ.
Результати: research/out/*.png, research/out/modes_lab.json
"""
from __future__ import annotations

import json
import os
import statistics
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.decrepit.ciphers.modes import CFB, OFB   # застарілі режими винесено в decrepit
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
TTY = sys.stdout.isatty()
B, G, R, Y, N = ("\033[1m", "\033[32m", "\033[31;1m", "\033[33m", "\033[0m") if TTY else ("",) * 5
KEY = bytes(range(32))           # фіксований ключ, щоб результати відтворювались
IV = bytes(16)


def raw(mode: str, iv=IV):
    return {"ECB": modes.ECB(), "CBC": modes.CBC(iv), "CFB": CFB(iv), "OFB": OFB(iv),
            "CTR": modes.CTR(iv)}[mode]


def enc(mode, data, iv=IV, key=KEY):
    if mode == "GCM":
        return AESGCM(key).encrypt(iv[:12], data, None)
    e = Cipher(algorithms.AES(key), raw(mode, iv)).encryptor()
    return e.update(data) + e.finalize()


def dec(mode, data, iv=IV, key=KEY):
    if mode == "GCM":
        return AESGCM(key).decrypt(iv[:12], data, None)
    d = Cipher(algorithms.AES(key), raw(mode, iv)).decryptor()
    return d.update(data) + d.finalize()


# ---------------------------------------------------------------------------- E1
def make_picture(w=480, h=288) -> Image.Image:
    """Оригінальна картинка з великими однотонними ділянками (замок і напис)."""
    im = Image.new("RGB", (w, h), (236, 240, 245))
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, w, 64], fill=(28, 72, 140))
    d.arc([60, 60, 180, 180], 180, 360, fill=(40, 40, 40), width=22)
    d.rectangle([48, 120, 192, 250], fill=(245, 180, 40))
    d.ellipse([108, 160, 132, 184], fill=(40, 40, 40))
    d.rectangle([115, 175, 125, 215], fill=(40, 40, 40))
    try:
        f = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 78)
    except OSError:
        f = ImageFont.load_default()
    d.text((230, 120), "AES", font=f, fill=(200, 30, 50))
    d.rectangle([230, 220, 450, 240], fill=(28, 72, 140))
    return im


def e1_ecb_picture():
    im = make_picture()
    data = im.tobytes()
    data += b"\x00" * (-len(data) % 16)
    panels = [("Оригінал", im)]
    for m in ("ECB", "CBC", "GCM"):
        ct = enc(m, data, os.urandom(16))[: len(im.tobytes())]
        panels.append((f"AES-{m}", Image.frombytes("RGB", im.size, ct)))
    pad, cap = 10, 30
    W = 2 * im.width + 3 * pad
    H = 2 * (im.height + cap) + 3 * pad
    out = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(out)
    f = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 18)
    for k, (t, p) in enumerate(panels):
        x = pad + (k % 2) * (im.width + pad)
        y = pad + (k // 2) * (im.height + cap + pad)
        d.text((x, y), t, font=f, fill=(25, 25, 25))
        out.paste(p, (x, y + cap))
    os.makedirs(OUT, exist_ok=True)
    out.save(os.path.join(OUT, "ecb_picture.png"))
    blocks = [data[i:i + 16] for i in range(0, len(data), 16)]
    ecb = enc("ECB", data)
    eb = [ecb[i:i + 16] for i in range(0, len(ecb), 16)]
    cbc = enc("CBC", data, os.urandom(16))
    cb = [cbc[i:i + 16] for i in range(0, len(cbc), 16)]
    res = {"blocks": len(blocks), "unique_plain": len(set(blocks)), "unique_ecb": len(set(eb)),
           "unique_cbc": len(set(cb))}
    print(f"{B}E1. ECB і структура даних{N} (зображення {im.width}×{im.height}, {len(blocks)} блоків по 16 Б)")
    print(f"    унікальних блоків: відкритий текст {res['unique_plain']}, ECB {res['unique_ecb']} "
          f"({R}однакові блоки → однаковий шифртекст{N}), CBC {res['unique_cbc']}")
    print(f"    → research/out/ecb_picture.png")
    return res


# ---------------------------------------------------------------------------- E2
def e2_error_propagation():
    pt = os.urandom(4096)
    rows = []
    print(f"\n{B}E2. Поширення помилки: інвертовано 1 біт у байті 165 шифртексту (блок 10){N}")
    print(f"    {'режим':<6}{'зіпсовано байтів':>18}{'зіпсовано блоків':>18}   результат")
    for m in ("ECB", "CBC", "CFB", "OFB", "CTR", "GCM"):
        ct = bytearray(enc(m, pt))
        ct[165] ^= 0x01
        try:
            out = dec(m, bytes(ct))
            diff = [i for i in range(len(pt)) if pt[i] != out[i]]
            blocks = sorted({i // 16 for i in diff})
            note = "помилку НЕ виявлено"
            rows.append({"mode": m, "bytes": len(diff), "blocks": len(blocks), "detected": False})
            print(f"    {m:<6}{len(diff):>18}{len(blocks):>18}   {Y}{note}{N} (блоки {blocks})")
        except InvalidTag:
            rows.append({"mode": m, "bytes": None, "blocks": None, "detected": True})
            print(f"    {m:<6}{'—':>18}{'—':>18}   {G}тег не збігся, дані не видано{N}")
    return rows


# ---------------------------------------------------------------------------- E3
def e3_malleability():
    msg = b"SUM:0000100;TO:IVANENKO;CUR:UAH;"            # 32 Б = 2 блоки
    pos = msg.index(b"0000100")                         # змінюємо '0000100' → '9000100'
    print(f"\n{B}E3. Податливість: атакувальник без ключа змінює суму в платежі{N}")
    print(f"    оригінал: {msg.decode()}")
    rows = []
    for m in ("ECB", "CBC", "CFB", "OFB", "CTR", "GCM"):
        ct = bytearray(enc(m, msg))
        iv = bytearray(IV)
        if m == "ECB":
            ct[16:32], ct[0:16] = ct[0:16], ct[16:32]        # можна лише переставити/повторити блоки
        elif m == "CBC":
            iv[pos] ^= ord("0") ^ ord("9")                   # зміна IV → точкова зміна 1-го блока
        else:
            ct[pos] ^= ord("0") ^ ord("9")                   # потокові режими: XOR у потрібному місці
        try:
            out = dec(m, bytes(ct), bytes(iv))
            hit = b"SUM:9000100" in out
            shown = out.decode("latin-1")
            shown = "".join(ch if 32 <= ord(ch) < 127 else "·" for ch in shown)
            verdict = (f"{R}сума змінена, не виявлено{N}" if hit else f"{Y}структуру змінено (перестановка блоків), не виявлено{N}")
            rows.append({"mode": m, "forged": hit, "detected": False, "result": shown})
        except InvalidTag:
            shown, verdict = "—", f"{G}виявлено (InvalidTag){N}"
            rows.append({"mode": m, "forged": False, "detected": True, "result": None})
        print(f"    {m:<5}{shown:<34} {verdict}")
    return rows


# ---------------------------------------------------------------------------- E4
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def e4_iv_reuse():
    p1 = b"ACCOUNT=UA21305;PIN=4471;LIMIT=50000;NOTE=urgent"
    p2 = b"ACCOUNT=UA21305;PIN=9083;LIMIT=99000;NOTE=normal"
    print(f"\n{B}E4. Повтор IV/nonce: два повідомлення з тим самим IV, атакувальник знає 1-ше{N}")
    rows = []
    for m in ("ECB", "CBC", "CFB", "OFB", "CTR", "GCM"):
        c1, c2 = enc(m, p1.ljust(64, b".")), enc(m, p2.ljust(64, b"."))
        if m in ("OFB", "CTR", "GCM"):
            rec = xor(xor(c1, c2), p1)[: len(p2)]
            leak = f"відновлено ВЕСЬ 2-й текст: «{rec.decode('latin-1')[:44]}…»"
            if m == "GCM":
                leak += " + можлива підробка тегів"
            col = R
        elif m == "CFB":
            rec = xor(xor(c1, c2), p1)[:16]
            leak = f"XOR 1-го блока: «{rec.decode('latin-1')}» відкрито, далі — шум"
            col = Y
        else:
            same = sum(1 for i in range(0, 64, 16) if c1[i:i + 16] == c2[i:i + 16])
            leak = f"видно, що {same} з 4 блоків збігаються (однаковий початок повідомлень)" if m == "CBC" \
                else f"детермінований: {same} з 4 блоків однакові, видно навіть без повтору IV"
            col = Y
        rows.append({"mode": m, "leak": leak})
        print(f"    {m:<5}{col}{leak}{N}")
    return rows


# ---------------------------------------------------------------------------- E5
def e5_speed(mib=32, reps=5):
    data = os.urandom(mib << 20)
    rows = []
    print(f"\n{B}E5. Швидкодія ({mib} МіБ у пам'яті, медіана з {reps}){N}")
    print(f"    {'режим':<6}{'шифр., МіБ/с':>14}{'розшифр., МіБ/с':>17}   паралельність")
    par = {"ECB": "шифр.+розшифр.", "CBC": "лише розшифр.", "CFB": "лише розшифр.", "OFB": "немає",
           "CTR": "шифр.+розшифр.", "GCM": "шифр.+розшифр."}
    for m in ("ECB", "CBC", "CFB", "OFB", "CTR", "GCM"):
        ct = enc(m, data)
        te, td = [], []
        for _ in range(reps):
            t = time.perf_counter()
            enc(m, data)
            te.append(time.perf_counter() - t)
            t = time.perf_counter()
            dec(m, ct)
            td.append(time.perf_counter() - t)
        e, d = mib / statistics.median(te), mib / statistics.median(td)
        rows.append({"mode": m, "enc": e, "dec": d, "parallel": par[m]})
        print(f"    {m:<6}{e:>14.0f}{d:>17.0f}   {par[m]}")
    return rows


def main():
    os.makedirs(OUT, exist_ok=True)
    res = {"E1": e1_ecb_picture(), "E2": e2_error_propagation(), "E3": e3_malleability(),
           "E4": e4_iv_reuse(), "E5": e5_speed()}
    with open(os.path.join(OUT, "modes_lab.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(f"\nРезультати → research/out/modes_lab.json, research/out/ecb_picture.png")


if __name__ == "__main__":
    main()
