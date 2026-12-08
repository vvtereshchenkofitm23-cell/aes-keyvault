#!/usr/bin/env python3
"""keyvault — простий застосунок (CLI) для демонстрації модуля шифрування AES і KMS.

Пароль ніколи не передається аргументом командного рядка (він потрапив би в історію
оболонки та список процесів) — лише прихованим введенням (getpass).
Змінна KEYVAULT_PASSWORD призначена тільки для автотестів.

Приклади:
    python app/keyvault_cli.py init
    python app/keyvault_cli.py key new docs
    python app/keyvault_cli.py enc data/zvit.docx out/zvit.kv --label docs
    python app/keyvault_cli.py dec out/zvit.kv out/zvit.docx
    python app/keyvault_cli.py key rotate docs
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from keyvault import audit  # noqa: E402
from keyvault.container import (decrypt_file, encrypt_file, inspect, read_header,  # noqa: E402
                                rekey_file)
from keyvault.errors import PolicyError, VaultError  # noqa: E402
from keyvault.keyring import Keyring  # noqa: E402

TTY = sys.stdout.isatty()
_c = (lambda n: (lambda s: f"\033[{n}m{s}\033[0m")) if TTY else (lambda n: (lambda s: str(s)))
G, R, Y, B, D, C = _c("32"), _c("31;1"), _c("33"), _c("1"), _c("2"), _c("36")
VAULT = os.environ.get("KEYVAULT_PATH", "vault/keystore.json")


def pw(prompt="Майстер-пароль: ", confirm=False) -> str:
    env = os.environ.get("KEYVAULT_PASSWORD")
    if env:
        return env
    p = getpass.getpass(prompt)
    if confirm and getpass.getpass("Повторіть пароль: ") != p:
        raise VaultError("паролі не збігаються")
    return p


def opened() -> Keyring:
    return Keyring.open(VAULT, pw())


def human(n):
    return f"{n} Б" if n < 1024 else (f"{n / 1024:.1f} КіБ" if n < 1 << 20 else f"{n / 1048576:.2f} МіБ")


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def ok(msg):
    print(G("✔ ") + msg)


# ------------------------------------------------------------------ команди
def cmd_init(a):
    p = pw("Новий майстер-пароль (≥12, літери+цифри): ", confirm=True)
    kr = Keyring.create(VAULT, p)
    k = kr.db["kdf"]
    ok(f"сховище створено: {VAULT}")
    print(f"  KDF: Argon2id, t={k['iterations']}, m={k['memory_kib'] // 1024} МіБ, p={k['lanes']}, сіль 16 Б (CSPRNG)")
    print(f"  Політика ротації: {kr.db['policy']}")
    audit.log("init", "OK")


def cmd_key(a):
    kr = opened()
    if a.action == "new":
        kid = kr.new_key(a.target, a.bits)
        ok(f"створено ключ {B(kid)} (AES-{a.bits}, CSPRNG), збережено обгорнутим AES-KWP (RFC 5649)")
        audit.log("key_new", "OK", kid=kid)
    elif a.action == "rotate":
        old, new = kr.rotate(a.target)
        ok(f"ротація: {old} → decrypt-only, новий активний ключ {B(new)}")
        audit.log("key_rotate", "OK", old=old, new=new)
    elif a.action in ("disable", "destroy"):
        if a.action == "destroy" and input(f"Знищити {a.target}? Дані під ним стануть недоступні. Введіть YES: ") != "YES":
            return print("скасовано")
        kr.set_state(a.target, "disabled" if a.action == "disable" else "destroyed")
        ok(f"{a.target} → {a.action}d")
        audit.log("key_" + a.action, "OK", kid=a.target)
    elif a.action == "list":
        pol = kr.db["policy"]
        print(B(f"  {'ключ':<14}{'стан':<14}{'створено':<18}{'шифрувань':>10}  відбиток"))
        for label in kr.labels():
            for v in kr.versions(label):
                st = v["state"]
                col = {"active": G, "decrypt-only": Y}.get(st, R)
                print(f"  {label + ':v' + str(v['version']):<14}{col(f'{st:<14}')}"
                      f"{datetime.fromtimestamp(v['created']).strftime('%Y-%m-%d %H:%M'):<18}"
                      f"{v['uses']:>10}  {v['fp']}")
        print(D(f"  політика: ротація після {pol['max_uses']} шифрувань або {pol['max_age_days']} днів, "
                f"авто={pol['auto_rotate']}; generation={kr.db['generation']}"))
    kr.lock()


def cmd_policy(a):
    kr = opened()
    if a.max_uses:
        kr.db["policy"]["max_uses"] = a.max_uses
    if a.max_age is not None:
        kr.db["policy"]["max_age_days"] = a.max_age
    kr._save()
    ok(f"політика: {kr.db['policy']}")
    audit.log("policy", "OK", **kr.db["policy"])


def cmd_enc(a):
    if a.mode not in ("gcm", "cbc"):
        audit.log("encrypt", "FAIL", file=os.path.basename(a.inp), error="PolicyError", mode=a.mode)
        raise PolicyError(f"режим {a.mode.upper()} заборонено політикою модуля: "
                          "ECB розкриває структуру даних, CFB/OFB не мають автентифікації (див. research/modes_lab.py)")
    kr = opened()
    try:
        r = encrypt_file(kr, a.label, a.inp, a.out, a.mode, a.aad)
    except VaultError as e:
        audit.log("encrypt", "FAIL", file=os.path.basename(a.inp), error=type(e).__name__)
        raise
    finally:
        kr.lock()
    if r["note"]:
        print(Y("↻ " + r["note"]))
    ok(f"{a.inp} → {a.out}")
    print(f"  алгоритм: {r['mode']}, AES-{r['bits']}, ключ {B(r['kid'])}")
    print(f"  {human(r['in'])} → {human(r['out'])} (заголовок {r['header']} Б, сегментів {r['segments']}), "
          f"{r['ms']:.1f} мс")
    audit.log("encrypt", "OK", file=os.path.basename(a.inp), kid=r["kid"], mode=r["mode"], size=r["in"], ms=round(r["ms"], 2))


def cmd_dec(a):
    kr = opened()
    try:
        r = decrypt_file(kr, a.inp, a.out)
    except VaultError as e:
        audit.log("decrypt", "FAIL", file=os.path.basename(a.inp), error=type(e).__name__)
        raise
    finally:
        kr.lock()
    ok(f"{a.inp} → {a.out}  (автентичність перевірено)")
    print(f"  алгоритм: {r['mode']}, ключ {B(r['kid'])}, AAD: «{r['aad']}», {human(r['out'])}, {r['ms']:.1f} мс")
    audit.log("decrypt", "OK", file=os.path.basename(a.inp), kid=r["kid"], size=r["out"], ms=round(r["ms"], 2))


def cmd_info(a):
    i = inspect(a.inp)
    print(B(f"Контейнер {a.inp}"))
    for k, v in i.items():
        if v is not None:
            print(f"  {k:<16}{v}")


def cmd_rekey(a):
    kr = opened()
    r = rekey_file(kr, a.label, a.inp, a.out)
    kr.lock()
    ok(f"перешифровано {a.inp}: {r['from']} → {B(r['kid'])}  ({a.out})")
    audit.log("rekey", "OK", file=os.path.basename(a.inp), old=r["from"], new=r["kid"])


def cmd_passwd(a):
    kr = opened()
    n = kr.change_password(pw("Новий майстер-пароль: ", confirm=True))
    kr.lock()
    ok(f"пароль змінено: нова сіль, новий KEK, переобгорнуто {n} ключ(ів); дані не перешифровувались")
    audit.log("passwd", "OK", rewrapped=n)


def cmd_tamper(a):
    with open(a.inp, "rb") as f:
        data = bytearray(f.read())
    with open(a.inp, "rb") as f:
        hl = len(read_header(f).raw)
    if a.where == "truncate":
        data = data[:-(a.n or 100)]
        what = f"обрізано {a.n or 100} байтів у кінці"
    elif a.where == "swap":
        seg = 64 * 1024 + 16
        s1, s2 = data[hl:hl + seg], data[hl + seg:hl + 2 * seg]
        if len(s2) < seg:
            raise VaultError("файл має менше двох повних сегментів")
        data[hl:hl + 2 * seg] = s2 + s1
        what = "переставлено сегменти 0 і 1"
    else:
        pos = {"header": hl - 3, "body": hl + (len(data) - hl) // 2, "tag": len(data) - 1}[a.where]
        data[pos] ^= 0x01
        what = f"інвертовано 1 біт у байті {pos} ({a.where})"
    with open(a.out, "wb") as f:
        f.write(data)
    print(Y("⚠ ") + f"створено змінену копію {a.out}: {what}")
    audit.log("tamper_sim", "OK", file=os.path.basename(a.inp), where=a.where)


def cmd_hash(a):
    hs = [sha(p) for p in a.files]
    for p, h in zip(a.files, hs):
        print(f"  {h[:40]}…  {p}")
    if len(hs) == 2:
        (ok("файли ідентичні") if hs[0] == hs[1] else print(R("✘ файли різні")))


def cmd_log(a):
    for r in audit.tail(a.n):
        st = G(r["status"]) if r["status"] == "OK" else R(r["status"])
        rest = " ".join(f"{k}={v}" for k, v in r.items() if k not in ("ts", "op", "status"))
        print(f"  {r['ts'][11:19]} {st:<4} {r['op']:<11} {rest}"[:160])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="keyvault", description="AES-GCM шифрування файлів з керуванням ключами")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("init", help="створити сховище ключів")
    k = sp.add_parser("key", help="керування ключами")
    k.add_argument("action", choices=["new", "list", "rotate", "disable", "destroy"])
    k.add_argument("target", nargs="?", default="default", help="мітка або label:vN")
    k.add_argument("--bits", type=int, default=256)
    p = sp.add_parser("policy", help="політика ротації")
    p.add_argument("--max-uses", type=int)
    p.add_argument("--max-age", type=int)
    e = sp.add_parser("enc", help="зашифрувати файл")
    e.add_argument("inp")
    e.add_argument("out")
    e.add_argument("--label", default="default")
    e.add_argument("--mode", default="gcm", choices=["gcm", "cbc", "ecb", "cfb", "ofb"])
    e.add_argument("--aad", help="додаткові автентифіковані дані (за замовч. — ім'я файлу)")
    d = sp.add_parser("dec", help="розшифрувати файл")
    d.add_argument("inp")
    d.add_argument("out")
    i = sp.add_parser("info", help="заголовок контейнера")
    i.add_argument("inp")
    r = sp.add_parser("rekey", help="перешифрувати активним ключем")
    r.add_argument("inp")
    r.add_argument("out")
    r.add_argument("--label", default="default")
    sp.add_parser("passwd", help="змінити майстер-пароль")
    t = sp.add_parser("tamper", help="імітація атаки на контейнер")
    t.add_argument("inp")
    t.add_argument("out")
    t.add_argument("--where", default="body", choices=["header", "body", "tag", "truncate", "swap"])
    t.add_argument("-n", type=int)
    h = sp.add_parser("hash", help="SHA-256 і порівняння файлів")
    h.add_argument("files", nargs="+")
    lg = sp.add_parser("log", help="журнал")
    lg.add_argument("-n", type=int, default=15)
    a = ap.parse_args(argv)
    try:
        {"init": cmd_init, "key": cmd_key, "policy": cmd_policy, "enc": cmd_enc, "dec": cmd_dec,
         "info": cmd_info, "rekey": cmd_rekey, "passwd": cmd_passwd, "tamper": cmd_tamper,
         "hash": cmd_hash, "log": cmd_log}[a.cmd](a)
    except VaultError as ex:
        print(R("✘ ") + str(ex))
        if a.cmd in ("key", "passwd", "policy", "rekey"):
            audit.log(a.cmd, "FAIL", error=type(ex).__name__)
        return 1
    except FileNotFoundError as ex:
        print(R("✘ ") + f"файл не знайдено: {ex.filename}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
