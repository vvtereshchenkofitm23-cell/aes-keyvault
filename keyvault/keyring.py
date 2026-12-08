"""Сховище ключів (KMS) за схемою envelope encryption.

    майстер-пароль --Argon2id(salt 16 Б, t=3, m=64 МіБ, p=4)--> KEK (256 біт, лише в пам'яті)
    KEK --AES Key Wrap with Padding (RFC 5649)--> обгорнуті ключі даних (DEK) у keystore.json
    KEK --HKDF--> ключ HMAC, яким підписано ВЕСЬ keystore.json (виявлення будь-якої зміни)

Ключі даних мають мітку (label) і версії v1, v2, ... Ідентифікатор ключа — "label:vN".
Стани версії:
    active       — шифрування і розшифрування (одна на мітку)
    decrypt-only — після ротації: лише розшифрування старих даних
    disabled     — тимчасово заблокований (не розшифровує), можна ввімкнути знову
    destroyed    — обгорнутий ключ стерто (crypto-shredding), дані безповоротно недоступні
Політика ротації: max_age_days і max_uses; при перевищенні активний ключ автоматично
ротується перед наступним шифруванням.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import (InvalidUnwrap, aes_key_unwrap_with_padding,
                                                    aes_key_wrap_with_padding)

from .errors import AuthError, KeyStateError, PolicyError

FORMAT = "keyvault/1"
KDF_DEFAULT = {"alg": "argon2id", "iterations": 3, "memory_kib": 65536, "lanes": 4}
KDF_MIN_MEMORY = 19456          # мінімум OWASP для Argon2id (19 МіБ)
POLICY_DEFAULT = {"max_age_days": 90, "max_uses": 100_000, "auto_rotate": True}
DAY = 86400


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def check_password(pw: str) -> None:
    if len(pw) < 12 or not re.search(r"\d", pw) or not re.search(r"[^\W\d_]", pw):
        raise PolicyError("майстер-пароль: щонайменше 12 символів, літери та цифри")


def derive_kek(password: str, salt: bytes, kdf: dict) -> bytes:
    return Argon2id(salt=salt, length=32, iterations=kdf["iterations"], lanes=kdf["lanes"],
                    memory_cost=kdf["memory_kib"]).derive(password.encode("utf-8"))


@dataclass
class DataKey:
    kid: str        # "label:vN"
    label: str
    version: int
    key: bytes      # відкритий ключ даних — існує лише в пам'яті


class Keyring:
    """Розблоковане сховище. Створюється через Keyring.create() або Keyring.open()."""

    def __init__(self, path: str, db: dict, kek: bytes):
        self.path, self.db, self._kek = path, db, bytearray(kek)

    # ------------------------------------------------------------------ io
    @staticmethod
    def _canon(db: dict) -> bytes:
        body = {k: v for k, v in db.items() if k != "mac"}
        return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()

    def _mac_key(self) -> bytes:
        return HKDF(hashes.SHA256(), 32, None, b"keyvault/keystore-mac").derive(bytes(self._kek))

    def _save(self) -> None:
        self.db["generation"] += 1                       # монотонний лічильник змін
        self.db["mac"] = b64e(hmac.new(self._mac_key(), self._canon(self.db), hashlib.sha256).digest())
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".keystore.", dir=d)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    @classmethod
    def create(cls, path: str, password: str, kdf: dict | None = None, policy: dict | None = None) -> "Keyring":
        if os.path.exists(path):
            raise PolicyError(f"сховище {path} уже існує")
        check_password(password)
        kdf = dict(kdf or KDF_DEFAULT)
        if kdf["memory_kib"] < KDF_MIN_MEMORY:
            raise PolicyError("занизькі параметри Argon2id")
        salt = secrets.token_bytes(16)
        db = {"format": FORMAT, "kdf": {**kdf, "salt": b64e(salt)}, "policy": dict(policy or POLICY_DEFAULT),
              "generation": 0, "created": int(time.time()), "keys": {}}
        kr = cls(path, db, derive_kek(password, salt, kdf))
        kr._save()
        return kr

    @classmethod
    def open(cls, path: str, password: str) -> "Keyring":
        if not os.path.exists(path):
            raise KeyStateError("сховище ключів не знайдено — виконайте init")
        try:
            with open(path, encoding="utf-8") as f:
                db = json.load(f)
            kdf = db["kdf"]
            if db.get("format") != FORMAT or kdf["memory_kib"] < KDF_MIN_MEMORY:
                raise ValueError
            kek = derive_kek(password, b64d(kdf["salt"]), kdf)
        except (OSError, ValueError, KeyError, TypeError):
            raise AuthError("Keystore defect: невірний майстер-пароль або сховище пошкоджено") from None
        kr = cls(path, db, kek)
        mac = hmac.new(kr._mac_key(), cls._canon(db), hashlib.sha256).digest()
        if not hmac.compare_digest(b64e(mac), db.get("mac", "")):
            kr.lock()
            raise AuthError("Keystore defect: невірний майстер-пароль або сховище пошкоджено")
        return kr

    def lock(self) -> None:
        for i in range(len(self._kek)):
            self._kek[i] = 0

    # ------------------------------------------------------------ ключі
    def _wrap(self, key: bytes) -> str:
        return b64e(aes_key_wrap_with_padding(bytes(self._kek), key))

    def _unwrap(self, blob: str) -> bytes:
        try:
            return aes_key_unwrap_with_padding(bytes(self._kek), b64d(blob))
        except InvalidUnwrap:
            raise AuthError("Keystore defect: невірний майстер-пароль або сховище пошкоджено") from None

    def labels(self) -> list[str]:
        return list(self.db["keys"])

    def versions(self, label: str) -> list[dict]:
        if label not in self.db["keys"]:
            raise KeyStateError(f"ключа '{label}' немає")
        return self.db["keys"][label]["versions"]

    def new_key(self, label: str, bits: int = 256) -> str:
        if not re.fullmatch(r"[a-z0-9_-]{1,32}", label):
            raise PolicyError("мітка: латинські літери/цифри/_-, до 32 символів")
        if label in self.db["keys"]:
            raise PolicyError(f"ключ '{label}' уже існує — використайте rotate")
        if bits not in (128, 192, 256):
            raise PolicyError("довжина ключа AES: 128/192/256")
        self.db["keys"][label] = {"bits": bits, "versions": []}
        return self._add_version(label)

    def _add_version(self, label: str) -> str:
        entry = self.db["keys"][label]
        ver = len(entry["versions"]) + 1
        dek = secrets.token_bytes(entry["bits"] // 8)            # CSPRNG ОС
        entry["versions"].append({"version": ver, "state": "active", "created": int(time.time()),
                                  "uses": 0, "wrapped": self._wrap(dek),
                                  "fp": hashlib.sha256(b"kid-fp" + dek).hexdigest()[:12]})
        self._save()
        return f"{label}:v{ver}"

    def rotate(self, label: str, reason: str = "manual") -> tuple[str, str]:
        vers = self.versions(label)
        old = next((v for v in vers if v["state"] == "active"), None)
        if old:
            old["state"] = "decrypt-only"
            old["retired"] = int(time.time())
            old["retire_reason"] = reason
        new = self._add_version(label)
        return (f"{label}:v{old['version']}" if old else "-"), new

    def set_state(self, kid: str, state: str) -> None:
        label, ver = parse_kid(kid)
        v = self.versions(label)[ver - 1]
        if v["state"] == "destroyed":
            raise KeyStateError(f"{kid} знищено")
        if state == "destroyed":
            v["wrapped"] = None
        elif state == "active":
            raise PolicyError("активною стає лише нова версія (rotate)")
        v["state"] = state
        self._save()

    def change_password(self, new_password: str) -> int:
        """Нова сіль + новий KEK; усі DEK переобгортаються, дані не перешифровуються."""
        check_password(new_password)
        plain = {}
        for label, e in self.db["keys"].items():
            for v in e["versions"]:
                if v["wrapped"]:
                    plain[(label, v["version"])] = self._unwrap(v["wrapped"])
        salt = secrets.token_bytes(16)
        self.db["kdf"]["salt"] = b64e(salt)
        self.lock()
        self._kek = bytearray(derive_kek(new_password, salt, self.db["kdf"]))
        for (label, ver), dek in plain.items():
            self.db["keys"][label]["versions"][ver - 1]["wrapped"] = self._wrap(dek)
        self._save()
        return len(plain)

    # ------------------------------------------- видача ключа для операцій
    def key_for_encrypt(self, label: str) -> tuple[DataKey, str | None]:
        """Повертає активний ключ; за потреби спершу виконує автоматичну ротацію."""
        vers = self.versions(label)
        act = next((v for v in vers if v["state"] == "active"), None)
        note = None
        pol = self.db["policy"]
        if act is None:
            raise KeyStateError(f"у '{label}' немає активної версії — виконайте rotate")
        age = (time.time() - act["created"]) / DAY
        if pol["auto_rotate"] and (act["uses"] >= pol["max_uses"] or age >= pol["max_age_days"]):
            why = "max_uses" if act["uses"] >= pol["max_uses"] else "max_age"
            old, new = self.rotate(label, reason=f"auto:{why}")
            note = f"автоматична ротація ({why}): {old} → {new}"
            act = self.versions(label)[-1]
        act["uses"] += 1
        self._save()
        return DataKey(f"{label}:v{act['version']}", label, act["version"], self._unwrap(act["wrapped"])), note

    def key_for_decrypt(self, kid: str) -> DataKey:
        label, ver = parse_kid(kid)
        vers = self.versions(label)
        if not 1 <= ver <= len(vers):
            raise KeyStateError(f"версії {kid} немає у сховищі")
        v = vers[ver - 1]
        if v["state"] in ("disabled", "destroyed"):
            raise KeyStateError(f"ключ {kid} має стан '{v['state']}' — розшифрування заборонено")
        return DataKey(kid, label, ver, self._unwrap(v["wrapped"]))


def parse_kid(kid: str) -> tuple[str, int]:
    m = re.fullmatch(r"([a-z0-9_-]{1,32}):v(\d{1,6})", kid or "")
    if not m:
        raise KeyStateError(f"некоректний ідентифікатор ключа '{kid}'")
    return m.group(1), int(m.group(2))
