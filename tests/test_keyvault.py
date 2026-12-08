"""Автотести модуля keyvault: pytest -v"""
import io
import json
import os

import pytest

from keyvault.container import (decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file, inspect,
                                read_header, rekey_file)
from keyvault.errors import AuthError, FormatError, IntegrityError, KeyStateError, PolicyError
from keyvault.keyring import Keyring

PW = "Pytest-Master-2026"
FAST = {"alg": "argon2id", "iterations": 1, "memory_kib": 19456, "lanes": 1}   # пришвидшено для тестів


@pytest.fixture
def kr(tmp_path):
    k = Keyring.create(str(tmp_path / "ks.json"), PW, kdf=FAST)
    k.new_key("t")
    return k


@pytest.mark.parametrize("mode", ["gcm", "cbc"])
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 65535, 65536, 65537, 200_000])
def test_roundtrip(kr, mode, size):
    data = os.urandom(size)
    assert decrypt_bytes(kr, encrypt_bytes(kr, "t", data, mode, b"ctx", seg=65536)) == data


def test_roundtrip_file_and_aad(kr, tmp_path):
    src = tmp_path / "звіт.txt"
    src.write_text("Привіт, AES!" * 1000, encoding="utf-8")
    encrypt_file(kr, "t", str(src), str(tmp_path / "a.kv"))
    r = decrypt_file(kr, str(tmp_path / "a.kv"), str(tmp_path / "b.txt"))
    assert (tmp_path / "b.txt").read_bytes() == src.read_bytes()
    assert r["aad"] == "звіт.txt"
    assert inspect(str(tmp_path / "a.kv"))["kid"] == "t:v1"


def test_ciphertext_never_repeats(kr):
    blobs = {encrypt_bytes(kr, "t", b"A" * 64) for _ in range(200)}
    assert len(blobs) == 200


def test_no_ecb_like_pattern(kr):
    data = b"\x00" * 16 * 256
    blob = encrypt_bytes(kr, "t", data)
    body = blob[len(read_header(io.BytesIO(blob)).raw):-16]
    blocks = [body[i:i + 16] for i in range(0, len(body), 16)]
    assert len(set(blocks)) == len(blocks)


@pytest.mark.parametrize("mode", ["gcm", "cbc"])
def test_every_byte_tamper_detected(kr, mode):
    blob = encrypt_bytes(kr, "t", os.urandom(300), mode, b"x")
    for i in range(len(blob)):
        b = bytearray(blob)
        b[i] ^= 0x80
        with pytest.raises((IntegrityError, FormatError, KeyStateError)):
            decrypt_bytes(kr, bytes(b))


def test_stream_reorder_truncate_append(kr):
    blob = encrypt_bytes(kr, "t", os.urandom(4 * 4096 + 10), seg=4096)
    hl, s = len(read_header(io.BytesIO(blob)).raw), 4096 + 16
    seg = [blob[hl + i * s: hl + (i + 1) * s] for i in range(5)]
    h = blob[:hl]
    for bad in (h + seg[1] + seg[0] + b"".join(seg[2:]), h + b"".join(seg[:4]), h + b"".join(seg) + seg[0],
                h + seg[0] + b"".join(seg[2:])):
        with pytest.raises(IntegrityError):
            decrypt_bytes(kr, bad)


def test_wrong_password_and_tampered_store(kr, tmp_path):
    with pytest.raises(AuthError):
        Keyring.open(kr.path, "Wrong-Master-2026")
    db = json.loads(open(kr.path).read())
    db["policy"]["max_uses"] = 10 ** 9
    (tmp_path / "x.json").write_text(json.dumps(db))
    with pytest.raises(AuthError):
        Keyring.open(str(tmp_path / "x.json"), PW)


def test_no_plaintext_secrets_on_disk(kr):
    raw = open(kr.path, encoding="utf-8").read()
    assert PW not in raw
    dk, _ = kr.key_for_encrypt("t")
    assert dk.key.hex() not in raw and __import__("base64").b64encode(dk.key).decode() not in raw


def test_rotation_dual_read_write(kr, tmp_path):
    old = encrypt_bytes(kr, "t", b"old data")
    assert kr.rotate("t") == ("t:v1", "t:v2")
    new = encrypt_bytes(kr, "t", b"new data")
    assert read_header(io.BytesIO(new)).kid == "t:v2"
    assert decrypt_bytes(kr, old) == b"old data"          # dual-read
    (tmp_path / "o.kv").write_bytes(old)
    r = rekey_file(kr, "t", str(tmp_path / "o.kv"), str(tmp_path / "n.kv"))
    assert r["from"] == "t:v1" and r["kid"] == "t:v2"


def test_auto_rotation_policy(kr):
    kr.db["policy"]["max_uses"] = 2
    kids = [read_header(io.BytesIO(encrypt_bytes(kr, "t", b"x"))).kid for _ in range(5)]
    assert kids == ["t:v1", "t:v1", "t:v2", "t:v2", "t:v3"]


def test_disable_destroy(kr):
    blob = encrypt_bytes(kr, "t", b"secret")
    kr.rotate("t")
    kr.set_state("t:v1", "disabled")
    with pytest.raises(KeyStateError):
        decrypt_bytes(kr, blob)
    kr.set_state("t:v1", "destroyed")
    assert kr.versions("t")[0]["wrapped"] is None
    with pytest.raises(KeyStateError):
        decrypt_bytes(kr, blob)


def test_change_password_keeps_data(kr):
    blob = encrypt_bytes(kr, "t", b"payload")
    salt = kr.db["kdf"]["salt"]
    kr.change_password("New-Master-2027x")
    assert kr.db["kdf"]["salt"] != salt
    k2 = Keyring.open(kr.path, "New-Master-2027x")
    assert decrypt_bytes(k2, blob) == b"payload"
    with pytest.raises(AuthError):
        Keyring.open(kr.path, PW)


def test_policy_validation(kr, tmp_path):
    with pytest.raises(PolicyError):
        Keyring.create(str(tmp_path / "w.json"), "short1")
    with pytest.raises(PolicyError):
        encrypt_bytes(kr, "t", b"x", "ecb")
    with pytest.raises(PolicyError):
        kr.new_key("Bad Label!")
    with pytest.raises(FormatError):
        decrypt_bytes(kr, b"not a container at all")
