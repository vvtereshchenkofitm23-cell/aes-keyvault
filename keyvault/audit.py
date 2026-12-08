"""Журнал операцій (JSON Lines). Паролі, ключі, nonce і вміст не записуються."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

LOG_PATH = os.environ.get("KEYVAULT_LOG", "vault/audit.jsonl")
_DENY = {"password", "key", "dek", "kek", "nonce", "salt", "plaintext"}


def log(op: str, status: str, **fields) -> None:
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "op": op, "status": status}
    rec.update({k: ("***" if k in _DENY else v) for k, v in fields.items() if v is not None})
    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def tail(n: int = 15) -> list[dict]:
    if not os.path.exists(LOG_PATH):
        return []
    with open(LOG_PATH, encoding="utf-8") as f:
        return [json.loads(l) for l in f.readlines()[-n:] if l.strip()]
