"""Chained operations log. The digest covers the record without itself. Dropping a line breaks prev."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .constants import CHAIN_GENESIS
from .errors import CharterFail


class OpsLog:
    BANNED = ("master_secret", "INSECURE", "psi", "vault_tile", "cap_key", "private_key")

    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else None
        self.lines: List[str] = []
        self.prev = CHAIN_GENESIS

    def emit(self, event: str, **fields: Any) -> Dict[str, Any]:
        rec: Dict[str, Any] = {
            "ts": time.time(),
            "event": event,
            "module": "Bohei-Shield.v2.1",
            "prev": self.prev,
        }
        for k, v in fields.items():
            if v is None:
                continue
            rec[k] = v
        raw = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode()
        low = raw.decode().lower()
        for banned in self.BANNED:
            if banned.lower() in low:
                raise CharterFail(f"ops log refused banned token: {banned}")
        chain = hashlib.sha256(raw).hexdigest()
        rec["chain"] = chain
        line = json.dumps(rec, separators=(",", ":"), sort_keys=True)
        self.prev = chain
        self.lines.append(line)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        return rec

    @staticmethod
    def verify_lines(lines: List[str]) -> bool:
        prev = CHAIN_GENESIS
        for line in lines:
            if not line.strip():
                continue
            rec = json.loads(line)
            chain = rec.pop("chain", None)
            raw = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode()
            if chain != hashlib.sha256(raw).hexdigest():
                return False
            if rec.get("prev") != prev:
                return False
            prev = chain
        return True
