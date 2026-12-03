"""BSAI1 envelopes. Stock AEAD only. HKDF salt lives in the master meta, never in the ops log."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

from .constants import ENVELOPE_MAGIC, MASTER_META
from .errors import PersistClosed

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes

    try:
        from cryptography.hazmat.primitives.ciphers.aead import XChaCha20Poly1305

        AEAD_NAME = "xchacha"
        AEAD_CLS = XChaCha20Poly1305
        AEAD_NONCE = 24
    except ImportError:
        AEAD_NAME = "chacha"
        AEAD_CLS = ChaCha20Poly1305
        AEAD_NONCE = 12
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    AEAD_NAME = "none"
    AEAD_CLS = None
    AEAD_NONCE = 0
    hashes = None  # type: ignore
    HKDF = None  # type: ignore


def atomic_write(path: Path, data: bytes) -> None:
    """Write-temp, fsync, replace. A crash cannot leave a half blob."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        written = 0
        while written < len(data):
            written += os.write(fd, data[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(path))
    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def parse_header(blob: bytes) -> Dict[str, Any]:
    if not blob.startswith(ENVELOPE_MAGIC):
        raise PersistClosed("missing BSAI1 envelope")
    n = int.from_bytes(blob[5:9], "big")
    return json.loads(blob[9 : 9 + n].decode())


class EnvelopeSeal:
    def __init__(self, master_secret: Optional[bytes] = None, generation: int = 1, salt: Optional[bytes] = None):
        self.enabled = CRYPTO_AVAILABLE
        self.master_secret = master_secret or os.urandom(32)
        self.generation = int(generation)
        self.salt = os.urandom(32) if salt is None else salt

    @classmethod
    def load_or_create(cls, path: Path) -> "EnvelopeSeal":
        meta_path = path.with_name(MASTER_META)
        generation = 1
        salt: Optional[bytes] = None
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text())
                generation = int(meta.get("generation", 1))
                if meta.get("salt"):
                    salt = bytes.fromhex(meta["salt"])
            except (OSError, ValueError, json.JSONDecodeError):
                generation = 1
                salt = None
        if path.exists():
            return cls(path.read_bytes()[:32], generation=generation, salt=salt if salt is not None else b"")
        seal = cls(os.urandom(32), generation=generation, salt=salt)
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, seal.master_secret)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        seal.persist_master(path)
        return seal

    def persist_master(self, path: Path) -> None:
        atomic_write(path, self.master_secret)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        atomic_write(
            path.with_name(MASTER_META),
            json.dumps(
                {
                    "generation": self.generation,
                    "aead": AEAD_NAME,
                    "v": 2,
                    "salt": self.salt.hex() if self.salt else "",
                    "rotated_ts": time.time(),
                }
            ).encode(),
        )

    def _key(self, kind: str, epoch: int, version: int = 2, gen: Optional[int] = None) -> bytes:
        if not self.enabled:
            raise PersistClosed("fail-closed: cryptography missing")
        g = self.generation if gen is None else int(gen)
        prefix = "bsai-v1" if int(version) == 1 else "bsai-v2"
        salt = self.salt or None
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=f"{prefix}|{kind}|e{epoch}|g{g}".encode(),
        ).derive(self.master_secret)

    def wrap(self, plaintext: bytes, kind: str, epoch: int, version: int = 2) -> bytes:
        key = self._key(kind, epoch, version=version, gen=self.generation)
        aead = AEAD_CLS(key)
        nonce = os.urandom(AEAD_NONCE)
        header = json.dumps(
            {
                "v": int(version),
                "kind": kind,
                "epoch": epoch,
                "gen": self.generation,
                "aead": AEAD_NAME,
            },
            separators=(",", ":"),
        ).encode()
        ct = aead.encrypt(nonce, plaintext, header)
        return ENVELOPE_MAGIC + len(header).to_bytes(4, "big") + header + nonce + ct

    def unwrap(self, blob: bytes, expect_kind: Optional[str] = None) -> bytes:
        if blob.startswith(b"INSECURE:") or blob.startswith(b"{") or blob.startswith(b"\x93NUMPY"):
            raise PersistClosed("unsealed blob refused (RT-7)")
        if not blob.startswith(ENVELOPE_MAGIC):
            raise PersistClosed("missing BSAI1 envelope")
        n = int.from_bytes(blob[5:9], "big")
        header = json.loads(blob[9 : 9 + n].decode())
        if expect_kind and header.get("kind") != expect_kind:
            raise PersistClosed("envelope kind mismatch")
        rest = blob[9 + n :]
        nonce, ct = rest[:AEAD_NONCE], rest[AEAD_NONCE:]
        hdr_ver = int(header.get("v", 1))
        hdr_gen = int(header.get("gen", self.generation))
        key = self._key(header["kind"], int(header["epoch"]), version=hdr_ver, gen=hdr_gen)
        return AEAD_CLS(key).decrypt(nonce, ct, json.dumps(header, separators=(",", ":")).encode())
