"""Hybrid X25519 + ML-KEM. Either shared secret alone is not the AEAD key. Local BSAI1 stays XChaCha."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .constants import HYBRID_INFO, HYBRID_SALT
from .errors import PersistClosed
from .persist import CRYPTO_AVAILABLE

if CRYPTO_AVAILABLE:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM1024PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
else:
    InvalidSignature = Exception  # type: ignore
    MLKEM768PrivateKey = None  # type: ignore


def pq_available() -> bool:
    return bool(CRYPTO_AVAILABLE and MLKEM768PrivateKey is not None)


def derive_hybrid(x_ss: bytes, ml_ss: bytes) -> bytes:
    if not CRYPTO_AVAILABLE:
        raise PersistClosed("fail-closed: hybrid KEM unavailable")
    if len(x_ss) != 32 or len(ml_ss) != 32:
        raise PersistClosed("hybrid shared-secret length rejected")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HYBRID_SALT,
        info=HYBRID_INFO,
    ).derive(x_ss + ml_ss)


@dataclass
class HybridKeys:
    profile: str
    x25519: object
    mlkem: object
    mldsa: object

    @classmethod
    def generate(cls, profile: str = "standard") -> "HybridKeys":
        if not pq_available():
            raise PersistClosed("fail-closed: ML-KEM/ML-DSA not exposed by cryptography")
        if profile == "high":
            return cls("high", X25519PrivateKey.generate(), MLKEM1024PrivateKey.generate(), MLDSA87PrivateKey.generate())
        if profile != "standard":
            raise PersistClosed("unknown hybrid profile")
        return cls("standard", X25519PrivateKey.generate(), MLKEM768PrivateKey.generate(), MLDSA65PrivateKey.generate())

    def sign(self, message: bytes) -> bytes:
        return self.mldsa.sign(message)

    def verify(self, signature: bytes, message: bytes) -> bool:
        try:
            self.mldsa.public_key().verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def x25519_raw(self) -> bytes:
        return self.x25519.public_key().public_bytes_raw()

    def mlkem_pem(self) -> bytes:
        return self.mlkem.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )


def seal_for_peer(peer_x_raw: bytes, peer_ml_pem: bytes, plaintext: bytes) -> bytes:
    """eph(32) || u16(ml_ct_len) || ml_ct || nonce(12) || chacha ciphertext."""
    if not pq_available():
        raise PersistClosed("fail-closed: hybrid KEM unavailable")
    peer_x = X25519PublicKey.from_public_bytes(peer_x_raw)
    peer_ml = serialization.load_pem_public_key(peer_ml_pem)
    eph = X25519PrivateKey.generate()
    x_ss = eph.exchange(peer_x)
    ml_ss, ml_ct = peer_ml.encapsulate()
    key = derive_hybrid(x_ss, ml_ss)
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, HYBRID_INFO)
    eph_raw = eph.public_key().public_bytes_raw()
    return eph_raw + len(ml_ct).to_bytes(2, "big") + ml_ct + nonce + ct


def open_for_self(keys: HybridKeys, package: bytes) -> bytes:
    if len(package) < 32 + 2 + 12 + 16:
        raise PersistClosed("hybrid package truncated")
    eph_raw = package[:32]
    ct_len = int.from_bytes(package[32:34], "big")
    start = 34
    if len(package) < start + ct_len + 12 + 16:
        raise PersistClosed("hybrid package truncated")
    ml_ct = package[start : start + ct_len]
    nonce = package[start + ct_len : start + ct_len + 12]
    ct = package[start + ct_len + 12 :]
    x_ss = keys.x25519.exchange(X25519PublicKey.from_public_bytes(eph_raw))
    ml_ss = keys.mlkem.decapsulate(ml_ct)
    key = derive_hybrid(x_ss, ml_ss)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, HYBRID_INFO)
