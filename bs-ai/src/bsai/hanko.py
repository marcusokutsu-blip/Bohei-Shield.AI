"""Hanko. A tool runs only when both stamps match the weights, the corpus, and the manifest.

Ed25519 alone is not enough. ML-DSA-65 alone is not enough.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from .errors import PersistClosed
from .hybrid import pq_available


def bind_message(weights: bytes, corpus: bytes, tools: bytes) -> bytes:
    def digest(blob: bytes) -> bytes:
        return hashlib.sha256(blob).digest()

    return b"hanko-v1|" + digest(weights) + digest(corpus) + digest(tools)


@dataclass
class HankoStamp:
    ed25519: bytes
    mldsa_pem: bytes
    ed_sig: bytes
    mldsa_sig: bytes


class Hanko:
    def __init__(self) -> None:
        if not pq_available():
            raise PersistClosed("fail-closed: ML-DSA not exposed by cryptography")
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        self._ed = Ed25519PrivateKey.generate()
        self._mldsa = MLDSA65PrivateKey.generate()

    def seal(self, weights: bytes, corpus: bytes, tools: bytes) -> HankoStamp:
        from cryptography.hazmat.primitives import serialization

        message = bind_message(weights, corpus, tools)
        return HankoStamp(
            ed25519=self._ed.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            ),
            mldsa_pem=self._mldsa.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
            ed_sig=self._ed.sign(message),
            mldsa_sig=self._mldsa.sign(message),
        )


def admit(stamp: Optional[HankoStamp], weights: bytes, corpus: bytes, tools: bytes) -> bool:
    if stamp is None or not pq_available():
        return False
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    message = bind_message(weights, corpus, tools)
    try:
        Ed25519PublicKey.from_public_bytes(stamp.ed25519).verify(stamp.ed_sig, message)
    except (InvalidSignature, ValueError):
        return False
    try:
        key = serialization.load_pem_public_key(stamp.mldsa_pem)
        key.verify(stamp.mldsa_sig, message)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
