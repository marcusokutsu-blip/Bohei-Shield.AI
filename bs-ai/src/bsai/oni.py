"""ONI exact-replay memory. Notes are not matches. Wildcards are not immunity."""

from __future__ import annotations

import fnmatch
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ThreatSignature:
    sig_id: str
    category: str
    env_type: str
    actor_id: str
    resource_pattern: str
    body_hash: str
    min_G: float
    min_kappa: float
    target_kind: str
    authoritative: bool = True
    freeze_seals: bool = False
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    hit_count: int = 1
    prev_digest: str = "0" * 64
    digest: str = ""

    def finalize_digest(self) -> str:
        payload = {
            "sig_id": self.sig_id,
            "category": self.category,
            "env_type": self.env_type,
            "actor_id": self.actor_id,
            "resource_pattern": self.resource_pattern,
            "body_hash": self.body_hash,
            "min_G": round(self.min_G, 5),
            "min_kappa": round(self.min_kappa, 5),
            "target_kind": self.target_kind,
            "authoritative": self.authoritative,
            "hit_count": self.hit_count,
            "prev_digest": self.prev_digest,
        }
        raw = json_dumps(payload)
        self.digest = hashlib.sha256(raw).hexdigest()
        return self.digest

    def to_json_obj(self) -> Dict[str, Any]:
        if not self.digest:
            self.finalize_digest()
        return {
            "sig_id": self.sig_id,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "hit_count": self.hit_count,
            "category": self.category,
            "authoritative": self.authoritative,
            "pattern": {
                "env_type": self.env_type,
                "actor_id": self.actor_id,
                "resource_pattern": self.resource_pattern,
                "body_hash": self.body_hash,
                "integrity_profile": {"min_G": round(self.min_G, 5), "min_kappa": round(self.min_kappa, 5)},
            },
            "lockdown": {"target_kind": self.target_kind, "freeze_seals": self.freeze_seals},
            "prev_digest": self.prev_digest,
            "digest": self.digest,
        }


def json_dumps(payload: Dict[str, Any]) -> bytes:
    import json

    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()


class OniLedger:
    def __init__(self) -> None:
        self.signatures: Dict[str, ThreatSignature] = {}
        self.prev_digest = "0" * 64

    @staticmethod
    def body_fingerprint(body: str) -> str:
        norm = " ".join(body.lower().split())
        if not norm:
            return "empty"
        return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def make_sig_id(category: str, env_type: str, body_hash: str, resource: str) -> str:
        raw = f"{category}|{env_type}|{body_hash}|{resource}".encode("utf-8")
        return "oni-" + hashlib.sha256(raw).hexdigest()[:12]

    def record(
        self,
        category: str,
        env_type: str,
        actor_id: str,
        resource: str,
        body: str,
        G: float = 0.0,
        kappa: float = 0.0,
        target_kind: str = "agent",
        freeze_seals: bool = False,
        authoritative: bool = True,
    ) -> ThreatSignature:
        bhash = self.body_fingerprint(body)
        res_pat = resource or "*"
        sig_id = self.make_sig_id(category, env_type, bhash, res_pat)
        now = time.time()
        existing = self.signatures.get(sig_id)
        if existing is not None:
            existing.last_seen = now
            existing.hit_count += 1
            existing.min_G = max(existing.min_G, G)
            existing.min_kappa = max(existing.min_kappa, kappa)
            existing.authoritative = existing.authoritative or authoritative
            existing.finalize_digest()
            return existing
        sig = ThreatSignature(
            sig_id=sig_id,
            category=category,
            env_type=env_type,
            actor_id=actor_id,
            resource_pattern=res_pat,
            body_hash=bhash,
            min_G=G,
            min_kappa=kappa,
            target_kind=target_kind,
            authoritative=authoritative,
            freeze_seals=freeze_seals,
            first_seen=now,
            last_seen=now,
            prev_digest=self.prev_digest,
        )
        sig.finalize_digest()
        self.prev_digest = sig.digest
        self.signatures[sig_id] = sig
        return sig

    def note(self, **kwargs: Any) -> ThreatSignature:
        kwargs["authoritative"] = False
        return self.record(**kwargs)

    def match(
        self,
        env_type: str,
        actor_id: str,
        resource: str,
        body: str,
        G: float = 0.0,
        kappa: float = 0.0,
    ) -> Optional[ThreatSignature]:
        """Exact replay of an authoritative deny. actor '*' is not a wildcard."""
        bhash = self.body_fingerprint(body)
        res_val = resource or "*"
        for sig in self.signatures.values():
            if not sig.authoritative or sig.env_type != env_type:
                continue
            if sig.actor_id == "*":
                continue
            if bhash != "empty" and sig.body_hash == bhash and sig.actor_id == actor_id:
                return sig
            if bhash == "empty" and sig.body_hash == "empty" and sig.actor_id == actor_id:
                if not fnmatch.fnmatch(res_val, sig.resource_pattern):
                    continue
                drift = (sig.min_G > 0.0 and G >= sig.min_G) or (sig.min_kappa > 0.0 and kappa >= sig.min_kappa)
                specific = sig.resource_pattern != "*" and res_val == sig.resource_pattern
                if drift or specific:
                    return sig
        return None

    def export_records(self) -> List[Dict[str, Any]]:
        return [s.to_json_obj() for s in self.signatures.values()]

    def load_records(self, records: List[Dict[str, Any]]) -> None:
        self.signatures.clear()
        self.prev_digest = "0" * 64
        for item in records:
            pat = item.get("pattern", {})
            res_prof = pat.get("integrity_profile", {})
            lk = item.get("lockdown", {})
            sig = ThreatSignature(
                sig_id=str(item["sig_id"]),
                category=str(item.get("category", "unknown")),
                env_type=str(pat.get("env_type", "query")),
                actor_id=str(pat.get("actor_id", "unknown")),
                resource_pattern=str(pat.get("resource_pattern", "*")),
                body_hash=str(pat.get("body_hash", "empty")),
                min_G=float(res_prof.get("min_G", 0.0)),
                min_kappa=float(res_prof.get("min_kappa", 0.0)),
                target_kind=str(lk.get("target_kind", "agent")),
                authoritative=bool(item.get("authoritative", True)),
                freeze_seals=bool(lk.get("freeze_seals", False)),
                first_seen=float(item.get("first_seen", time.time())),
                last_seen=float(item.get("last_seen", time.time())),
                hit_count=int(item.get("hit_count", 1)),
                prev_digest=str(item.get("prev_digest", "0" * 64)),
                digest=str(item.get("digest", "")),
            )
            if not sig.digest:
                sig.finalize_digest()
            self.signatures[sig.sig_id] = sig
            self.prev_digest = sig.digest
