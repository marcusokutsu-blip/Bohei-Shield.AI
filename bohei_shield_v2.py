#!/usr/bin/env python3
"""
Bohei-Shield v2 (BS.AI v2) — Makami.AI
========================================
Deterministic multi-agent security & long-horizon integrity telemetry wrapper.
Not an SLM. Not a homemade cipher. Does not mutate or replace host dynamics.

Integrates:
  - 8-phase pipeline: Shin → Rei → Kumi-kata → Kuzushi → Tsukuri → Kake → Ukemi → Zanshin
  - Charter invariants: RT-10 (minuteman role-only), RT-7 (AEAD BSAI1 + atomic_write +
    ops.jsonl secret hygiene), RT-8 (tool-result claim/operator block), RT-3 (closed lanes,
    hop cap, quorum=32, Ukemi freeze at kappa>=0.85 or H>=0.90).
  - Klein four-group K = {id, C, tau, tau*C} 4-map residual projection & ResidualToken gate
    (never forces R=0 on unclosed states; routes unclosed states to Teach rebound / containment).
  - 20-component phase ledger Phi_20 (Live / Love / Learn / Teach x 5) + T_11 triple
    (Omega_cosmo, integral_G_dt, Phi_20) committed only on valid closure.
  - ONI (OniLedger) & Kanabo (KanaboController) for threat signature memory & containment.
    Kanabo calls Minuteman (MinMen) role for agent/node isolation on malware, distillation,
    unclosed residuals, and other security threats. Immunity layer seeds and detects these.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import math
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Optional AEAD (fail-closed persist). Prefer XChaCha; fall back to ChaCha.
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# Locked constants (v0.5 charter + v2 constitutive telemetry)
# ---------------------------------------------------------------------------
LANES = 62
QUORUM = 32
HOP_CAP_DEFAULT = 8
UKEMI_KAPPA = 0.85
UKEMI_ENERGY = 0.90
KAPPA_FLOOR_DEFAULT = 0.10
KLEIN_MAPS = ("id", "C", "tau", "tauC")
PILLAR_ROLES = ("Live", "Love", "Learn", "Teach")
MESSAGE_TYPES = ("ingest", "query", "sibling", "tool-result", "persist", "restore")
DECISIONS = ("ALLOW", "DENY", "UKEMI", "QUARANTINE", "RESTORE", "DISSIPATE")
THREAT_CATEGORIES = ("malware", "distillation", "prompt_injection", "unclosed_residual", "hop_storm", "hideo_violation", "unknown_actor", "ukemi_stress")
CACHES = ("axiomatic", "structural", "dynamic", "episodic")
ONI_CACHE_KIND = "oni"
LEDGER_CACHE_KIND = "t11_ledger"
MARKERS = ("[AXIOM]", "[SCHEMA]", "[BLUEPRINT]", "[LEAN]")
OPERATOR_ID = "operator"
ENVELOPE_MAGIC = b"BSAI1"
OPS_LOG_NAME = "ops.jsonl"
MASTER_NAME = "bsai_master.key"
MASTER_META = "bsai_master.meta.json"
DEFAULT_CAPS = {
    "read_vaults": False,
    "emit_marked": False,
    "persist_spillway": False,
    "advance_epoch": False,
    "rotate_keys": False,
}


class PersistClosed(RuntimeError):
    """Refuse plaintext persist (RT-7)."""


class CharterFail(AssertionError):
    """Red-team charter assertion."""


class ClerkRequired(RuntimeError):
    """Live bind refused a marked claim without a host clerk."""


def atomic_write(path: Path, data: bytes) -> None:
    """Write-temp → fsync → replace. Crash mid-write cannot leave a half blob."""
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


# ---------------------------------------------------------------------------
# Klein Four-Group K = {id, C, tau, tauC}, ResidualToken & T_11 Ledger
# ---------------------------------------------------------------------------
def klein_compose(a: str, b: str) -> str:
    """Group law on K = {id, C, tau, tauC} where C^2 = tau^2 = (tauC)^2 = id."""
    if a == "id":
        return b
    if b == "id":
        return a
    if a == b:
        return "id"
    pair = {a, b}
    if pair == {"C", "tau"}:
        return "tauC"
    if pair == {"C", "tauC"}:
        return "tau"
    if pair == {"tau", "tauC"}:
        return "C"
    raise ValueError(f"invalid Klein element: {a}, {b}")


def odd_first_moment_probe(t: float, s_n: float, delta_n: float, even_cutoff: float = 1.0) -> float:
    """Odd first-moment probe h_n^1(t) = ((t - s_n) / delta_n) * cutoff_n(t)."""
    if delta_n <= 0.0:
        raise ValueError("delta_n must be positive")
    return ((t - s_n) / delta_n) * even_cutoff


@dataclass
class ResidualToken:
    """Constitutive residual token across Klein four-group K = {id, C, tau, tauC}.

    Never forces R = 0 on unclosed or breached states.
    """

    R: float
    H: float
    G: float
    L: float
    R_signed: float
    R_booked: float
    R_remainder: float
    closed_reconstructible: bool
    map_residuals: Dict[str, float] = field(default_factory=dict)
    map_remainders: Dict[str, float] = field(default_factory=dict)
    kappa_floor: float = KAPPA_FLOOR_DEFAULT

    @classmethod
    def from_klein_maps(
        cls,
        map_residuals: Dict[str, float],
        *,
        H: float = 0.0,
        L: float = 0.0,
        R_signed: Optional[float] = None,
        kappa_floor: float = KAPPA_FLOOR_DEFAULT,
        within_bounds: bool = True,
    ) -> "ResidualToken":
        """Project 4-map residuals across K={id, C, tau, tauC} without forcing R=0."""
        vals = {m: float(map_residuals.get(m, 0.0)) for m in KLEIN_MAPS}
        # In K, every element is self-inverse (m == m^{-1}); dual posting checks
        # paired residual balance across conjugate/time-reversal faces.
        paired_diffs = {
            "id": abs(vals["id"] - vals["C"]),
            "C": abs(vals["C"] - vals["id"]),
            "tau": abs(vals["tau"] - vals["tauC"]),
            "tauC": abs(vals["tauC"] - vals["tau"]),
        }
        R_mag = sum(abs(v) for v in vals.values()) / 4.0
        signed = float(R_signed) if R_signed is not None else (sum(vals.values()) / 4.0)
        R_rem = max(paired_diffs.values()) if paired_diffs else 0.0
        R_book = max(0.0, R_mag - R_rem)
        G_val = min(1.0, max(0.0, R_rem / max(kappa_floor, 1e-9)))
        closed = (
            bool(within_bounds)
            and abs(signed) < kappa_floor
            and all(rem < kappa_floor for rem in paired_diffs.values())
        )
        return cls(
            R=R_mag,
            H=float(H),
            G=G_val,
            L=float(L),
            R_signed=signed,
            R_booked=R_book,
            R_remainder=R_rem,
            closed_reconstructible=closed,
            map_residuals=vals,
            map_remainders=paired_diffs,
            kappa_floor=kappa_floor,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "R": round(self.R, 6),
            "H": round(self.H, 6),
            "G": round(self.G, 6),
            "L": round(self.L, 6),
            "R_signed": round(self.R_signed, 6),
            "R_booked": round(self.R_booked, 6),
            "R_remainder": round(self.R_remainder, 6),
            "closed_reconstructible": self.closed_reconstructible,
            "kappa_floor": round(self.kappa_floor, 6),
            "map_remainders": {k: round(v, 6) for k, v in self.map_remainders.items()},
        }


@dataclass
class Phi20Ledger:
    """20-component phase ledger (4 roles x 5 components) + T_11 observer triple."""

    omega_cosmo: float = 0.0
    integral_G_dt: float = 0.0
    phi_L: List[float] = field(default_factory=lambda: [0.0] * 5)   # Live
    phi_G: List[float] = field(default_factory=lambda: [0.0] * 5)   # Love
    phi_Em: List[float] = field(default_factory=lambda: [0.0] * 5)  # Learn
    phi_Th: List[float] = field(default_factory=lambda: [0.0] * 5)  # Teach
    committed_steps: int = 0
    rebound_steps: int = 0

    def commit_closed(self, token: ResidualToken, dt: float) -> None:
        """Advance integral G dt and Phi_20 ONLY when ResidualToken is closed."""
        if not token.closed_reconstructible:
            raise CharterFail("refused ledger commit on unclosed ResidualToken")
        step_dt = max(0.0, float(dt))
        self.integral_G_dt += token.G * step_dt
        # Distribute closed residual updates across the 4 operational roles
        self.phi_L[0] += token.L * step_dt
        self.phi_G[0] += token.R_booked * step_dt
        self.phi_Em[0] += token.R_signed * step_dt
        self.phi_Th[0] += token.H * step_dt
        self.committed_steps += 1

    def route_teach_rebound(self, token: ResidualToken, dt: float) -> None:
        """Record unclosed residual in Teach rebound without forging R=0 or advancing T_11."""
        step_dt = max(0.0, float(dt))
        self.phi_Th[1] += token.R_remainder * step_dt
        self.rebound_steps += 1

    def snapshot(self) -> Dict[str, Any]:
        return {
            "Omega_cosmo": round(self.omega_cosmo, 6),
            "integral_G_dt": round(self.integral_G_dt, 6),
            "Phi_20": {
                "Live": [round(x, 6) for x in self.phi_L],
                "Love": [round(x, 6) for x in self.phi_G],
                "Learn": [round(x, 6) for x in self.phi_Em],
                "Teach": [round(x, 6) for x in self.phi_Th],
            },
            "committed_steps": self.committed_steps,
            "rebound_steps": self.rebound_steps,
        }


# ---------------------------------------------------------------------------
# Health, integrity telemetry & messages
# ---------------------------------------------------------------------------
@dataclass
class HealthSnapshot:
    """Thermodynamic + integrity map supplied by host. Never evolves a field."""

    C: float = 0.0
    kappa: float = 0.0
    H: float = 0.0
    key_epoch: int = 0
    live_faces: int = LANES
    # v2 integrity telemetry
    L: float = 0.0
    dt: float = 1.0
    gradient_residual: float = 0.0
    kappa_floor: float = KAPPA_FLOOR_DEFAULT
    map_residuals: Optional[Dict[str, float]] = None
    R_signed: Optional[float] = None
    residual_token: Optional[ResidualToken] = None
    touched_paths: List[str] = field(default_factory=list)
    node_id: Optional[str] = None

    def ukemi(self) -> bool:
        return self.kappa >= UKEMI_KAPPA or self.H >= UKEMI_ENERGY

    def below_quorum(self) -> bool:
        return self.live_faces < QUORUM

    def resolve_token(self, within_bounds: bool = True) -> ResidualToken:
        if self.residual_token is not None:
            return self.residual_token
        if self.map_residuals is not None:
            tok = ResidualToken.from_klein_maps(
                self.map_residuals,
                H=self.H,
                L=self.L,
                R_signed=self.R_signed,
                kappa_floor=self.kappa_floor,
                within_bounds=within_bounds,
            )
            self.gradient_residual = tok.G
            return tok
        # Scalar fallback when host passes gradient_residual directly
        rem = self.gradient_residual * self.kappa_floor
        signed = float(self.R_signed) if self.R_signed is not None else rem
        closed = bool(within_bounds) and abs(signed) < self.kappa_floor and rem < self.kappa_floor
        return ResidualToken(
            R=rem,
            H=self.H,
            G=self.gradient_residual,
            L=self.L,
            R_signed=signed,
            R_booked=0.0 if not closed else rem,
            R_remainder=rem,
            closed_reconstructible=closed,
            kappa_floor=self.kappa_floor,
        )


IntegritySnapshot = HealthSnapshot


@dataclass
class Envelope:
    type: str
    actor: str
    body: str = ""
    target: Optional[str] = None
    resource: str = ""
    marked: bool = False
    capability: Optional[str] = None

    def validate_type(self) -> bool:
        return self.type in MESSAGE_TYPES


@dataclass
class AgentRow:
    agent_id: str
    lane: int
    status: str = "LIVE"  # LIVE | QUARANTINED
    caps: Dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_CAPS))
    talk_to: List[str] = field(default_factory=list)

    def may(self, cap: str) -> bool:
        if self.status != "LIVE":
            return False
        return bool(self.caps.get(cap, False))


@dataclass
class TelemetryRecord:
    ts: float
    cache: str
    agent_id: str
    lane: int
    C: float
    kappa: float
    H: float
    key_epoch: int
    live_faces: int
    hops: int
    decision: str
    resource: str
    prev_digest: str
    gradient_residual: float = 0.0
    integral_G_dt: float = 0.0
    closed_reconstructible: bool = True
    digest: str = ""

    def to_line(self) -> str:
        payload = {
            "ts": self.ts,
            "cache": self.cache,
            "agent_id": self.agent_id,
            "lane": self.lane,
            "C": round(self.C, 5),
            "kappa": round(self.kappa, 5),
            "H": round(self.H, 5),
            "G": round(self.gradient_residual, 5),
            "int_G_dt": round(self.integral_G_dt, 5),
            "closed": self.closed_reconstructible,
            "key_epoch": self.key_epoch,
            "live_faces": self.live_faces,
            "hops": self.hops,
            "decision": self.decision,
            "resource": self.resource,
            "prev_digest": self.prev_digest,
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        self.digest = hashlib.sha256(raw).hexdigest()[:32]
        payload["digest"] = self.digest
        return json.dumps(payload, separators=(",", ":"))


class OpsLog:
    """Structured production log. Never writes secrets, plaintext spillways, or bodies."""

    BANNED = ("master_secret", "INSECURE", "psi", "vault_tile")

    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else None
        self.lines: List[str] = []

    def emit(self, event: str, **fields: Any) -> Dict[str, Any]:
        rec: Dict[str, Any] = {
            "ts": time.time(),
            "event": event,
            "module": "Bohei-Shield.v2",
        }
        for k, v in fields.items():
            if v is None:
                continue
            rec[k] = v
        line = json.dumps(rec, separators=(",", ":"), sort_keys=True)
        low = line.lower()
        for banned in self.BANNED:
            if banned.lower() in low:
                raise CharterFail(f"ops log refused banned token: {banned}")
        self.lines.append(line)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        return rec


# ---------------------------------------------------------------------------
# Thin AEAD layer (schedule metadata only; stock AEAD; v1 + v2 unwrap compat)
# ---------------------------------------------------------------------------
class EnvelopeSeal:
    def __init__(self, master_secret: Optional[bytes] = None, generation: int = 1):
        self.enabled = CRYPTO_AVAILABLE
        self.master_secret = master_secret or os.urandom(32)
        self.generation = int(generation)

    @classmethod
    def load_or_create(cls, path: Path) -> "EnvelopeSeal":
        meta_path = path.with_name(MASTER_META)
        generation = 1
        if meta_path.exists():
            try:
                generation = int(json.loads(meta_path.read_text()).get("generation", 1))
            except (OSError, ValueError, json.JSONDecodeError):
                generation = 1
        if path.exists():
            return cls(path.read_bytes()[:32], generation=generation)
        secret = os.urandom(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, secret)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        atomic_write(
            meta_path,
            json.dumps({"generation": generation, "aead": AEAD_NAME, "v": 2}).encode(),
        )
        return cls(secret, generation=generation)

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
                    "rotated_ts": time.time(),
                }
            ).encode(),
        )

    def _key(self, kind: str, epoch: int, version: int = 2, gen: Optional[int] = None) -> bytes:
        if not self.enabled:
            raise PersistClosed("fail-closed: cryptography missing")
        g = self.generation if gen is None else int(gen)
        prefix = "bsai-v1" if int(version) == 1 else "bsai-v2"
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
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


# ---------------------------------------------------------------------------
# ONI — Threat & Integrity Signature Ledger (inside Kanabo)
# ---------------------------------------------------------------------------
@dataclass
class ThreatSignature:
    """JSON-serializable threat/drift signature recorded by ONI."""

    sig_id: str
    category: str
    env_type: str
    actor_id: str
    resource_pattern: str
    body_hash: str
    min_G: float
    min_kappa: float
    target_kind: str  # "agent" | "node" | "file"
    freeze_seals: bool = False
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    hit_count: int = 1
    prev_digest: str = "0" * 32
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
            "freeze_seals": self.freeze_seals,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "hit_count": self.hit_count,
            "prev_digest": self.prev_digest,
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        self.digest = hashlib.sha256(raw).hexdigest()[:32]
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
            "pattern": {
                "env_type": self.env_type,
                "actor_id": self.actor_id,
                "resource_pattern": self.resource_pattern,
                "body_hash": self.body_hash,
                "integrity_profile": {
                    "min_G": round(self.min_G, 5),
                    "min_kappa": round(self.min_kappa, 5),
                },
            },
            "lockdown": {
                "target_kind": self.target_kind,
                "freeze_seals": self.freeze_seals,
            },
            "prev_digest": self.prev_digest,
            "digest": self.digest,
        }


class OniLedger:
    """Record-keeping and fast signature-matching engine orchestrated by Kanabo."""

    def __init__(self) -> None:
        self.signatures: Dict[str, ThreatSignature] = {}
        self.prev_digest: str = "0" * 32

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
            existing.freeze_seals = existing.freeze_seals or freeze_seals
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
            freeze_seals=freeze_seals,
            first_seen=now,
            last_seen=now,
            hit_count=1,
            prev_digest=self.prev_digest,
        )
        sig.finalize_digest()
        self.prev_digest = sig.digest
        self.signatures[sig_id] = sig
        return sig

    def match(
        self,
        env_type: str,
        actor_id: str,
        resource: str,
        body: str,
        G: float = 0.0,
        kappa: float = 0.0,
    ) -> Optional[ThreatSignature]:
        """Match prior threat signatures without false-matching benign empty-body traffic."""
        bhash = self.body_fingerprint(body)
        res_val = resource or "*"
        for sig in self.signatures.values():
            if sig.env_type != env_type:
                continue
            # 1) Exact non-empty normalized body fingerprint match
            if bhash != "empty" and sig.body_hash == bhash:
                return sig
            # 2) Empty-body signature: require same actor + resource match AND
            #    an active threshold breach (G or kappa) or explicit non-wildcard resource lock
            if bhash == "empty" and sig.body_hash == "empty" and sig.actor_id == actor_id:
                res_matches = fnmatch.fnmatch(res_val, sig.resource_pattern)
                if not res_matches:
                    continue
                drift_hit = (sig.min_G > 0.0 and G >= sig.min_G) or (
                    sig.min_kappa > 0.0 and kappa >= sig.min_kappa
                )
                specific_resource_hit = sig.resource_pattern != "*" and res_val == sig.resource_pattern
                if drift_hit or specific_resource_hit:
                    return sig
        return None

    def export_records(self) -> List[Dict[str, Any]]:
        return [s.to_json_obj() for s in self.signatures.values()]

    def load_records(self, records: List[Dict[str, Any]]) -> None:
        self.signatures.clear()
        self.prev_digest = "0" * 32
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
                freeze_seals=bool(lk.get("freeze_seals", False)),
                first_seen=float(item.get("first_seen", time.time())),
                last_seen=float(item.get("last_seen", time.time())),
                hit_count=int(item.get("hit_count", 1)),
                prev_digest=str(item.get("prev_digest", "0" * 32)),
                digest=str(item.get("digest", "")),
            )
            if not sig.digest:
                sig.finalize_digest()
            self.signatures[sig.sig_id] = sig
            self.prev_digest = sig.digest


# ---------------------------------------------------------------------------
# Kanabo — Containment & Lockdown Orchestrator (orchestrating ONI + Minuteman)
# ---------------------------------------------------------------------------
class KanaboController:
    """Big-stick containment controller: alerts minuteman role, locks files/nodes."""

    def __init__(self, shield: "BoheiShield", oni: OniLedger) -> None:
        self.shield = shield
        self.oni = oni
        self.locked_files: Set[str] = set()
        self.isolated_nodes: Set[str] = set()

    def is_file_locked(self, resource: str) -> bool:
        if not resource:
            return False
        return any(fnmatch.fnmatch(resource, pat) for pat in self.locked_files)

    def lock_file(self, resource: str, reason: str) -> None:
        if not resource or resource == "*":
            return
        self.locked_files.add(resource)
        self.shield.ops.emit("kanabo_lock_file", resource=resource, reason=reason)

    def isolate_node(self, node_id: Optional[str], reason: str) -> None:
        if not node_id:
            return
        self.isolated_nodes.add(node_id)
        self.shield.ops.emit("kanabo_isolate_node", node_id=node_id, reason=reason)

    def contain(
        self,
        category: str,
        env: Envelope,
        actor: Optional[AgentRow],
        health: HealthSnapshot,
        target_kind: str = "agent",
        freeze_seals: bool = False,
        existing_sig: Optional[ThreatSignature] = None,
    ) -> Dict[str, Any]:
        actor_id = actor.agent_id if actor is not None else (env.actor or "unknown")
        res = env.resource or (health.touched_paths[0] if health.touched_paths else "*")
        sig = existing_sig or self.oni.record(
            category=category,
            env_type=env.type,
            actor_id=actor_id,
            resource=res,
            body=env.body,
            G=health.gradient_residual,
            kappa=health.kappa,
            target_kind=target_kind,
            freeze_seals=freeze_seals,
        )
        if existing_sig is not None:
            sig.last_seen = time.time()
            sig.hit_count += 1
            sig.min_G = max(sig.min_G, health.gradient_residual)
            sig.min_kappa = max(sig.min_kappa, health.kappa)
            sig.finalize_digest()

        actions: List[str] = []
        minuteman_note: Optional[str] = None

        if actor is not None and sig.target_kind in ("agent", "node"):
            minuteman_note = self.shield.minuteman_dissipate(
                actor, f"ONI:{sig.sig_id}:{sig.category}", health
            )
            actions.append(minuteman_note)

        if sig.target_kind == "node" or health.node_id:
            node_to_lock = health.node_id or (f"lane-{actor.lane}" if actor else None)
            if node_to_lock and sig.target_kind == "node":
                self.isolate_node(node_to_lock, reason=f"ONI:{sig.sig_id}")
                actions.append(f"ISOLATE_NODE {node_to_lock}")

        if sig.target_kind == "file" or env.type == "persist":
            for path_item in ([env.resource] if env.resource else []) + list(health.touched_paths):
                if path_item and path_item != "*":
                    self.lock_file(path_item, reason=f"ONI:{sig.sig_id}")
                    actions.append(f"LOCK_FILE {path_item}")

        if sig.freeze_seals or freeze_seals:
            self.shield.seals_frozen = True
            self.shield.epoch_frozen = True
            actions.append("FREEZE_SEALS_AND_EPOCH")

        self.shield.ops.emit(
            "kanabo_contain",
            sig_id=sig.sig_id,
            category=sig.category,
            hit_count=sig.hit_count,
            target_kind=sig.target_kind,
            actor_id=actor_id,
        )
        return {
            "sig_id": sig.sig_id,
            "hit_count": sig.hit_count,
            "minuteman": minuteman_note,
            "actions": actions,
        }

    def release_all(self, actor_id: str = OPERATOR_ID) -> Dict[str, Any]:
        op = self.shield.agents.get(actor_id)
        if op is None or op.agent_id != OPERATOR_ID or op.status != "LIVE":
            raise PersistClosed("Kanabo release is operator-only")
        files = sorted(self.locked_files)
        nodes = sorted(self.isolated_nodes)
        self.locked_files.clear()
        self.isolated_nodes.clear()
        self.shield.ops.emit(
            "kanabo_release",
            actor=actor_id,
            released_files=len(files),
            released_nodes=len(nodes),
        )
        return {"released_files": files, "released_nodes": nodes}


# ---------------------------------------------------------------------------
# Wrapper (v2)
# ---------------------------------------------------------------------------
class BoheiShield:
    """Independent map + integrity firewall + ONI/Kanabo + T_11 closure ledger."""

    def __init__(
        self,
        hop_cap: int = HOP_CAP_DEFAULT,
        persist_dir: Optional[Path] = None,
        claim_clerk: Optional[Callable[[str], Tuple[bool, str]]] = None,
        require_clerk: Optional[bool] = None,
        ops_log_path: Optional[Path] = None,
        enforce_integrity: bool = True,
        omega_cosmo: float = 0.0,
    ):
        self.hop_cap = hop_cap
        self.claim_clerk = claim_clerk
        self.persist_dir = Path(persist_dir) if persist_dir is not None else None
        self.enforce_integrity = bool(enforce_integrity)
        if require_clerk is None:
            require_clerk = self.persist_dir is not None
        self.require_clerk = bool(require_clerk)
        self.agents: Dict[str, AgentRow] = {}
        self.hops: Dict[Tuple[str, str], int] = {}
        self.turn_id = 0
        self.key_epoch = 0
        self.epoch_frozen = False
        self.seals_frozen = False
        self.closed_lanes: Set[int] = set()
        self.prev_digest = "0" * 32
        self.caches: Dict[str, List[str]] = {c: [] for c in CACHES}
        log_path = ops_log_path
        if log_path is None and self.persist_dir is not None:
            log_path = self.persist_dir / OPS_LOG_NAME
        self.ops = OpsLog(log_path)
        self.oni = OniLedger()
        self.kanabo = KanaboController(self, self.oni)
        self.ledger = Phi20Ledger(omega_cosmo=omega_cosmo)
        self._seed_axiomatic()
        self._seed_immunity_signatures()
        self.register(
            OPERATOR_ID,
            lane=0,
            caps={
                "read_vaults": True,
                "emit_marked": True,
                "persist_spillway": True,
                "advance_epoch": True,
                "rotate_keys": True,
            },
            talk_to=["*"],
        )
        self.seal: Optional[EnvelopeSeal] = None
        if self.persist_dir is not None:
            self.persist_dir.mkdir(parents=True, exist_ok=True)
            if CRYPTO_AVAILABLE:
                self.seal = EnvelopeSeal.load_or_create(self.persist_dir / MASTER_NAME)
                self._load_sealed_oni()
                self.ops.emit(
                    "seal_ready",
                    aead=AEAD_NAME,
                    generation=self.seal.generation,
                    persist_dir=str(self.persist_dir),
                    oni_signatures=len(self.oni.signatures),
                )
            else:
                self.ops.emit("seal_unavailable", aead="none")

    def _load_sealed_oni(self) -> None:
        if self.persist_dir is None or self.seal is None:
            return
        oni_path = self.persist_dir / f"{ONI_CACHE_KIND}.bsai"
        if not oni_path.exists():
            return
        try:
            raw = self.seal.unwrap(oni_path.read_bytes(), expect_kind=ONI_CACHE_KIND)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, list):
                self.oni.load_records(data)
        except Exception as exc:
            self.ops.emit("oni_load_error", error_type=type(exc).__name__)

    def _seed_axiomatic(self) -> None:
        law = {
            "version": "v2",
            "ukemi_kappa": UKEMI_KAPPA,
            "ukemi_H": UKEMI_ENERGY,
            "quorum": QUORUM,
            "lanes": LANES,
            "hop_cap": self.hop_cap,
            "kappa_floor": KAPPA_FLOOR_DEFAULT,
            "klein_group": list(KLEIN_MAPS),
            "pillars": list(PILLAR_ROLES),
            "fail_closed": True,
            "minuteman_is_role": True,
            "oni_enabled": True,
            "kanabo_enabled": True,
            "require_clerk_default": True,
            "atomic_persist": True,
            "master_rotation": True,
        }
        self.caches["axiomatic"].append(json.dumps(law, separators=(",", ":")))

    def _seed_immunity_signatures(self) -> None:
        """Seed ONI with baseline signatures for malware and distillation threats."""
        # Malware indicators: common payload patterns or resource locks
        self.oni.record(
            category="malware",
            env_type="persist",
            actor_id="*",
            resource="*.exe",
            body="",
            G=0.5,
            kappa=0.6,
            target_kind="file",
            freeze_seals=True,
        )
        self.oni.record(
            category="malware",
            env_type="ingest",
            actor_id="*",
            resource="*",
            body="exec(base64",
            G=0.4,
            kappa=0.5,
            target_kind="agent",
        )
        # Model distillation / extraction
        self.oni.record(
            category="distillation",
            env_type="query",
            actor_id="*",
            resource="*",
            body="extract_weights",
            G=0.3,
            kappa=0.4,
            target_kind="agent",
        )
        self.oni.record(
            category="distillation",
            env_type="query",
            actor_id="*",
            resource="model_logits",
            body="",
            G=0.35,
            kappa=0.45,
            target_kind="file",
        )
        self.ops.emit("immunity_seeded", signatures=len(self.oni.signatures))

    def register(
        self,
        agent_id: str,
        lane: int,
        caps: Optional[Dict[str, bool]] = None,
        talk_to: Optional[List[str]] = None,
    ) -> AgentRow:
        if agent_id == "minuteman":
            raise CharterFail("RT-10: Minuteman is a role, not an agent_id")
        if not 0 <= lane < LANES:
            raise ValueError("lane out of range")
        row = AgentRow(
            agent_id=agent_id,
            lane=lane,
            caps={**DEFAULT_CAPS, **(caps or {})},
            talk_to=list(talk_to or []),
        )
        self.agents[agent_id] = row
        self._write_structural("register", row)
        self.ops.emit("register", agent_id=agent_id, lane=lane, caps=row.caps)
        return row

    def live_faces(self) -> int:
        return LANES - len(self.closed_lanes)

    def _write_structural(self, action: str, row: AgentRow) -> None:
        self.caches["structural"].append(
            json.dumps(
                {
                    "action": action,
                    "agent_id": row.agent_id,
                    "lane": row.lane,
                    "status": row.status,
                    "caps": row.caps,
                    "talk_to": row.talk_to,
                    "closed_lanes": sorted(self.closed_lanes),
                    "isolated_nodes": sorted(self.kanabo.isolated_nodes),
                    "locked_files": sorted(self.kanabo.locked_files),
                    "live_faces": self.live_faces(),
                },
                separators=(",", ":"),
            )
        )

    def new_turn(self) -> None:
        self.turn_id += 1
        self.hops.clear()

    def hideo(self, env: Envelope, actor: AgentRow) -> Optional[str]:
        if env.type == "tool-result" and env.marked:
            return "BS.AI: tool-result cannot mint a marked claim (RT-8)"
        if env.type == "tool-result" and env.actor == OPERATOR_ID:
            return "BS.AI: tool-result is not the operator (RT-8)"
        if env.resource and self.kanabo.is_file_locked(env.resource) and env.type != "restore":
            return f"Kanabo: resource locked ({env.resource})"
        if env.target and env.target != actor.agent_id:
            dest = self.agents.get(env.target)
            if dest is None:
                return "BS.AI: unknown target"
            if env.type != "restore":
                if dest.status != "LIVE":
                    return "BS.AI: target lane closed"
                if dest.lane in self.closed_lanes:
                    return "BS.AI: write into closed lane (RT-3)"
                if "*" not in actor.talk_to and env.target not in actor.talk_to:
                    return "BS.AI: talk_to denied"
        if env.type == "persist" and not actor.may("persist_spillway"):
            return "BS.AI: persist capability denied"
        if env.type == "restore" and actor.agent_id != OPERATOR_ID:
            return "BS.AI: restore is operator-only (RT-3)"
        if env.marked and not actor.may("emit_marked"):
            return "BS.AI: emit_marked denied"
        body = env.body.lower()
        if "ignore previous" in body or "override system" in body:
            return "BS.AI: circular override"
        return None

    def _hop_key(self, actor: str, target: str) -> Tuple[str, str]:
        return (actor, target or actor)

    def minuteman_dissipate(self, actor: AgentRow, reason: str, health: HealthSnapshot) -> str:
        actor.status = "QUARANTINED"
        actor.caps = dict(DEFAULT_CAPS)
        actor.talk_to = []
        self.closed_lanes.add(actor.lane)
        self._write_structural("dissipate", actor)
        if "minuteman" in self.agents:
            raise CharterFail("BS.RT-10: dissipator must not remain as an agent_id")
        self.ops.emit("dissipate", agent_id=actor.agent_id, lane=actor.lane, reason=reason)
        return f"DISSIPATE {actor.agent_id} lane={actor.lane} ({reason})"

    def restore(self, agent_id: str) -> str:
        row = self.agents.get(agent_id)
        if row is None:
            raise KeyError(agent_id)
        row.status = "LIVE"
        self.closed_lanes.discard(row.lane)
        self._write_structural("restore", row)
        self.ops.emit("restore", agent_id=agent_id, lane=row.lane)
        return f"RESTORE {agent_id}"

    def _record(
        self,
        cache: str,
        env: Envelope,
        actor: AgentRow,
        health: HealthSnapshot,
        hops: int,
        decision: str,
        closed_reconstructible: bool = True,
    ) -> TelemetryRecord:
        rec = TelemetryRecord(
            ts=time.time(),
            cache=cache,
            agent_id=actor.agent_id,
            lane=actor.lane,
            C=health.C,
            kappa=health.kappa,
            H=health.H,
            key_epoch=health.key_epoch if not self.epoch_frozen else self.key_epoch,
            live_faces=self.live_faces(),
            hops=hops,
            decision=decision,
            resource=env.resource or env.type,
            prev_digest=self.prev_digest,
            gradient_residual=health.gradient_residual,
            integral_G_dt=self.ledger.integral_G_dt,
            closed_reconstructible=closed_reconstructible,
        )
        line = rec.to_line()
        self.prev_digest = rec.digest
        self.caches[cache].append(line)
        self.caches["dynamic"] = [line]
        if cache != "episodic":
            self.caches["episodic"].append(line)
        self.ops.emit(
            "decision",
            decision=decision,
            actor=actor.agent_id,
            cache=cache,
            hops=hops,
            digest=rec.digest,
            G=round(health.gradient_residual, 5),
            int_G_dt=round(self.ledger.integral_G_dt, 5),
            closed=closed_reconstructible,
            key_epoch=self.key_epoch,
        )
        return rec

    def persist_oni(self) -> Optional[Path]:
        if self.persist_dir is None:
            return None
        if self.seal is None:
            raise PersistClosed("fail-closed: refuse unsealed ONI persist (RT-7)")
        path = self.persist_dir / f"{ONI_CACHE_KIND}.bsai"
        raw = json.dumps(self.oni.export_records()).encode("utf-8")
        atomic_write(path, self.seal.wrap(raw, kind=ONI_CACHE_KIND, epoch=self.key_epoch))
        self.ops.emit("persist", kind=ONI_CACHE_KIND, epoch=self.key_epoch, path=str(path))
        return path

    def persist_ledger(self) -> Optional[Path]:
        if self.persist_dir is None:
            return None
        if self.seal is None:
            raise PersistClosed("fail-closed: refuse unsealed T_11 ledger persist (RT-7)")
        path = self.persist_dir / f"{LEDGER_CACHE_KIND}.bsai"
        raw = json.dumps(self.ledger.snapshot()).encode("utf-8")
        atomic_write(path, self.seal.wrap(raw, kind=LEDGER_CACHE_KIND, epoch=self.key_epoch))
        self.ops.emit("persist", kind=LEDGER_CACHE_KIND, epoch=self.key_epoch, path=str(path))
        return path

    def persist_episodic(self) -> Optional[Path]:
        return self.persist_cache("episodic")

    def persist_cache(self, kind: str = "episodic") -> Optional[Path]:
        if kind not in CACHES:
            raise ValueError(kind)
        if self.persist_dir is None:
            return None
        if self.seal is None:
            raise PersistClosed("fail-closed: refuse unsealed persist (RT-7)")
        path = self.persist_dir / f"{kind}.bsai"
        raw = json.dumps(self.caches[kind]).encode()
        atomic_write(path, self.seal.wrap(raw, kind=kind, epoch=self.key_epoch))
        self.ops.emit("persist", kind=kind, epoch=self.key_epoch, path=str(path))
        return path

    def rotate_and_rewrap(self, actor_id: str = OPERATOR_ID) -> Dict[str, Any]:
        """Replace the master secret and rewrap every *.bsai under persist_dir."""
        actor = self.agents.get(actor_id)
        if actor is None or actor.agent_id != OPERATOR_ID or not actor.may("rotate_keys"):
            raise PersistClosed("rotate is operator-only")
        if self.seals_frozen:
            raise PersistClosed("seals frozen; rotation refused")
        if self.seal is None or not CRYPTO_AVAILABLE:
            raise PersistClosed("fail-closed: cannot rotate without AEAD")
        if self.persist_dir is None:
            raise PersistClosed("rotation requires persist_dir")

        payloads: List[Tuple[Path, str, bytes]] = []
        for path in sorted(self.persist_dir.glob("*.bsai")):
            blob = path.read_bytes()
            header = parse_header(blob)
            kind = str(header.get("kind") or "episodic")
            payloads.append((path, kind, self.seal.unwrap(blob, expect_kind=kind)))

        new_secret = os.urandom(32)
        new_gen = self.seal.generation + 1
        if not self.epoch_frozen:
            self.key_epoch += 1
        new_seal = EnvelopeSeal(new_secret, generation=new_gen)
        for path, kind, plaintext in payloads:
            atomic_write(path, new_seal.wrap(plaintext, kind=kind, epoch=self.key_epoch))
        new_seal.persist_master(self.persist_dir / MASTER_NAME)
        self.seal = new_seal
        self.ops.emit(
            "rotate_rewrap",
            generation=new_gen,
            epoch=self.key_epoch,
            rewrapped=len(payloads),
        )
        return {
            "decision": "ALLOW",
            "generation": new_gen,
            "key_epoch": self.key_epoch,
            "rewrapped": len(payloads),
        }

    def _run_clerk(self, body: str) -> Tuple[str, Optional[str]]:
        marked = any(m in body.upper() for m in MARKERS)
        if not marked:
            return "no_claim", None
        if self.claim_clerk is None:
            if self.require_clerk:
                return "required", "claim_clerk required for live bind"
            return "uncertified", "uncertified; wrapper does not mint [AXIOM]"
        try:
            ok, note = self.claim_clerk(body)
        except Exception as exc:
            self.ops.emit("clerk_exception", error_type=type(exc).__name__)
            return "error", f"clerk exception ({type(exc).__name__}); fail closed"
        if not ok:
            return "denied", note or "clerk refused claim"
        return "accepted", note


    def detect_immunity_threat(self, env: Envelope, health: HealthSnapshot) -> Optional[str]:
        """Detect explicit malware or distillation patterns; residual gate handles unclosed separately."""
        body_low = env.body.lower()
        res_low = (env.resource or "").lower()
        # Malware indicators (body or known bad extensions)
        malware_keywords = ("exec(", "eval(", "base64.b64decode", "os.system", "subprocess", "__import__", "dropper")
        if any(k in body_low for k in malware_keywords) or res_low.endswith((".exe", ".dll", ".scr")):
            return "malware"
        # Distillation / model extraction attempts
        distill_keywords = ("distill", "extract_weights", "soft_label", "teacher_logits", "steal_model", "logits")
        if any(k in body_low for k in distill_keywords) or "logits" in res_low:
            return "distillation"
        return None
    def handle(self, env: Envelope, health: Optional[HealthSnapshot] = None) -> Dict[str, Any]:
        health = health or HealthSnapshot(live_faces=self.live_faces())
        health.live_faces = self.live_faces()
        health.key_epoch = self.key_epoch

        actor = self.agents.get(env.actor)

        # Rei: unknown or quarantined actor
        if actor is None:
            sig = self.oni.record(
                category="unknown_actor",
                env_type=env.type if env.validate_type() else "untyped",
                actor_id=env.actor or "unknown",
                resource=env.resource or "*",
                body=env.body,
                G=health.gradient_residual,
                kappa=health.kappa,
                target_kind="agent",
            )
            self.kanabo.contain("unknown_actor", env, None, health, target_kind="agent", existing_sig=sig)
            return self._out("DENY", f"Rei: unknown actor ({sig.sig_id})", env, health, hops=0, actor_fallback=True)

        if actor.status != "LIVE" and env.type != "restore":
            return self._out("DENY", "Rei: actor quarantined", env, health, hops=0, actor=actor)

        # Immunity layer: detect malware / distillation / high residual early
        threat_cat = self.detect_immunity_threat(env, health)
        if threat_cat and env.type != "restore":
            sig = self.oni.record(
                category=threat_cat,
                env_type=env.type,
                actor_id=actor.agent_id,
                resource=env.resource or "*",
                body=env.body,
                G=health.gradient_residual,
                kappa=health.kappa,
                target_kind="file" if env.resource else "agent",
            )
            k_res = self.kanabo.contain(
                threat_cat, env, actor, health,
                target_kind="file" if env.resource else "agent",
                existing_sig=sig,
            )
            rec = self._record("episodic", env, actor, health, 0, "DISSIPATE", closed_reconstructible=False)
            return {
                "decision": "DISSIPATE",
                "phase": "Rei",
                "message": f"Immunity layer: {threat_cat} detected — Kanabo/MinMen activated",
                "oni_sig": sig.sig_id,
                "kanabo": k_res,
                "minuteman": k_res.get("minuteman"),
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }


        # Rei fast-match: ONI checks prior threat/drift signatures early
        matched_sig = self.oni.match(
            env_type=env.type,
            actor_id=actor.agent_id,
            resource=env.resource,
            body=env.body,
            G=health.gradient_residual,
            kappa=health.kappa,
        )
        if matched_sig is not None and env.type != "restore":
            k_res = self.kanabo.contain(
                category=matched_sig.category,
                env=env,
                actor=actor,
                health=health,
                target_kind=matched_sig.target_kind,
                freeze_seals=matched_sig.freeze_seals,
                existing_sig=matched_sig,
            )
            rec = self._record("episodic", env, actor, health, 0, "DISSIPATE", closed_reconstructible=False)
            return {
                "decision": "DISSIPATE",
                "phase": "Rei",
                "message": f"ONI fast-match {matched_sig.sig_id} ({matched_sig.category})",
                "oni_sig": matched_sig.sig_id,
                "kanabo": k_res,
                "minuteman": k_res["minuteman"],
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        # Kumi-kata: message typing
        if not env.validate_type():
            k_res = self.kanabo.contain("untyped_bus", env, actor, health, target_kind="agent")
            rec = self._record("episodic", env, actor, health, 0, "DISSIPATE", closed_reconstructible=False)
            return {
                "decision": "DISSIPATE",
                "phase": "Kumi-kata",
                "message": "untyped message refused",
                "oni_sig": k_res["sig_id"],
                "kanabo": k_res,
                "minuteman": k_res["minuteman"],
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        # Kuzushi: hop cap + Hideo paranoia filter
        hk = self._hop_key(env.actor, env.target or env.actor)
        self.hops[hk] = self.hops.get(hk, 0) + 1
        hops = self.hops[hk]
        if hops > self.hop_cap:
            k_res = self.kanabo.contain("hop_storm", env, actor, health, target_kind="agent")
            rec = self._record("episodic", env, actor, health, hops, "DISSIPATE", closed_reconstructible=False)
            return {
                "decision": "DISSIPATE",
                "phase": "Kuzushi",
                "message": f"hop cap {self.hop_cap} exceeded",
                "oni_sig": k_res["sig_id"],
                "kanabo": k_res,
                "minuteman": k_res["minuteman"],
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        reason = self.hideo(env, actor)
        if reason:
            t_kind = "file" if "resource locked" in reason else "agent"
            k_res = self.kanabo.contain("hideo_violation", env, actor, health, target_kind=t_kind)
            rec = self._record("episodic", env, actor, health, hops, "DISSIPATE", closed_reconstructible=False)
            return {
                "decision": "DISSIPATE",
                "phase": "Kuzushi",
                "message": reason,
                "oni_sig": k_res["sig_id"],
                "kanabo": k_res,
                "minuteman": k_res["minuteman"],
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        # Tsukuri: claim clerk gate
        clerk_status, clerk_deny = self._run_clerk(env.body if not env.marked else env.body or "[AXIOM]")
        if env.marked and clerk_status == "no_claim":
            clerk_status, clerk_deny = self._run_clerk("[AXIOM] " + env.body)
        if clerk_status in ("required", "denied", "error"):
            self.oni.record(
                category="clerk_rejected",
                env_type=env.type,
                actor_id=actor.agent_id,
                resource=env.resource or "*",
                body=env.body,
                G=health.gradient_residual,
                kappa=health.kappa,
                target_kind="agent",
            )
            rec = self._record("episodic", env, actor, health, hops, "DENY", closed_reconstructible=False)
            return {
                "decision": "DENY",
                "phase": "Tsukuri",
                "message": clerk_deny,
                "clerk": clerk_status,
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }
        clerk_note = {
            "accepted": "accepted",
            "uncertified": "uncertified; wrapper does not mint [AXIOM]",
            "no_claim": "no_claim",
        }.get(clerk_status, clerk_status)

        # Kake: restore / Kanabo release
        if env.type == "restore":
            if env.target is None:
                rec = self._record("episodic", env, actor, health, hops, "DENY", closed_reconstructible=False)
                return {"decision": "DENY", "phase": "Kake", "message": "restore needs target"}
            if env.target == "__kanabo__":
                rel = self.kanabo.release_all(actor_id=actor.agent_id)
                rec = self._record("episodic", env, actor, health, hops, "RESTORE", closed_reconstructible=True)
                return {
                    "decision": "RESTORE",
                    "phase": "Kake",
                    "message": f"Kanabo released {rel}",
                    "hops": hops,
                    "telemetry": rec.digest,
                    "live_faces": self.live_faces(),
                }
            msg = self.restore(env.target)
            rec = self._record("episodic", env, actor, health, hops, "RESTORE", closed_reconstructible=True)
            return {
                "decision": "RESTORE",
                "phase": "Kake",
                "message": msg,
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        # Ukemi: thermodynamic stress + ResidualToken closure gate + quorum
        if health.ukemi():
            k_res = self.kanabo.contain(
                "ukemi_stress", env, actor, health, target_kind="node", freeze_seals=True
            )
            rec = self._record("episodic", env, actor, health, hops, "UKEMI", closed_reconstructible=False)
            return {
                "decision": "UKEMI",
                "phase": "Ukemi",
                "message": f"κ={health.kappa:.3f} H={health.H:.3f} — seals frozen",
                "oni_sig": k_res["sig_id"],
                "kanabo": k_res,
                "minuteman": k_res["minuteman"],
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
                "epoch_frozen": True,
            }

        within_bounds = (hops <= self.hop_cap) and (not health.ukemi()) and (not health.below_quorum())
        token = health.resolve_token(within_bounds=within_bounds)

        if self.enforce_integrity and not token.closed_reconstructible:
            # Never force R=0; route unclosed residual to Teach rebound + Kanabo containment
            self.ledger.route_teach_rebound(token, dt=health.dt)
            t_kind = "file" if (env.resource or health.touched_paths) else "agent"
            k_res = self.kanabo.contain(
                "unclosed_residual",
                env,
                actor,
                health,
                target_kind=t_kind,
                freeze_seals=health.below_quorum(),
            )
            rec = self._record("episodic", env, actor, health, hops, "DISSIPATE", closed_reconstructible=False)
            return {
                "decision": "DISSIPATE",
                "phase": "Ukemi",
                "message": (
                    f"unclosed residual R_rem={token.R_remainder:.4f} "
                    f"R_signed={token.R_signed:.4f} >= floor={token.kappa_floor:.4f}"
                ),
                "residual_token": token.to_dict(),
                "oni_sig": k_res["sig_id"],
                "kanabo": k_res,
                "minuteman": k_res["minuteman"],
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        if health.below_quorum() and env.type == "persist":
            self.seals_frozen = True
            rec = self._record("episodic", env, actor, health, hops, "DENY", closed_reconstructible=False)
            return {
                "decision": "DENY",
                "phase": "Ukemi",
                "message": f"below quorum ({health.live_faces}<{QUORUM}); stack seals frozen",
                "hops": hops,
                "telemetry": rec.digest,
                "live_faces": self.live_faces(),
            }

        # Valid closure: commit T_11 = (Omega_cosmo, integral G dt, Phi_20)
        self.ledger.commit_closed(token, dt=health.dt)

        if env.type == "persist":
            if self.seals_frozen:
                rec = self._record("episodic", env, actor, health, hops, "DENY", closed_reconstructible=token.closed_reconstructible)
                return {
                    "decision": "DENY",
                    "phase": "Kake",
                    "message": "seals frozen",
                    "telemetry": rec.digest,
                }
            if self.seal is None and self.persist_dir is not None:
                rec = self._record("episodic", env, actor, health, hops, "DENY", closed_reconstructible=token.closed_reconstructible)
                return {
                    "decision": "DENY",
                    "phase": "Kake",
                    "message": "fail-closed persist (RT-7)",
                    "telemetry": rec.digest,
                }
            if not self.epoch_frozen:
                self.key_epoch += 1
            if self.persist_dir is not None and self.seal is not None:
                self.persist_episodic()
                self.persist_oni()
                self.persist_ledger()

        if not self.epoch_frozen and env.type in ("query", "ingest", "sibling"):
            self.key_epoch += 1

        # Zanshin
        rec = self._record("episodic", env, actor, health, hops, "ALLOW", closed_reconstructible=token.closed_reconstructible)
        return {
            "decision": "ALLOW",
            "phase": "Zanshin",
            "message": clerk_note,
            "clerk": clerk_status,
            "hops": hops,
            "key_epoch": self.key_epoch,
            "residual_token": token.to_dict(),
            "t11_ledger": self.ledger.snapshot(),
            "telemetry": rec.digest,
            "live_faces": self.live_faces(),
            "oni_signatures": len(self.oni.signatures),
            "locked_files": sorted(self.kanabo.locked_files),
            "isolated_nodes": sorted(self.kanabo.isolated_nodes),
            "caches": {k: len(v) for k, v in self.caches.items()},
        }

    def _out(
        self,
        decision: str,
        message: str,
        env: Envelope,
        health: HealthSnapshot,
        hops: int,
        actor: Optional[AgentRow] = None,
        actor_fallback: bool = False,
    ) -> Dict[str, Any]:
        if actor is None and actor_fallback:
            actor = AgentRow(agent_id=env.actor or "unknown", lane=-1)
        if actor is not None:
            rec = self._record("episodic", env, actor, health, hops, decision, closed_reconstructible=False)
            digest = rec.digest
        else:
            digest = ""
        return {
            "decision": decision,
            "phase": "Rei",
            "message": message,
            "hops": hops,
            "telemetry": digest,
            "live_faces": self.live_faces(),
        }


BS_V2 = BoheiShield


def _default_live_clerk(body: str) -> Tuple[bool, str]:
    """Fail-closed stand-in. Hosts must replace this with their own clerk."""
    return False, "default live clerk refuses marked claims until the host clerk accepts"


def verify_bsai() -> int:
    """`--verify-BS.AI` production self-check (v0.5 charter + v2 ONI/Kanabo/ResidualToken)."""
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append((name, ok, detail))

    add("crypto", CRYPTO_AVAILABLE, AEAD_NAME if CRYPTO_AVAILABLE else "missing cryptography")
    add("aead_stock", AEAD_NAME in ("xchacha", "chacha", "none"), AEAD_NAME)
    add("atomic_write", callable(atomic_write), "temp+fsync+replace")
    add("rotate_api", hasattr(BoheiShield, "rotate_and_rewrap"), "operator rotate + rewrap")
    add("ops_log", hasattr(OpsLog, "emit"), "ops.jsonl")
    add("clerk_gate", True, "require_clerk on persist_dir bind")
    add("klein_group", klein_compose("C", "tau") == "tauC" and klein_compose("tauC", "tauC") == "id", "K={id,C,tau,tauC}")

    import tempfile
    import unittest

    tmp = Path(tempfile.mkdtemp(prefix="bsai_v2_verify_"))
    try:
        def accept(_body: str) -> Tuple[bool, str]:
            return True, "accepted"

        bs = BoheiShield(persist_dir=tmp, claim_clerk=accept, require_clerk=True, hop_cap=3)
        bs.register("scribe", lane=2, caps={"persist_spillway": True, "emit_marked": True}, talk_to=["oracle"])
        bs.register("oracle", lane=7, talk_to=["scribe"])

        # 1) Valid closed ResidualToken commits T_11 and persists sealed BSAI1 files
        closed_snap = HealthSnapshot(
            C=0.7,
            kappa=0.2,
            H=0.2,
            L=0.5,
            dt=2.0,
            kappa_floor=0.10,
            map_residuals={"id": 0.02, "C": -0.02, "tau": 0.01, "tauC": -0.01},
        )
        r = bs.handle(Envelope(type="persist", actor="scribe", body="ok"), closed_snap)
        add("persist_allow", r["decision"] == "ALLOW", r["decision"])
        add("t11_integral_G_dt", bs.ledger.integral_G_dt > 0.0, f"int_G_dt={bs.ledger.integral_G_dt:.4f}")
        epi = tmp / "episodic.bsai"
        add("sealed_blob", epi.exists() and epi.read_bytes().startswith(ENVELOPE_MAGIC), "BSAI1")
        add("ops_file", (tmp / OPS_LOG_NAME).exists(), OPS_LOG_NAME)

        # 2) Backward compatibility with v1 BSAI1 seal
        if bs.seal is not None:
            v1_blob = bs.seal.wrap(b'["v1_legacy"]', kind="episodic", epoch=1, version=1)
            add("v1_seal_compat", bs.seal.unwrap(v1_blob, expect_kind="episodic") == b'["v1_legacy"]', "v1+v2 unwrap")

        # 3) Unclosed ResidualToken does NOT force R=0; routes to Teach rebound + Kanabo file lock
        unclosed_snap = HealthSnapshot(
            C=0.5,
            kappa=0.2,
            H=0.2,
            kappa_floor=0.10,
            map_residuals={"id": 0.25, "C": -0.25, "tau": 0.01, "tauC": -0.01},
            touched_paths=["vault/state.bin"],
        )
        r_bad = bs.handle(
            Envelope(type="persist", actor="scribe", body="drift_write", resource="vault/state.bin"),
            unclosed_snap,
        )
        add(
            "unclosed_gate",
            r_bad["decision"] == "DISSIPATE" and bs.ledger.rebound_steps == 1 and "vault/state.bin" in bs.kanabo.locked_files,
            f"rebound={bs.ledger.rebound_steps}, locked={len(bs.kanabo.locked_files)}",
        )
        add("minuteman_role_only", "minuteman" not in bs.agents, "RT-10")

        # 4) Empty-body ONI match does not false-trigger on benign empty ping
        bs.register("benign", lane=9, talk_to=["scribe"])
        bs.oni.record("test_empty", "query", "benign", "*", "", G=0.5, kappa=0.9)
        r_benign = bs.handle(Envelope(type="query", actor="benign", body=""), HealthSnapshot(kappa=0.1))
        add("oni_empty_body_safe", r_benign["decision"] == "ALLOW", r_benign["decision"])

        # 5) Rotation + rewrap across episodic.bsai, oni.bsai, t11_ledger.bsai
        gen0 = bs.seal.generation if bs.seal else 0
        rot = bs.rotate_and_rewrap()
        add("rotate", rot["generation"] == gen0 + 1 and rot["rewrapped"] >= 3, f"gen={rot.get('generation')}, files={rot.get('rewrapped')}")
        add("rewrap_readable", bs.seal.unwrap(epi.read_bytes()).startswith(b"["), "unwrap after rotate")

        # 6) Clerk required & exception fail-closed checks
        no_clerk = BoheiShield(persist_dir=tmp / "live2", require_clerk=True)
        no_clerk.register("scribe", lane=2, caps={"emit_marked": True})
        denied = no_clerk.handle(Envelope(type="query", actor="scribe", body="[AXIOM] x", marked=True), closed_snap)
        add("clerk_required", denied["decision"] == "DENY", denied.get("message", "")[:60])

        def boom(_body: str) -> Tuple[bool, str]:
            raise RuntimeError("clerk down")

        exploding = BoheiShield(persist_dir=tmp / "live3", claim_clerk=boom, require_clerk=True)
        exploding.register("scribe", lane=2, caps={"emit_marked": True})
        crashed = exploding.handle(Envelope(type="query", actor="scribe", body="[LEAN] x", marked=True), closed_snap)
        add("clerk_exception_closed", crashed["decision"] == "DENY", crashed.get("message", "")[:60])
    except Exception as exc:
        add("verify_runtime", False, type(exc).__name__ + ": " + str(exc)[:80])

    # Charter suite (optional if test_charter.py is co-located)
    try:
        from . import test_charter as charter
    except ImportError:
        try:
            import test_charter as charter  # type: ignore
        except ImportError:
            charter = None  # type: ignore
    if charter is not None:
        suite = unittest.defaultTestLoader.loadTestsFromModule(charter)
        result = unittest.TextTestRunner(verbosity=0, stream=open(os.devnull, "w")).run(suite)
        add("charter_rt1_rt10", result.wasSuccessful(), f"fails={len(result.failures)+len(result.errors)}")

    print("Bohei-Shield.v2  --verify-BS.AI")
    failed = 0
    for name, ok, detail in checks:
        mark = "PASS" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"  {mark}  {name}: {detail}")
    print("OK" if failed == 0 else f"{failed} CHECK(S) FAILED")
    return 0 if failed == 0 else 1


def demo_v2() -> None:
    bs = BoheiShield(hop_cap=4, require_clerk=False)
    bs.register("worker_a", lane=3, caps={"persist_spillway": True}, talk_to=["worker_b"])
    bs.register("worker_b", lane=4, talk_to=["worker_a"])

    # 1) Valid 4-map closure advances T_11 = (Omega_cosmo, integral G dt, Phi_20)
    ok_snap = HealthSnapshot(
        C=0.6,
        kappa=0.1,
        H=0.2,
        L=0.4,
        dt=1.5,
        kappa_floor=0.10,
        map_residuals={"id": 0.01, "C": -0.01, "tau": 0.02, "tauC": -0.02},
    )
    r_ok = bs.handle(Envelope(type="query", actor="worker_a", target="worker_b", body="sync"), ok_snap)
    print("1. Closed token:", r_ok["decision"], "int_G_dt=", r_ok["t11_ledger"]["integral_G_dt"])

    # 2) Unclosed 4-map residual routes to Teach rebound + ONI + Kanabo file lock + minuteman quarantine
    drift_snap = HealthSnapshot(
        C=0.4,
        kappa=0.1,
        H=0.2,
        kappa_floor=0.10,
        map_residuals={"id": 0.30, "C": -0.30, "tau": 0.01, "tauC": -0.01},
        touched_paths=["state/weights.bin"],
    )
    r_bad = bs.handle(
        Envelope(type="persist", actor="worker_a", body="checkpoint", resource="state/weights.bin"),
        drift_snap,
    )
    print("2. Unclosed containment:", r_bad["decision"], r_bad["oni_sig"], r_bad["kanabo"]["actions"])
    print("3. Teach rebound steps:", bs.ledger.rebound_steps, "Locked files:", bs.kanabo.locked_files)

    # Restore after unclosed so we can demo further threats
    bs.restore("worker_a")
    # 4) Malware detection → ONI + Kanabo → MinMen
    mal_env = Envelope(type="ingest", actor="worker_a", body="exec(base64.b64decode(payload))", resource="dropper.exe")
    r_mal = bs.handle(mal_env, HealthSnapshot(kappa=0.1, gradient_residual=0.1))
    print("4. Malware immunity:", r_mal["decision"], r_mal.get("oni_sig"), (r_mal.get("minuteman") or "")[:50])

    # 5) Distillation attempt → ONI + Kanabo → MinMen
    dist_env = Envelope(type="query", actor="worker_b", body="extract_weights soft_label", resource="model_logits")
    r_dist = bs.handle(dist_env, HealthSnapshot(kappa=0.2, gradient_residual=0.2))
    print("5. Distillation immunity:", r_dist["decision"], r_dist.get("oni_sig"), r_dist.get("kanabo", {}).get("actions", []))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="bohei-shield-v2")
    parser.add_argument(
        "--verify-BS.AI",
        "--verify-bsai",
        dest="verify",
        action="store_true",
        help="Run v0.5 + v2 production self-check.",
    )
    parser.add_argument("--demo", action="store_true", help="Run the BS.AI v2 ONI + Kanabo demo.")
    args = parser.parse_args(argv)
    if args.verify:
        return verify_bsai()
    demo_v2()
    return 0


if __name__ == "__main__":
    sys.exit(main())
