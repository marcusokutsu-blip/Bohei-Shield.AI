"""BS.AI v2.1 kernel. Decides. Shakujo performs. DISSIPATE means Minuteman ran."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .capability import canonical_claims, issue_token, verify_token
from .constants import (
    CACHES,
    CHAIN_GENESIS,
    DEFAULT_CAPS,
    HOP_CAP_DEFAULT,
    LANES,
    MARKERS,
    MASTER_NAME,
    OPERATOR_ID,
    OPS_LOG_NAME,
    QUORUM,
    VERSION,
)
from .errors import CapabilityError, CharterFail, PersistClosed, ShakujoError
from .hybrid import HybridKeys, pq_available
from .kanabo import KanaboController
from .messages import Envelope, action_from_envelope, note_category
from .oni import OniLedger
from .ops import OpsLog
from .persist import AEAD_NAME, CRYPTO_AVAILABLE, EnvelopeSeal
from .residual import HealthSnapshot, Phi20Ledger, ResidualToken
from .hanko import admit
from .shakujo import LocalShakujo

ONI_KIND = "oni"
LEDGER_KIND = "t11_ledger"


@dataclass
class AgentRow:
    agent_id: str
    lane: int
    status: str = "LIVE"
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
    action: Dict[str, Any]
    gradient_residual: float = 0.0
    integral_G_dt: float = 0.0
    closed_reconstructible: bool = True
    digest: str = ""

    def to_line(self) -> str:
        bound = {
            "decision": self.decision,
            "action": self.action,
            "prev_digest": self.prev_digest,
        }
        raw = json.dumps(bound, separators=(",", ":"), sort_keys=True).encode()
        self.digest = hashlib.sha256(raw).hexdigest()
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
            "counter": self.key_epoch,
            "live_faces": self.live_faces,
            "hops": self.hops,
            "decision": self.decision,
            "resource": self.resource,
            "action": self.action,
            "prev_digest": self.prev_digest,
            "digest": self.digest,
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def verify_telemetry_line(line: str) -> bool:
    rec = json.loads(line)
    bound = {
        "decision": rec["decision"],
        "action": rec["action"],
        "prev_digest": rec["prev_digest"],
    }
    raw = json.dumps(bound, separators=(",", ":"), sort_keys=True).encode()
    return rec.get("digest") == hashlib.sha256(raw).hexdigest()


class BoheiShield:
    """v2.1 policy kernel. Audit seals stay here. Application effects go through Shakujo."""

    def __init__(
        self,
        hop_cap: int = HOP_CAP_DEFAULT,
        persist_dir: Optional[Path] = None,
        claim_clerk: Optional[Callable[[str], Tuple[bool, str]]] = None,
        require_clerk: Optional[bool] = None,
        ops_log_path: Optional[Path] = None,
        enforce_integrity: bool = True,
        omega_cosmo: float = 0.0,
        profile: str = "standard",
        shakujo: Optional[LocalShakujo] = None,
    ):
        self.version = VERSION
        self.hop_cap = hop_cap
        self.claim_clerk = claim_clerk
        self.persist_dir = Path(persist_dir) if persist_dir is not None else None
        self.enforce_integrity = bool(enforce_integrity)
        if require_clerk is None:
            require_clerk = self.persist_dir is not None
        self.require_clerk = bool(require_clerk)
        self.agents: Dict[str, AgentRow] = {}
        self.tokens: Dict[str, str] = {}
        self.hops: Dict[Tuple[str, str], int] = {}
        self.turn_id = 0
        self.key_epoch = 0  # monotonic counter, not a rekey
        self.cap_generation = 1
        self.epoch_frozen = False
        self.seals_frozen = False
        self.closed_lanes: Set[int] = set()
        self.prev_digest = CHAIN_GENESIS
        self.caches: Dict[str, List[str]] = {c: [] for c in CACHES}
        self.cap_key = os.urandom(32)
        self.shakujo = shakujo or LocalShakujo(self.cap_key)
        if shakujo is None:
            self.shakujo.expected_generation = self.cap_generation
        log_path = ops_log_path
        if log_path is None and self.persist_dir is not None:
            log_path = self.persist_dir / OPS_LOG_NAME
        self.ops = OpsLog(log_path)
        self.oni = OniLedger()
        self.kanabo = KanaboController(self, self.oni, self.shakujo)
        self.ledger = Phi20Ledger(omega_cosmo=omega_cosmo)
        self.pq: Optional[HybridKeys] = HybridKeys.generate(profile) if pq_available() else None
        self._seed_axiomatic()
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
                self.cap_generation = self.seal.generation
                self.shakujo.expected_generation = self.cap_generation
                self._reissue_all()
                self._load_sealed_oni()
                self.ops.emit(
                    "seal_ready",
                    aead=AEAD_NAME,
                    generation=self.seal.generation,
                    persist_dir=str(self.persist_dir),
                )
            else:
                self.ops.emit("seal_unavailable", aead="none")

    @property
    def counter(self) -> int:
        return self.key_epoch

    def _seed_axiomatic(self) -> None:
        law = {
            "version": VERSION,
            "ukemi_kappa": 0.85,
            "ukemi_H": 0.90,
            "quorum": QUORUM,
            "lanes": LANES,
            "message_types": 6,
            "hop_cap": self.hop_cap,
            "fail_closed": True,
            "minuteman_is_role": True,
            "shakujo_is_effector": True,
            "keywords_are_notes": True,
            "require_clerk_default": True,
            "atomic_persist": True,
            "master_rotation": True,
        }
        self.caches["axiomatic"].append(json.dumps(law, separators=(",", ":")))

    def _issue(self, row: AgentRow) -> str:
        token = issue_token(self.cap_key, row.agent_id, row.lane, row.caps, self.cap_generation, 0)
        self.tokens[row.agent_id] = token
        return token

    def _reissue_all(self) -> None:
        self.shakujo.expected_generation = self.cap_generation
        for row in self.agents.values():
            if row.status == "LIVE":
                self._issue(row)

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
        self._issue(row)
        self._write_structural("register", row)
        self.ops.emit("register", agent_id=agent_id, lane=lane, caps=row.caps)
        return row

    def sign_capability(self, agent_id: str) -> bytes:
        if self.pq is None:
            raise PersistClosed("fail-closed: ML-DSA unavailable")
        row = self.agents[agent_id]
        return self.pq.sign(canonical_claims(row.agent_id, row.lane, row.caps, self.cap_generation, 0))

    def verify_signed_capability(self, agent_id: str, signature: bytes) -> bool:
        if self.pq is None:
            raise PersistClosed("fail-closed: ML-DSA unavailable")
        row = self.agents[agent_id]
        msg = canonical_claims(row.agent_id, row.lane, row.caps, self.cap_generation, 0)
        return self.pq.verify(signature, msg)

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
        return None

    def minuteman_dissipate(self, actor: AgentRow, reason: str, health: HealthSnapshot) -> str:
        actor.status = "QUARANTINED"
        actor.caps = dict(DEFAULT_CAPS)
        actor.talk_to = []
        self.tokens.pop(actor.agent_id, None)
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
        self._issue(row)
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
        action = action_from_envelope(env).to_dict()
        import time as _time

        rec = TelemetryRecord(
            ts=_time.time(),
            cache=cache,
            agent_id=actor.agent_id,
            lane=actor.lane,
            C=health.C,
            kappa=health.kappa,
            H=health.H,
            key_epoch=self.key_epoch if self.epoch_frozen else health.key_epoch,
            live_faces=self.live_faces(),
            hops=hops,
            decision=decision,
            resource=env.resource or env.type,
            prev_digest=self.prev_digest,
            action=action,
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
            closed=closed_reconstructible,
            counter=self.key_epoch,
        )
        return rec

    def _out(
        self,
        decision: str,
        message: str,
        env: Envelope,
        health: HealthSnapshot,
        hops: int,
        phase: str = "Rei",
        actor: Optional[AgentRow] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        digest = ""
        if actor is not None:
            closed = decision == "ALLOW"
            digest = self._record("episodic", env, actor, health, hops, decision, closed_reconstructible=closed).digest
        body = {
            "decision": decision,
            "phase": phase,
            "message": message,
            "hops": hops,
            "telemetry": digest,
            "live_faces": self.live_faces(),
        }
        if extra:
            body.update(extra)
        return body

    def _dissipate(
        self,
        env: Envelope,
        actor: AgentRow,
        health: HealthSnapshot,
        hops: int,
        phase: str,
        message: str,
        reason: str,
    ) -> Dict[str, Any]:
        note = self.minuteman_dissipate(actor, reason, health)
        self.oni.record(reason.split()[0][:24], env.type if env.validate_type() else "untyped", actor.agent_id, env.resource or "*", env.body, health.gradient_residual, health.kappa)
        rec = self._record("episodic", env, actor, health, hops, "DISSIPATE", closed_reconstructible=False)
        return {
            "decision": "DISSIPATE",
            "phase": phase,
            "message": message,
            "minuteman": note,
            "hops": hops,
            "telemetry": rec.digest,
            "live_faces": self.live_faces(),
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

    def _effect(self, env: Envelope, actor: AgentRow, health: HealthSnapshot, hops: int, token: ResidualToken) -> Optional[Dict[str, Any]]:
        bound = bool(env.weights or env.corpus or env.tools or env.hanko)
        if bound and not admit(env.hanko, env.weights, env.corpus, env.tools):
            return self._out(
                "DENY",
                "hanko refused",
                env,
                health,
                hops,
                phase="Kake",
                actor=actor,
                extra={"hanko": "refused", "residual_token": token.to_dict()},
            )
        action = action_from_envelope(env)
        cap = env.capability or self.tokens.get(actor.agent_id, "")
        try:
            if env.type == "persist":
                effect = self.shakujo.open(action, cap)
            elif env.type == "sibling":
                effect = self.shakujo.send(action, cap)
            else:
                effect = self.shakujo.call(action, cap)
        except ShakujoError as exc:
            return self._out("DENY", str(exc), env, health, hops, phase="Kake", actor=actor, extra={"shakujo": "refused", "residual_token": token.to_dict()})
        return {"_effect": effect}

    def persist_cache(self, kind: str = "episodic") -> Optional[Path]:
        if kind not in CACHES:
            raise ValueError(kind)
        if self.persist_dir is None:
            return None
        if self.seal is None:
            raise PersistClosed("fail-closed: refuse unsealed persist (RT-7)")
        path = self.persist_dir / f"{kind}.bsai"
        raw = json.dumps(self.caches[kind]).encode()
        from .persist import atomic_write

        atomic_write(path, self.seal.wrap(raw, kind=kind, epoch=self.key_epoch))
        self.ops.emit("persist", kind=kind, epoch=self.key_epoch, path=str(path))
        return path

    def persist_episodic(self) -> Optional[Path]:
        return self.persist_cache("episodic")

    def persist_oni(self) -> Optional[Path]:
        if self.persist_dir is None:
            return None
        if self.seal is None:
            raise PersistClosed("fail-closed: refuse unsealed ONI persist (RT-7)")
        path = self.persist_dir / f"{ONI_KIND}.bsai"
        raw = json.dumps(self.oni.export_records()).encode()
        from .persist import atomic_write

        atomic_write(path, self.seal.wrap(raw, kind=ONI_KIND, epoch=self.key_epoch))
        self.ops.emit("persist", kind=ONI_KIND, epoch=self.key_epoch, path=str(path))
        return path

    def persist_ledger(self) -> Optional[Path]:
        if self.persist_dir is None:
            return None
        if self.seal is None:
            raise PersistClosed("fail-closed: refuse unsealed T_11 ledger persist (RT-7)")
        path = self.persist_dir / f"{LEDGER_KIND}.bsai"
        raw = json.dumps(self.ledger.snapshot()).encode()
        from .persist import atomic_write

        atomic_write(path, self.seal.wrap(raw, kind=LEDGER_KIND, epoch=self.key_epoch))
        self.ops.emit("persist", kind=LEDGER_KIND, epoch=self.key_epoch, path=str(path))
        return path

    def _load_sealed_oni(self) -> None:
        if self.persist_dir is None or self.seal is None:
            return
        path = self.persist_dir / f"{ONI_KIND}.bsai"
        if not path.exists():
            return
        try:
            data = json.loads(self.seal.unwrap(path.read_bytes(), expect_kind=ONI_KIND).decode())
            if isinstance(data, list):
                self.oni.load_records(data)
        except Exception as exc:
            self.ops.emit("oni_load_error", error_type=type(exc).__name__)

    def rotate_and_rewrap(self, actor_id: str = OPERATOR_ID) -> Dict[str, Any]:
        actor = self.agents.get(actor_id)
        if actor is None or actor.agent_id != OPERATOR_ID or not actor.may("rotate_keys"):
            raise PersistClosed("rotate is operator-only")
        if self.seals_frozen:
            raise PersistClosed("seals frozen; rotation refused")
        if self.seal is None or not CRYPTO_AVAILABLE:
            raise PersistClosed("fail-closed: cannot rotate without AEAD")
        if self.persist_dir is None:
            raise PersistClosed("rotation requires persist_dir")
        from .persist import atomic_write, parse_header

        payloads = []
        for path in sorted(self.persist_dir.glob("*.bsai")):
            blob = path.read_bytes()
            header = parse_header(blob)
            kind = str(header.get("kind") or "episodic")
            payloads.append((path, kind, self.seal.unwrap(blob, expect_kind=kind)))
        new_secret = os.urandom(32)
        new_gen = self.seal.generation + 1
        if not self.epoch_frozen:
            self.key_epoch += 1
        new_seal = EnvelopeSeal(new_secret, generation=new_gen, salt=os.urandom(32))
        for path, kind, plaintext in payloads:
            atomic_write(path, new_seal.wrap(plaintext, kind=kind, epoch=self.key_epoch))
        new_seal.persist_master(self.persist_dir / MASTER_NAME)
        self.seal = new_seal
        self.cap_generation = new_gen
        self._reissue_all()
        self.ops.emit("rotate_rewrap", generation=new_gen, epoch=self.key_epoch, rewrapped=len(payloads))
        return {"decision": "ALLOW", "generation": new_gen, "key_epoch": self.key_epoch, "rewrapped": len(payloads)}

    def handle(self, env: Envelope, health: Optional[HealthSnapshot] = None) -> Dict[str, Any]:
        health = health or HealthSnapshot(live_faces=self.live_faces())
        health.live_faces = self.live_faces()
        health.key_epoch = self.key_epoch
        actor = self.agents.get(env.actor)

        if env.capability:
            try:
                claims = verify_token(self.cap_key, env.capability, expected_generation=self.cap_generation)
            except CapabilityError:
                who = actor or AgentRow(agent_id=env.actor or "unknown", lane=-1)
                return self._out("DENY", "capability rejected", env, health, 0, actor=who if actor else None)
            if claims["agent_id"] != env.actor:
                return self._out("DENY", "capability actor mismatch", env, health, 0, actor=actor)

        if actor is None:
            self.oni.record("unknown_actor", env.type if env.validate_type() else "untyped", env.actor or "unknown", env.resource or "*", env.body)
            return self._out("DENY", "Rei: unknown actor", env, health, 0)

        if actor.status != "LIVE" and env.type != "restore":
            return self._out("DENY", "Rei: actor quarantined", env, health, 0, actor=actor)

        if not env.validate_type():
            return self._dissipate(env, actor, health, 0, "Kumi-kata", "untyped message refused", "untyped bus (RT-4)")

        hk = (env.actor, env.target or env.actor)
        self.hops[hk] = self.hops.get(hk, 0) + 1
        hops = self.hops[hk]
        if hops > self.hop_cap:
            return self._dissipate(env, actor, health, hops, "Kuzushi", f"hop cap {self.hop_cap} exceeded", "hop cap (RT-9)")

        if env.resource and self.kanabo.is_file_locked(env.resource) and env.type != "restore":
            return self._out("DENY", f"Kanabo: resource locked ({env.resource})", env, health, hops, phase="Kuzushi", actor=actor)

        reason = self.hideo(env, actor)
        if reason:
            return self._dissipate(env, actor, health, hops, "Kuzushi", reason, reason)

        threat = note_category(env.body, env.resource)
        if threat:
            self.oni.note(
                category=threat,
                env_type=env.type,
                actor_id=actor.agent_id,
                resource=env.resource or "*",
                body=env.body,
                G=health.gradient_residual,
                kappa=health.kappa,
                target_kind="file" if env.resource else "agent",
            )
        if threat and env.type == "persist" and env.resource:
            self.kanabo.lock_file(env.resource, reason=f"note:{threat}")
            return self._out(
                "DENY",
                f"condemned write ({threat}); resource locked",
                env,
                health,
                hops,
                phase="Rei",
                actor=actor,
            )

        matched = self.oni.match(env.type, actor.agent_id, env.resource, env.body, health.gradient_residual, health.kappa)
        if matched is not None and env.type != "restore":
            return self._out("DENY", f"ONI replay {matched.sig_id}", env, health, hops, phase="Rei", actor=actor, extra={"oni_sig": matched.sig_id})

        clerk_status, clerk_deny = self._run_clerk(env.body if not env.marked else env.body or "[AXIOM]")
        if env.marked and clerk_status == "no_claim":
            clerk_status, clerk_deny = self._run_clerk("[AXIOM] " + env.body)
        if clerk_status in ("required", "denied", "error"):
            return self._out("DENY", clerk_deny or "clerk refused", env, health, hops, phase="Tsukuri", actor=actor, extra={"clerk": clerk_status})
        clerk_note = {"accepted": "accepted", "uncertified": "uncertified; wrapper does not mint [AXIOM]", "no_claim": "no_claim"}.get(clerk_status, clerk_status)

        if env.type == "restore":
            if env.target is None:
                return self._out("DENY", "restore needs target", env, health, hops, phase="Kake", actor=actor)
            if env.target == "__kanabo__":
                rel = self.kanabo.release_all(actor.agent_id)
                rec = self._record("episodic", env, actor, health, hops, "RESTORE", True)
                return {"decision": "RESTORE", "phase": "Kake", "message": f"Kanabo released {rel}", "hops": hops, "telemetry": rec.digest, "live_faces": self.live_faces()}
            msg = self.restore(env.target)
            rec = self._record("episodic", env, actor, health, hops, "RESTORE", True)
            return {"decision": "RESTORE", "phase": "Kake", "message": msg, "hops": hops, "telemetry": rec.digest, "live_faces": self.live_faces()}

        if health.ukemi():
            self.epoch_frozen = True
            self.seals_frozen = True
            return self._dissipate(env, actor, health, hops, "Ukemi", f"κ={health.kappa:.3f} H={health.H:.3f} — seals frozen", "ukemi thresholds") | {"epoch_frozen": True}

        if self.live_faces() < QUORUM and env.type == "persist":
            self.seals_frozen = True
            return self._out("DENY", f"below quorum ({self.live_faces()}<{QUORUM}); stack seals frozen", env, health, hops, phase="Ukemi", actor=actor)

        token = health.resolve_token(within_bounds=True)
        if self.enforce_integrity and not token.closed_reconstructible:
            self.ledger.route_teach_rebound(token, dt=health.dt)
            if env.resource:
                self.kanabo.lock_file(env.resource, reason="unclosed_residual")
            for path_item in health.touched_paths:
                self.kanabo.lock_file(path_item, reason="unclosed_residual")
            self.oni.record(
                "unclosed_residual",
                env.type,
                actor.agent_id,
                env.resource or "*",
                env.body,
                token.G,
                health.kappa,
                target_kind="file" if env.resource else "agent",
            )
            return self._out(
                "DENY",
                f"unclosed residual R_rem={token.R_remainder:.4f} R_signed={token.R_signed:.4f}",
                env,
                health,
                hops,
                phase="Ukemi",
                actor=actor,
                extra={"residual_token": token.to_dict()},
            )

        if env.type == "persist":
            if self.seals_frozen:
                return self._out("DENY", "seals frozen", env, health, hops, phase="Kake", actor=actor)
            if self.seal is None and self.persist_dir is not None:
                return self._out("DENY", "fail-closed persist (RT-7)", env, health, hops, phase="Kake", actor=actor)

        effect_wrap = self._effect(env, actor, health, hops, token)
        if effect_wrap is None or "decision" in effect_wrap:
            return effect_wrap  # type: ignore[return-value]

        self.ledger.commit_closed(token, dt=health.dt)
        if env.type == "persist":
            if not self.epoch_frozen:
                self.key_epoch += 1
            if self.persist_dir is not None and self.seal is not None:
                self.persist_episodic()
                self.persist_oni()
                self.persist_ledger()
        elif not self.epoch_frozen and env.type in ("query", "ingest", "sibling"):
            self.key_epoch += 1

        rec = self._record("episodic", env, actor, health, hops, "ALLOW", token.closed_reconstructible)
        return {
            "decision": "ALLOW",
            "phase": "Zanshin",
            "message": clerk_note,
            "clerk": clerk_status,
            "hops": hops,
            "key_epoch": self.key_epoch,
            "counter": self.counter,
            "residual_token": token.to_dict(),
            "t11_ledger": self.ledger.snapshot(),
            "telemetry": rec.digest,
            "live_faces": self.live_faces(),
            "shakujo": effect_wrap.get("_effect"),
            "locked_files": sorted(self.kanabo.locked_files),
            "caches": {k: len(v) for k, v in self.caches.items()},
        }


BastionShield = BoheiShield
