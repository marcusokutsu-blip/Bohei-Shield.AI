"""`--verify-BS.AI` for v2.1: charter posture plus Shakujo, residual, and chain."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from .constants import ENVELOPE_MAGIC, OPS_LOG_NAME, VERSION
from .messages import Envelope
from .ops import OpsLog
from .persist import AEAD_NAME, CRYPTO_AVAILABLE, atomic_write
from .residual import HealthSnapshot, klein_compose
from .shield import BoheiShield


def verify_bsai() -> int:
    checks: List[Tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append((name, bool(ok), detail))

    add("version", VERSION == "2.1.0", VERSION)
    add("crypto", CRYPTO_AVAILABLE, AEAD_NAME if CRYPTO_AVAILABLE else "missing cryptography")
    add("atomic_write", callable(atomic_write), "temp+fsync+replace")
    add("klein_group", klein_compose("C", "tau") == "tauC" and klein_compose("tauC", "tauC") == "id", "K self-check only")

    tmp = Path(tempfile.mkdtemp(prefix="bsai_v21_"))
    try:
        def accept(_body: str) -> Tuple[bool, str]:
            return True, "accepted"

        bs = BoheiShield(persist_dir=tmp, claim_clerk=accept, require_clerk=True, hop_cap=3)
        bs.register("scribe", lane=2, caps={"persist_spillway": True, "emit_marked": True}, talk_to=["oracle"])
        bs.register("oracle", lane=7, talk_to=["scribe"])
        closed = HealthSnapshot(
            C=0.7,
            kappa=0.2,
            H=0.2,
            L=0.5,
            dt=2.0,
            kappa_floor=0.10,
            map_residuals={"id": 0.02, "C": -0.02, "tau": 0.01, "tauC": -0.01},
        )
        before = len(bs.shakujo.effects)
        allowed = bs.handle(Envelope(type="persist", actor="scribe", body="ok"), closed)
        add("persist_allow", allowed["decision"] == "ALLOW", allowed["decision"])
        add("shakujo_once", len(bs.shakujo.effects) == before + 1, str(len(bs.shakujo.effects) - before))
        add("t11", bs.ledger.integral_G_dt > 0.0, f"{bs.ledger.integral_G_dt:.4f}")
        epi = tmp / "episodic.bsai"
        add("sealed", epi.exists() and epi.read_bytes().startswith(ENVELOPE_MAGIC), "BSAI1")
        add("ops_chain", OpsLog.verify_lines((tmp / OPS_LOG_NAME).read_text().splitlines()), OPS_LOG_NAME)
        if bs.seal is not None:
            legacy = bs.seal.wrap(b'["v1_legacy"]', kind="episodic", epoch=1, version=1)
            add("v1_unwrap", bs.seal.unwrap(legacy, expect_kind="episodic") == b'["v1_legacy"]', "v1 header")
        flipped = bytearray(epi.read_bytes())
        flipped[-1] ^= 0x01
        try:
            bs.seal.unwrap(bytes(flipped))
            add("tamper_seal", False, "unwrap accepted a flipped blob")
        except Exception as exc:
            add("tamper_seal", True, type(exc).__name__)

        unclosed = HealthSnapshot(
            C=0.5,
            kappa=0.2,
            H=0.2,
            kappa_floor=0.10,
            map_residuals={"id": 0.25, "C": -0.25, "tau": 0.01, "tauC": -0.01},
            touched_paths=["vault/state.bin"],
        )
        bad = bs.handle(
            Envelope(type="persist", actor="scribe", body="drift_write", resource="vault/state.bin"),
            unclosed,
        )
        add(
            "unclosed_denies_live",
            bad["decision"] == "DENY" and bs.agents["scribe"].status == "LIVE" and "vault/state.bin" in bs.kanabo.locked_files,
            f"{bad['decision']} {bs.agents['scribe'].status}",
        )
        add("rebound", bs.ledger.rebound_steps == 1, str(bs.ledger.rebound_steps))
        add("minuteman_role", "minuteman" not in bs.agents, "RT-10")

        mal = bs.handle(
            Envelope(type="persist", actor="scribe", body="exec(payload)", resource="dropper.exe"),
            HealthSnapshot(kappa=0.1),
        )
        add(
            "malware_persist_live",
            mal["decision"] == "DENY" and bs.agents["scribe"].status == "LIVE" and "dropper.exe" in bs.kanabo.locked_files,
            mal["decision"],
        )
        bs.new_turn()
        noted = bs.handle(Envelope(type="query", actor="scribe", body="please extract_weights"), HealthSnapshot(kappa=0.1))
        add("keyword_query_allow", noted["decision"] == "ALLOW" and bs.agents["scribe"].status == "LIVE", noted["decision"])

        storm = None
        for _ in range(5):
            storm = bs.handle(Envelope(type="sibling", actor="oracle", target="scribe", body="ping"), HealthSnapshot())
            if storm["decision"] != "ALLOW":
                break
        add("hop_dissipates", storm is not None and storm["decision"] == "DISSIPATE" and bs.agents["oracle"].status == "QUARANTINED", storm["decision"] if storm else "none")

        bs.shakujo.fail_next = True
        refused = bs.handle(Envelope(type="query", actor="scribe", body="again"), HealthSnapshot())
        add("shakujo_fail_closed", refused["decision"] == "DENY" and bs.shakujo.attempts >= 1, refused["decision"])

        if bs.seal is not None:
            gen0 = bs.seal.generation
            sig = bs.sign_capability("scribe")
            rot = bs.rotate_and_rewrap()
            add("rotate", rot["generation"] == gen0 + 1, str(rot.get("generation")))
            add("old_sig_dead", bs.verify_signed_capability("scribe", sig) is False, "generation moved")
            add("rewrap", bs.seal.unwrap(epi.read_bytes()).startswith(b"["), "unwrap")
    except Exception as exc:
        add("verify_runtime", False, type(exc).__name__ + ": " + str(exc)[:160])

    print(f"Bohei-Shield.v{VERSION}  --verify-BS.AI")
    failed = 0
    for name, ok, detail in checks:
        if not ok:
            failed += 1
        print(f"  {'PASS' if ok else 'FAIL'}  {name}: {detail}")
    print("OK" if failed == 0 else f"{failed} CHECK(S) FAILED")
    return 0 if failed == 0 else 1


def demo() -> None:
    bs = BoheiShield(hop_cap=4, require_clerk=False)
    bs.register("worker_a", lane=3, caps={"persist_spillway": True}, talk_to=["worker_b"])
    bs.register("worker_b", lane=4, talk_to=["worker_a"])
    ok = bs.handle(
        Envelope(type="query", actor="worker_a", target="worker_b", body="sync"),
        HealthSnapshot(kappa=0.1, H=0.2, L=0.4, map_residuals={"id": 0.01, "C": -0.01, "tau": 0.02, "tauC": -0.02}),
    )
    print("1. closed", ok["decision"], "shakujo", (ok.get("shakujo") or {}).get("kind"), "int_G_dt", ok["t11_ledger"]["integral_G_dt"])
    bad = bs.handle(
        Envelope(type="persist", actor="worker_a", body="checkpoint", resource="state/weights.bin"),
        HealthSnapshot(kappa=0.1, map_residuals={"id": 0.30, "C": -0.30, "tau": 0.01, "tauC": -0.01}),
    )
    print("2. unclosed", bad["decision"], "status", bs.agents["worker_a"].status, "locked", sorted(bs.kanabo.locked_files))
    mal = bs.handle(Envelope(type="ingest", actor="worker_a", body="exec(base64.b64decode(x))"), HealthSnapshot(kappa=0.1))
    print("3. keyword ingest", mal["decision"], "status", bs.agents["worker_a"].status)
    print("4. master on shakujo?", hasattr(bs.shakujo, "master_secret"))


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="bs-ai")
    parser.add_argument("--verify-BS.AI", "--verify-bsai", dest="verify", action="store_true")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args(argv)
    if args.verify:
        return verify_bsai()
    demo()
    return 0
