# Bohei-Shield.AI (BS.AI) v2.1

**Repository:** [marcusokutsu-blip/Bohei-Shield.AI](https://github.com/marcusokutsu-blip/Bohei-Shield.AI) · this tree is `bs-ai/`. RO-Nin lives in `ro-nin/` and is what GitHub Actions runs against this kernel.

**Version:** 2.1.0  
**Pipeline:** Shin → Rei → Kumi-kata → Kuzushi → Tsukuri → Kake → Ukemi → Zanshin  
**Effector:** Shakujo

v2.1 locks the security-layer spec. The kernel decides. Shakujo is the only object that performs an application effect. `DISSIPATE` means Minuteman ran. A locked file is `DENY`, and the agent stays `LIVE`.

Keyword hits (`exec(`, `extract_weights`, `ignore previous`) are notes. They do not authorize a call and they do not quarantine an agent. A persist that names a resource and carries one of those notes is a condemned write: the resource locks, the decision is `DENY`.

## What changed from v2

| v2 | v2.1 |
|---|---|
| `handle` returned a decision the host could ignore | `ALLOW` calls Shakujo once. A Shakujo error is `DENY` and is not retried |
| Immunity substrings dissipated the actor | Substrings are ONI notes. Charter breaks still dissipate |
| File-targeted containment was labeled `DISSIPATE` | File lock is `DENY` |
| Truncated telemetry digest | Full SHA-256 over decision, canonical action, and `prev_digest` |
| `ops.jsonl` was an append-only text log | Each line has a `chain` mac. Dropping a line fails verification |
| Local master only | Cross-host sessions are X25519 + ML-KEM. Capabilities that leave the process are ML-DSA. Local blobs stay ChaCha/XChaCha |
| `key_epoch` looked like a rekey | `key_epoch` is a monotonic counter. `generation` is the rekey |

Klein residuals, κ, and H stay telemetry. They do not grant caps and they do not enter the KDF.

## Hanko

A bound tool carries three blobs: weights, corpus, and the tool manifest. Hanko stamps that message with Ed25519 and with ML-DSA-65. `_effect` runs Shakujo only when both stamps verify. One signature, or a changed blob, is `DENY` and the effect does not run. An envelope that carries none of the three blobs is unchanged.

The stamp is an execution check. It is not a claim that the process meets the 31 December 2031 federal signature date in Executive Order 14412.

## Install

```bash
pip install -r requirements.txt
```

Python ≥ 3.10. `cryptography` is required for sealed persist and for ML-KEM / ML-DSA. If that build exposes `XChaCha20Poly1305`, the envelope uses it; otherwise it uses `ChaCha20Poly1305`. Both are stock AEAD.

## Use

```python
from bsai import BoheiShield, Envelope, HealthSnapshot

bs = BoheiShield(hop_cap=8, require_clerk=False)
bs.register("scribe", lane=2, caps={"persist_spillway": True}, talk_to=["oracle"])
bs.register("oracle", lane=7, talk_to=["scribe"])

result = bs.handle(
    Envelope(type="query", actor="scribe", target="oracle", body="status"),
    HealthSnapshot(kappa=0.2, H=0.2),
)
# result["decision"] == "ALLOW"
# result["shakujo"]["effector"] == "shakujo"
```

```bash
PYTHONPATH=src python3 -m bsai --verify-BS.AI
PYTHONPATH=src python3 -m bsai --demo
PYTHONPATH=src python3 -m unittest discover -s tests
```

Rust Shakujo (capability check and effect only, no policy):

```bash
cargo test --manifest-path shakujo/Cargo.toml
```

The binary reads JSON lines on stdin. `SHAKUJO_CAP_KEY` is hex. It must not be `bsai_master.key`.

## File tree

```text
bs-ai/
  LICENSE
  README.md
  SECURITY.md
  pyproject.toml
  requirements.txt
  .gitignore
  docs/
    security-layer-spec.md
  shakujo/
    Cargo.lock
    Cargo.toml
    src/
      lib.rs
      main.rs
  src/bsai/
    __init__.py
    __main__.py
    capability.py
    constants.py
    errors.py
    hybrid.py
    kanabo.py
    messages.py
    oni.py
    ops.py
    persist.py
    residual.py
    shakujo.py
    shield.py
    verify.py
  tests/
    test_charter.py
    test_hygiene.py
    test_v21.py
```

## Layout

| Path | Role |
|---|---|
| `src/bsai/shield.py` | Kernel. Charter, pipeline, ledger commit |
| `src/bsai/shakujo.py` | Python effector double used by tests and in-process hosts |
| `shakujo/` | Rust effector. Same token format. Production home for credentials |
| `src/bsai/hybrid.py` | X25519 + ML-KEM combiner, ML-DSA capability signatures |
| `src/bsai/oni.py` | Exact-replay memory. `actor_id="*"` is not a wildcard |
| `src/bsai/kanabo.py` | Lock ledger. Calls Shakujo to apply a lock. Does not call Minuteman |
| `docs/security-layer-spec.md` | Locked design plan, spec 1.0 |

The companion red-team runner is the separate project `ro-nin/`.

## License

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California
