# Bohei-Shield.AI (BS.AI) v2

**Standalone multi-agent health, telemetry, and long-horizon integrity firewall.**  
Makami.AI first public security module. Not an SLM. Not a homemade cipher. Does not mutate or replace host dynamics.

**Version:** v2 (builds on the v0.5 charter)  
**Pipeline:** Shin → Rei → Kumi-kata → Kuzushi → Tsukuri → Kake → Ukemi → Zanshin

---

## What it is

BS.AI v2 is a deterministic wrapper that sits in front of a stack of agents. It enforces policy, typed channels, hop caps, residual integrity, and fail-closed containment so one sick sibling cannot poison the bus or advance a ledger on unclosed state.

It integrates:

- **Klein four-group residual projection** (`ResidualToken`) across \(\mathcal{K} = \{\text{id}, C, \tau, \tau C\}\). Never forces \(R=0\) on unclosed states.
- **Φ₂₀ phase ledger + T₁₁ triple** (Ω_cosmo, ∫G dt, Φ₂₀). Commits only on closed reconstructible residuals; otherwise routes to Teach rebound.
- **Immunity layer** — early detection of malware and distillation patterns.
- **ONI (OniLedger)** — threat signature memory and fast matching.
- **Kanabo (KanaboController)** — containment, file/node lockdown, and quarantine. Calls Minuteman (MinMen) for dissipation.
- Charter invariants from v0.5 (hop cap, Hideo filter, Ukemi lockdown, AEAD persist, clerk gating, quorum).

Host systems pass a `HealthSnapshot`. The module never writes a computational field.

---

## Key Features (v2)

| Component | Role |
|-----------|------|
| `ResidualToken` | 4-map residual projection with signed/odd probe, booked-vs-remainder mass separation, and `closed_reconstructible` gate |
| `Phi20Ledger` | Live/Love/Learn/Teach × 5 phase ledger; T₁₁ accumulation only on valid closure |
| Immunity layer | Pattern detection for malware (`exec`, `eval`, `os.system`, …) and distillation (`soft_label`, `teacher_logits`, `extract_weights`, …) |
| `OniLedger` | Signature recording and fast-match (empty-body safe, threshold/resource gated) |
| `KanaboController` | Containment actions + Minuteman dissipation calls; operator-only release |
| `EnvelopeSeal` | v1/v2 header-derived keys, HKDF, XChaCha/ChaCha AEAD; fail-closed |
| 8-phase pipeline | Full martial-arts flow with residual gate in Ukemi and early immunity in Rei |

Unclosed residuals are routed to Teach rebound + Kanabo quarantine instead of advancing the ledger.

---

## Installation

```bash
pip install cryptography
```

Or from the requirements file:

```bash
pip install -r requirements.txt
```

Python ≥ 3.10 recommended. The `cryptography` package is optional at import time but required for AEAD persist (fail-closed if missing).

---

## Quick Start

```python
from bohei_shield_v2 import BoheiShield, Envelope, HealthSnapshot

bs = BoheiShield(hop_cap=3, require_clerk=False)

# Register agents
bs.register("scribe", lane=2, caps={"read_vaults": True}, talk_to=["oracle"])
bs.register("oracle", lane=7, caps={"read_vaults": True}, talk_to=["scribe"])

health = HealthSnapshot(kappa=0.21, H=0.33, gradient_residual=0.05)

result = bs.handle(
    Envelope(type="query", actor="scribe", target="oracle", body="status"),
    health,
)
print(result["decision"], result["phase"])
```

### CLI

```bash
# Production self-check (v0.5 charter + v2 residual / ONI / Kanabo)
python bohei_shield_v2.py --verify-BS.AI

# Demo (closed T₁₁ advance, unclosed rebound + lock, malware, distillation)
python bohei_shield_v2.py --demo
```

---

## Architecture Notes

- **Fail-closed**: Missing crypto, unclosed residuals, immunity hits, and charter violations all terminate the path with explicit decisions (`DISSIPATE`, `DENY`, etc.).
- **Backward compatible**: EnvelopeSeal unwraps both `bsai-v1` and `bsai-v2` headers.
- **Deterministic**: Residual projection, ONI matching, and ledger updates are pure functions of inputs (seeded where randomness appears).
- **Telemetry**: Structured `OpsLog` (banned-token hygiene), atomic writes, and sealed persistence.

---

## Related

- Open-source twin of the commercial red-team engine **RO-Nin**.
- See the RO-Nin Benchmark Plan and Bug Bounty Plan for productization and external testing guidance.
- SIPR constitutive cables (immune ledger, time ledger, spectral gap, residual matching) inform the residual and immunity design.

---

## License

[Specify your license here — e.g. MIT, Apache-2.0, or proprietary dual-license if pairing with RO-Nin.]

---

## Status

v2 incorporates the immunity layer, ONI, Kanabo → Minuteman path, ResidualToken gating, and Φ₂₀ / T₁₁ ledger. Self-check (`--verify-BS.AI`) and demo exercise the new paths.
