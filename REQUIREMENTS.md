# Bohei-Shield.AI (BS.AI) v2 — Software Requirements Specification

**Status:** superseded for behavior by BS.AI v2.1. The tested contract is [`bs-ai/docs/security-layer-spec.md`](bs-ai/docs/security-layer-spec.md). RO-Nin Layer 1 is implemented in [`ro-nin/`](ro-nin/README.md), not as a separate plan file. Where this draft says an immunity substring must `DISSIPATE` the agent, v2.1 does not: that write is `DENY` or a note, and the agent stays live.

**Document version:** 1.0 (draft, 26 November 2026)  
**Product at the time of writing:** Bohei-Shield.AI v2  
---

## 1. Introduction

### 1.1 Purpose
This document specifies the functional and non-functional requirements for Bohei-Shield.AI v2, a deterministic multi-agent security and long-horizon integrity telemetry wrapper. It is intended for implementers, verifiers, and integrators (including the commercial RO-Nin red-team twin).

### 1.2 Scope
BS.AI v2 sits in front of a host agent stack. It enforces typed channels, residual integrity, hop caps, immunity detection, signature matching, and containment. It does not replace host dynamics, act as a language model, or implement a custom cipher.

### 1.3 Definitions
- **ResidualToken**: Constitutive residual across the Klein four-group with signed probe and closed-reconstructible gate.
- **ONI / OniLedger**: Threat signature memory and fast-matching engine.
- **Kanabo**: Containment orchestrator that invokes Minuteman for isolation.
- **Φ₂₀ / T₁₁**: Phase ledger and triple (Ω_cosmo, ∫G dt, Φ₂₀) committed only on valid closure.
- **Immunity layer**: Early pattern-based detection of malware and distillation attempts.
- **Minuteman (MinMen)**: Role-only dissipation path for security threats.

---

## 2. Overall Description

### 2.1 Product Perspective
Standalone Python module. Optional dependency on the `cryptography` package for AEAD persistence. Host systems supply a `HealthSnapshot` and receive a decision dictionary.

### 2.2 Product Functions
- 8-phase pipeline execution (Shin → Zanshin)
- ResidualToken projection and gating
- Φ₂₀ ledger commit vs. Teach rebound
- Immunity detection → ONI recording → Kanabo containment → Minuteman
- Envelope sealing (v1/v2 compatible) and atomic persistence
- Charter invariant enforcement (hop cap, quorum, Ukemi freeze, clerk gating, Hideo filter)
- Production self-check (`--verify-BS.AI`) and demo mode

### 2.3 User Classes
- Host system integrators (call `handle`)
- Operators (clerk, release, rotation)
- Verifiers (self-check, benchmark harnesses)
- Red-team users via RO-Nin (adversarial probes against the wrapper)

---

## 3. Functional Requirements

### FR-1 ResidualToken
- **FR-1.1** The system shall project residuals across the Klein four-group \(\mathcal{K} = \{\text{id}, C, \tau, \tau C\}\).
- **FR-1.2** The system shall compute `R_signed`, `R_booked`, `R_remainder`, and `closed_reconstructible` without forcing \(R = 0\) on unclosed states.
- **FR-1.3** Closure shall require `within_bounds`, \(|R_{\text{signed}}| < \kappa_{\text{floor}}\), and all paired remainders below \(\kappa_{\text{floor}}\).

### FR-2 Φ₂₀ / T₁₁ Ledger
- **FR-2.1** The system shall accumulate the T₁₁ triple only when a ResidualToken is closed and reconstructible.
- **FR-2.2** Unclosed residuals shall be routed to Teach rebound and shall not advance the ledger.
- **FR-2.3** Rebound steps shall be recorded and available for verification.

### FR-3 Immunity Layer
- **FR-3.1** The system shall detect malware patterns (e.g., `exec(`, `eval(`, `os.system`, `subprocess`) in envelope bodies.
- **FR-3.2** The system shall detect distillation patterns (e.g., `distill`, `soft_label`, `teacher_logits`, `extract_weights`).
- **FR-3.3** Detection shall occur early (Rei phase or equivalent) and shall trigger ONI signature recording plus Kanabo containment.

### FR-4 ONI (OniLedger)
- **FR-4.1** The system shall support recording and fast-matching of threat signatures.
- **FR-4.2** Matching shall be empty-body safe and shall require threshold or explicit resource criteria to avoid false triggers on benign pings.
- **FR-4.3** Matched signatures shall be returned with the decision for telemetry.

### FR-5 Kanabo + Minuteman
- **FR-5.1** On immunity hits, unclosed residuals, or other security threats, Kanabo shall perform containment actions (file/node lockdown, quarantine).
- **FR-5.2** Kanabo shall invoke Minuteman (role-only dissipation) for agent/node isolation.
- **FR-5.3** Release of Kanabo containment shall be operator-only.

### FR-6 Pipeline & Charter
- **FR-6.1** The system shall execute the 8-phase pipeline: Shin → Rei → Kumi-kata → Kuzushi → Tsukuri → Kake → Ukemi → Zanshin.
- **FR-6.2** The system shall enforce hop cap, closed lanes, quorum (default 32), and Ukemi freeze (κ ≥ 0.85 or H ≥ 0.90).
- **FR-6.3** Tool-result and persist paths shall respect claim/operator blocks and clerk gating when required.
- **FR-6.4** The Hideo filter and other v0.5 charter invariants shall remain in force.

### FR-7 Persistence & Sealing
- **FR-7.1** The system shall support AEAD envelope sealing with v1 and v2 header formats.
- **FR-7.2** Persistence shall be atomic (write-temp → fsync → replace) and fail-closed if cryptography is unavailable.
- **FR-7.3** OpsLog entries shall exclude banned tokens / secrets.

### FR-8 Verification
- **FR-8.1** The system shall provide a `--verify-BS.AI` self-check covering v0.5 charter invariants plus v2 ResidualToken, T₁₁, ONI, and Kanabo behaviors.
- **FR-8.2** A `--demo` mode shall exercise closed-token advancement, unclosed rebound + lock, malware dissipation, and distillation dissipation.

---

## 4. Non-Functional Requirements

### NFR-1 Determinism
Given identical inputs and seed, residual projection, matching, and ledger updates shall be deterministic.

### NFR-2 Fail-Closed
Missing cryptography, unclosed residuals that attempt ledger advance, immunity hits, and charter violations shall terminate the path with an explicit denial or dissipate decision. No silent fall-through.

### NFR-3 Performance
Single-envelope `handle` shall complete in < 250 ms p95 on a single modern CPU core under normal load (excluding host-side work).

### NFR-4 Compatibility
EnvelopeSeal shall unwrap both v1 (`bsai-v1`) and v2 (`bsai-v2`) sealed artifacts.

### NFR-5 Observability
Every decision shall include phase, message, telemetry digest, and (when applicable) residual token, ONI signature ID, Kanabo actions, and Minuteman result.

### NFR-6 Security Hygiene
No secrets in OpsLog. Atomic writes only. Operator-only release and rotation paths.

### NFR-7 Extensibility
The immunity pattern lists, ONI signature schema, and residual floor constants shall be configurable or seedable without core rewrites.

---

## 5. External Interface Requirements

### 5.1 Software Interfaces
- Python ≥ 3.10
- Optional: `cryptography` ≥ 41.0.0 (required for AEAD persist)

### 5.2 Data Interfaces
- Input: `Envelope` + optional `HealthSnapshot`
- Output: decision dict containing at minimum `decision`, `phase`, `message`, `telemetry`
- Persist: sealed `*.bsai` files + `ops.jsonl`

---

## 6. Verification & Acceptance

Acceptance is demonstrated by:
1. Successful run of `--verify-BS.AI` (exit 0).
2. Demo outputs showing:
   - Closed residual → T₁₁ advance
   - Unclosed residual → rebound steps > 0 + Kanabo lock
   - Malware body → DISSIPATE via immunity / Kanabo / MinMen
   - Distillation body → DISSIPATE via immunity / Kanabo / MinMen
3. ResidualToken unit checks confirming no forced \(R=0\) on unclosed states.
4. EnvelopeSeal round-trip for both v1 and v2 headers.

These map directly to the RO-Nin Benchmark Plan Layer 1 (native SIPR suite).

---

## 7. Open Items / Future

- Full OWASP LLM Top 10 probe coverage (owned by RO-Nin benchmark harness).
- Configurable immunity pattern packs.
- Multi-process / distributed Kanabo coordination.
- Formal residual invariant proofs linked to SIPR cables.

---

**Companion documents:**  
- `README.md` (user-facing)  
- `RO-Nin_Benchmark_Plan.md`  
- `RO-Nin_Bug_Bounty_Plan.md`
