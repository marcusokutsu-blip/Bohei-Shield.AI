# BS.AI Security Layer

**Status:** LOCKED  
**Version:** 1.0  
**Date:** 2026-11-30  
**Foundation:** Bohei-Shield v2 (`BoheiShield`), spec v0.4 charter, v2 constitutive telemetry  
**Product:** Makami.AI / BS.AI  

This document is the design plan. It names the missing enforcement boundary **Shakujo**. It does not add a cipher, and it does not give the Klein residual, κ, H, or relativity any role in keying or authorization.

Normative words: **MUST**, **MUST NOT**, **SHOULD**, **MAY**.

---

## 1. What this layer is

BS.AI is one gate that every effect crosses, plus hybrid public-key identity wherever a key leaves the machine.

| Already true in v2 | Still required |
|---|---|
| Deterministic pipeline Shin → Rei → Kumi-kata → Kuzushi → Tsukuri → Kake → Ukemi → Zanshin | The decision MUST be the effect. A returned dict is not a firewall |
| RT-10 Minuteman is a role, never an `agent_id` | `DISSIPATE` MUST mean Minuteman ran |
| RT-7 no plaintext persist; `BSAI1` + XChaCha20-Poly1305 or ChaCha20-Poly1305; atomic replace | Audit records MUST bind the decision to the canonical action |
| RT-8 `tool-result` cannot mint a marked claim and cannot be the operator | Tool results MUST be projected data, not a second bus |
| RT-3 no write into a closed lane; restore is operator-only | Presenting the string `operator` MUST NOT be authority |
| Stock AEAD, HKDF-SHA256, `rotate_and_rewrap` | Cross-host keys MUST be hybrid post-quantum |

XChaCha20-Poly1305 with a 256-bit key stays the payload cipher. A quantum computer is not why that primitive is replaced.

## 2. Claim boundary

**In scope**

- An agent or application can cause an effect only when the kernel allowed that canonical action.
- Tool results and sibling messages are data. They cannot mint a claim or a new action.
- Sealed caches and the audit chain cannot be rewritten quietly.
- A key that crosses a machine is established with a hybrid KEM and bound to a post-quantum signature.

**Out of scope.** The charter MUST say these, or the layer is over-claiming.

- A host that never calls the gate. Only a Shakujo process that holds the credentials addresses this, and not against a local administrator.
- Confidentiality or authorization derived from Klein maps, Φ₂₀, Ω, κ, H, or relativity. Those remain telemetry and data-quality interlocks.
- Replacing XChaCha, or inventing a cipher.
- An LLM judging the allow bit. A deterministic clerk MAY certify marked claims. A model MUST NOT.

The code is authoritative over the v0.4 pamphlet where they disagree: **6 message types**, **62 lanes**, quorum **32**.

## 3. Components

| Name | Role | MUST NOT |
|---|---|---|
| `BoheiShield` | Policy kernel. Pipeline, charter, caps, hop cap, clerk, Ukemi freeze, ledger | Hold OS, network, or tool credentials |
| Kanabo | Ledger of locks, isolations, and containment intent | Open a path or deliver a message itself |
| ONI | Exact-replay memory of confirmed denies | Authorize, and MUST NOT wildcard-match by accident |
| Minuteman | Role invoked only by a charter dissipation | Exist as an `agent_id` (RT-10) |
| **Shakujo** | **The effector.** The only holder of file, tool, and network handles | Interpret policy, call Minuteman, or see the master key |
| `EnvelopeSeal` | `BSAI1` wrap of kernel caches | Encrypt application payloads it does not own |

Shakujo is the ringed staff at the door: it admits only what the kernel already allowed. Kanabo remains the record of the strike. The kernel remains the decision.

### 3.1 Shakujo contract

Shakujo is a named boundary, not a function buried in `contain()`.

Inputs are a **capability** and a **canonical action** `{op, resource, args}` that `handle()` has already allowed. Outputs are an effect result, or a failure.

Shakujo **MUST**:

- Perform `open`, `call`, and `send` only for an action the kernel marked `ALLOW`.
- Apply `lock_path` and `isolate` when Kanabo records that intent.
- Fail closed. If the effect errors, the kernel maps it to `DENY` and MUST NOT retry.
- Verify the capability's binding (agent, lane, caps, generation, expiry) and refuse a mismatch.
- Run as a Python protocol double in tests, and as the production holder of credentials in deployment (see §5 and §7).

Shakujo **MUST NOT**:

- Read `HealthSnapshot` to grant authority.
- Scan body text for malware or distillation.
- Quarantine an agent. That is Minuteman, and only the kernel invokes it.
- Wrap or unwrap `bsai_master.key`.
- Speak to another agent except by an action the kernel allowed (`sibling` included).

Suggested shape (normative behavior, not a pinned signature):

```text
Shakujo.open(action, capability) -> result
Shakujo.call(action, capability) -> result
Shakujo.send(action, capability) -> result
Shakujo.lock_path(resource) -> result
Shakujo.isolate(node_id) -> result
```

## 4. Pipeline after this lock

| Phase | Keeper | Locked rule |
|---|---|---|
| Shin | Kernel | Registration yields a capability bound to lane, caps, and generation. A name is not authority |
| Rei | Kernel | Unknown or quarantined actors are denied. Check the capability, not a caller-chosen id |
| Kumi-kata | Kernel | Allow requires a parsed action schema for that lane. Free text is not an action. Untyped bus still dissipates |
| Kuzushi | Kernel | Hop cap, RT-8, RT-3, and `talk_to` are the allow bit. Substring filters are not |
| Tsukuri | Kernel | Marked claims require the host clerk. Clerk exceptions fail closed. The wrapper does not mint axioms |
| Kake | Kernel, then Shakujo | Persist, restore, and rotate stay operator-gated. Shakujo performs the effect. Irreversible ops wait for the operator row |
| Ukemi | Kernel | Reported κ ≥ 0.85 or H ≥ 0.90 freezes seals. It is a stress interlock, not an identity proof. An unclosed residual denies that write and MUST NOT by itself dissipate the agent |
| Zanshin | Kernel | Full SHA-256 over the decision and the canonical action. Then Shakujo may run |

`HealthSnapshot` **MUST NOT** be able to turn a deny into an allow. Callers may report stress. They do not grant caps.

### 4.1 Decision labels

| Condition | Decision | Agent | Who acts |
|---|---|---|---|
| Untyped bus, hop cap, RT-3, RT-8, `talk_to` denial, circular override of a typed control field | `DISSIPATE` | `QUARANTINED`, caps cleared, lane closed | Minuteman |
| Locked resource, unclosed residual, schema reject, Shakujo failure, clerk refusal | `DENY` | stays `LIVE` | Shakujo locks only when the resource itself is condemned |
| Reported Ukemi thresholds | `UKEMI` | dissipated as today, seals and epoch frozen | Kernel freezes; Minuteman runs |
| Allowed action | `ALLOW` | `LIVE` | Shakujo, then telemetry |

A `DISSIPATE` result **MUST** be unreachable unless `minuteman_dissipate` returned. File-targeted containment **MUST NOT** use that label.

Keyword lists (`exec(`, `logits`, `ignore previous`, and the seeded ONI rows that do not exact-match) **MUST** leave the allow path. They **MAY** append a non-authoritative ONI note. ONI `match` stays exact-replay of a prior confirmed deny.

## 5. Phases

Each phase is done only when its exit test passes. Later phases MUST NOT start by weakening an earlier exit test.

### Phase 0 — Claim boundary

Write the out-of-scope list into the charter text next to the module. Correct the pamphlet's swapped "message types / lanes" row.

**Exit:** a reader can point at this spec and at the code constants and see the same six types and 62 lanes.

### Phase 1 — The label matches the effect

Edits stay in `handle`, `KanaboController.contain`, and `detect_immunity_threat`.

**Exit:** a persist that names a resource and carries a suspicious body either denies or locks that resource, and the agent status is still `LIVE`. A hop-cap breach leaves that agent `QUARANTINED`. `--verify-BS.AI` covers both.

### Phase 2 — Shakujo exists

The kernel decides. Shakujo is the only object that opens, calls, or sends. Tests use an in-process double. Kanabo's sets become intent that Shakujo applies.

`Envelope.body` ceases to be authority. The canonical action is `{op, resource, args}` on the lane allowlist. Tool results re-enter `handle` as projected data (RT-8).

**Exit:** the double is the only function invoked on `ALLOW`. If it raises, the caller observes `DENY` and the kernel does not retry.

### Phase 3 — Evidence

- Digest is full SHA-256 over decision + canonical action, not a 32-hex-character metadata hash.
- `ops.jsonl` joins that chain, or is `BSAI1`-sealed like `oni.bsai` and `t11_ledger.bsai`. A plaintext append-only file is an operations log, not evidence.
- `key_epoch` is renamed in the charter to a monotonic counter. `EnvelopeSeal.generation` is the rekey counter. Only rotation changes wrapping keys.
- HKDF takes a salt stored beside `bsai_master.meta.json`. Domain separation in `info` stays.

**Exit:** one flipped byte fails unwrap. One dropped chain line fails verification.

### Phase 4 — Post-quantum where a key moves

Stay on the `cryptography` package already used for AEAD. Use its ML-KEM and ML-DSA only when that build exposes them. A configured cross-host path **MUST** fail closed if they are absent (same posture as RT-7 without AEAD).

| Material | Rule |
|---|---|
| Local cache encryption | Unchanged. `BSAI1`, XChaCha20-Poly1305, 256-bit key from the local master |
| Master or session leaving the machine | Hybrid: X25519 and ML-KEM-768. HKDF-SHA256 over both shared secrets with a fixed domain string. Either secret alone MUST be insufficient |
| High-assurance profile | ML-KEM-1024, same combiner. Not a different envelope |
| Capability, restore, rotation | ML-DSA-65 over `{agent_id, lane, caps, generation, expiry}`. ML-DSA-87 in the high-assurance profile |
| Long-lived root | One ML-DSA key signs generations. SLH-DSA **MAY** be a second root. It MUST NOT sit on the per-message path |
| Agility | Header gains `kem` and `sig` beside existing `aead` and `v`. `rotate_and_rewrap` is the switch |

ML-KEM encapsulates a fresh secret. It **MUST NOT** be used as file encryption or as a Diffie–Hellman `exchange()`. One encapsulation, one derived AEAD key. The residual gate **MUST NOT** feed the KDF.

**Exit:** a peer holding only the X25519 half, or only the ML-KEM half, cannot unwrap. A capability signed under generation N fails after rotation.

### Phase 5 — Software that does not import the kernel

Shakujo runs as its own process and holds tool sockets and credentials. Applications hold a capability and a lane manifest (ops, resources, rate, which ops need a person). Sibling delivery is a Shakujo send, so both directions cross the pipeline. ONI records only confirmed denies from this process.

**Exit:** a process with no Shakujo credentials cannot open the protected resource, including a process that never imports `BoheiShield`.

## 6. Languages

**Python remains the home of the kernel.** The charter, the pipeline, ONI, the clerk, telemetry, and `--verify-BS.AI` stay in Python until the exit tests in §5 are stable. A second implementation of RT-3, RT-7, RT-8, and RT-10 **MUST NOT** be started in the same change that introduces Shakujo.

**Rust is the home of production Shakujo.**

- Phase 2's test double **MAY** be Python, implementing the same contract.
- The build that holds OS resources, or the Phase 5 sidecar, **SHOULD** be a Rust crate named `shakujo`.
- In-process embedding **MAY** use a narrow FFI (PyO3 or a C ABI stable enough for one struct in, one result out). The sidecar **SHOULD** speak a length-prefixed canonical-action protocol over a local socket so the kernel never links the effector's internals.
- Policy **MUST NOT** live in Rust while it still lives in Python. Shakujo verifies capabilities and performs effects. It does not re-decide them.
- `unsafe` is confined to FFI and sandbox setup, and it is not where caps are interpreted.

**C++ does not have a first-party home.**

- Do not port `BoheiShield` to C++.
- Do not write Shakujo in C++. The process that holds capabilities is the wrong place to add memory-unsafety.
- A C++ application **MAY** be a client of the Phase 5 protocol: it presents a capability and a canonical action. That client is not a second kernel and not a second Shakujo.
- C++ **MUST NOT** wrap OpenSSL itself for this project.

**C is a provider, not a component we write.** OpenSSL 3.5+ (or the backend inside `cryptography`) supplies XChaCha, ML-KEM, and ML-DSA. Application code calls it through `cryptography` or through the Rust crate's vetted bindings. No new C sources in the BS.AI tree for policy, parsing, or containment.

**Not in this tree:** a from-scratch PQC implementation in any language, a prototype PQC library vendored for production, or a key schedule written in Rust "for speed" that bypasses `EnvelopeSeal`.

## 7. Deployment shapes

| Shape | Kernel | Shakujo | When |
|---|---|---|---|
| Charter tests | Python, in process | Python double | Phase 1–3 |
| Trusted host | Python, in process | Rust via narrow FFI, or the Python double if no OS credential is held | Phase 2–4 |
| Untrusted application | Python sidecar process | Rust process, credentials only there | Phase 5 |

The master key stays in the kernel process that seals caches. Shakujo receives effect credentials (tool tokens, file scopes), not `bsai_master.key`.

## 8. Non-goals

- A physics layer under the KEM.
- Treating Φ₂₀ as a control law while eighteen of its twenty components do not move. Either real events drive them, or the charter stops calling it a 20-axis ledger.
- A second model as the allow bit.
- Relativistic position proofs, quadratic forms as MACs, or Klein composition as a KDF. `klein_compose` MAY remain a group-law self-check. It is not on the effect path.

## 9. Lock

Version 1.0 is locked as of 2026-11-30.

- The effector's name is **Shakujo**.
- Python owns the kernel.
- Rust owns production Shakujo.
- C++ is at most a protocol client.
- Post-quantum cryptography is hybrid ML-KEM plus ML-DSA, and only where a key or a capability crosses a trust boundary.
- XChaCha20-Poly1305 remains the local payload cipher.

A change to §2, §3.1, §4.1, or §6 requires a version bump. Wording fixes do not.
