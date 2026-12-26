# Bohei-Shield.AI (BS.AI)

Makami.AI multi-agent security kernel. Not a language model. Not a homemade cipher.

BS.AI sits in front of a host agent stack and decides whether each envelope is allowed to cause an effect. The kernel decides; **Shakujo**, the effector, is the only object that performs an application effect. MIT licensed.

**Current release: BS.AI v2.1** in [`bs-ai/`](bs-ai/README.md).
**Red-team suite: RO-Nin** in [`ro-nin/`](ro-nin/README.md).

## BS.AI v2.1

v2.1 implements the locked security-layer specification, [`bs-ai/docs/security-layer-spec.md`](bs-ai/docs/security-layer-spec.md).

- The kernel decides. Shakujo performs the effect: a Python double for tests and in-process hosts, and a Rust binary that is the production home for credentials.
- `ALLOW` calls Shakujo once. A Shakujo error is `DENY` and is not retried.
- `DISSIPATE` means Minuteman ran. A locked file is `DENY`; the agent stays live.
- Keyword hits are ONI notes, not the allow bit. A persist that names a resource and carries such a note is denied and the resource locks.
- **Hanko** stamps a bound tool's weights, corpus, and manifest with Ed25519 and ML-DSA-65. The effect runs only when both stamps verify.
- Cross-host sessions use X25519 + ML-KEM-768. Capabilities that leave the process are signed with ML-DSA-65. Local blobs use stock ChaCha20-Poly1305 (XChaCha20-Poly1305 when the installed `cryptography` exposes it).
- Audit lines are HMAC-chained; dropping or changing a line fails verification. SLH-DSA may bind a generation key but does not sign effects.
- Klein residuals, κ, and H are telemetry. They do not grant capabilities and do not enter the key derivation.

Requires Python 3.10 or newer and `cryptography>=41`.

```bash
pip install -r requirements.txt
cd bs-ai
PYTHONPATH=src python3 -m bsai --verify-BS.AI
PYTHONPATH=src python3 -m bsai --demo
PYTHONPATH=src python3 -m unittest discover -s tests
cargo test --manifest-path shakujo/Cargo.toml
```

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
```

## RO-Nin

RO-Nin is a Layer 1 red-team harness for the BS.AI v2.1 contract. It runs thirteen probes; each probe builds a fresh kernel. It does not hold the master key. Exit code 0 means every probe held; a failure names the probe id. The probe table is [`ro-nin/docs/benchmark-plan.md`](ro-nin/docs/benchmark-plan.md).

```bash
pip install -r requirements.txt
cd ro-nin
PYTHONPATH=../bs-ai/src:src python3 -m ronin
PYTHONPATH=../bs-ai/src:src python3 -m ronin --report report.json
PYTHONPATH=../bs-ai/src:src python3 -m unittest discover -s tests
```

## Continuous integration

[`.github/workflows/python-app.yml`](.github/workflows/python-app.yml) runs on pushes and pull requests to `main`. It installs `cryptography`, then runs the BS.AI unittest suite, `--verify-BS.AI`, the RO-Nin unittest suite, the RO-Nin probe run, and `cargo test` for Shakujo.

The same Python suites can be run locally with the `unittest` commands above.

## Earlier releases

BS.AI began as single-file Python wrappers, `Bohei_Shield.py` and `bohei_shield_v2.py`. They are kept at the repository root for reference and are not run by CI. [`REQUIREMENTS.md`](REQUIREMENTS.md) is the v2 draft requirements document; v2.1 behavior is defined by the security-layer spec.

## Repository layout

```text
bs-ai/                  BS.AI v2.1 kernel (Python) and Shakujo (Rust)
ro-nin/                 RO-Nin Layer 1 probes and report
Bohei_Shield.py         earlier standalone wrapper
bohei_shield_v2.py      v2 single-file release
REQUIREMENTS.md         v2 draft requirements (superseded for behavior by the v2.1 spec)
```

## Security

See [`bs-ai/SECURITY.md`](bs-ai/SECURITY.md) and [`ro-nin/SECURITY.md`](ro-nin/SECURITY.md).

## License

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California
