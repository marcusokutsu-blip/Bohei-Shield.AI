# Bohei-Shield.AI

Makami.AI multi-agent security kernel. Not a language model. Not a homemade cipher.

**Current release: BS.AI v2.1** in [`bs-ai/`](bs-ai/README.md).  
**Red-team suite: RO-Nin** in [`ro-nin/`](ro-nin/README.md).

## From origin to v2.1

BS.AI began as single-file Python wrappers (`Bohei_Shield.py` and the later `bohei_shield_v2.py`). Those early releases implemented a basic decision loop and effect path in one module. They are retained at the repository root for historical reference and are not exercised by CI.

The design then moved to a locked security-layer specification. v2.1 is the modular realization of that spec:

- The kernel decides. **Shakujo** (Python double for tests, Rust binary for production credentials) is the only object that performs an application effect.
- `DISSIPATE` means Minuteman ran. A locked file is `DENY`; the agent stays live.
- Keyword hits are notes, not the allow bit.
- Cross-host sessions use X25519 + ML-KEM-768. Capabilities that leave the process are ML-DSA-65. Local blobs stay stock ChaCha20-Poly1305 (XChaCha20-Poly1305 when the installed `cryptography` exposes it).
- Audit lines are HMAC-chained. SLH-DSA may bind a generation key but does not sign effects.

RO-Nin was added as a separate Layer-1 red-team harness that constructs a fresh kernel per probe and verifies the v2.1 contract. It does not hold the master key.

## BS.AI v2.1

```bash
pip install -r requirements.txt
cd bs-ai
PYTHONPATH=src python3 -m bsai --verify-BS.AI
PYTHONPATH=src python3 -m unittest discover -s tests
cargo test --manifest-path shakujo/Cargo.toml
```

The locked design is [`bs-ai/docs/security-layer-spec.md`](bs-ai/docs/security-layer-spec.md).

## RO-Nin

```bash
pip install -r requirements.txt
cd ro-nin
PYTHONPATH=../bs-ai/src:src python3 -m ronin
PYTHONPATH=../bs-ai/src:src python3 -m unittest discover -s tests
```

Thirteen Layer 1 probes. The table is [`ro-nin/docs/benchmark-plan.md`](ro-nin/docs/benchmark-plan.md).

## Tests on GitHub

`.github/workflows/python-app.yml` installs `cryptography`, runs the BS.AI unittest suite, `--verify-BS.AI`, the RO-Nin suite, and `cargo test` for Shakujo.

From the repo root:

```bash
pip install -r requirements.txt pytest
pytest
```

`pytest.ini` points at `bs-ai/tests` and `ro-nin/tests` only.

## Tree

```text
bs-ai/                  BS.AI v2.1 kernel (Python) and Shakujo (Rust)
ro-nin/                 RO-Nin Layer 1 probes and report
Bohei_Shield.py         earlier standalone wrapper
bohei_shield_v2.py      v2 single-file release
REQUIREMENTS.md         v2 draft SRS (superseded for behavior by the v2.1 spec)
```

## License

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California
