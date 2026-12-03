# Bohei-Shield.AI

Makami.AI multi-agent security kernel. Not a language model. Not a homemade cipher.

**Current release: BS.AI v2.1** in [`bs-ai/`](bs-ai/README.md).  
**Red-team suite: RO-Nin** in [`ro-nin/`](ro-nin/README.md).

The root files `Bohei_Shield.py` and `bohei_shield_v2.py` are the earlier single-file releases. They are not what CI tests.

## BS.AI v2.1

The kernel decides. **Shakujo** is the only object that performs an application effect. `DISSIPATE` means Minuteman ran. A locked file is `DENY`, and the agent stays live. Keyword hits are notes, not the allow bit. Cross-host keys are X25519 + ML-KEM. Capabilities that leave the process are ML-DSA. Local blobs stay stock ChaCha (XChaCha when the installed `cryptography` exposes it).

```bash
pip install -r requirements.txt
cd bs-ai
PYTHONPATH=src python3 -m bsai --verify-BS.AI
PYTHONPATH=src python3 -m unittest discover -s tests
cargo test --manifest-path shakujo/Cargo.toml
```

The locked design is [`bs-ai/docs/security-layer-spec.md`](bs-ai/docs/security-layer-spec.md).

## RO-Nin

RO-Nin builds a fresh kernel per probe and checks that the v2.1 contract held. It does not hold `bsai_master.key`.

```bash
pip install -r requirements.txt
cd ro-nin
PYTHONPATH=../bs-ai/src:src python3 -m ronin
PYTHONPATH=../bs-ai/src:src python3 -m unittest discover -s tests
```

Thirteen Layer 1 probes. The table is [`ro-nin/docs/benchmark-plan.md`](ro-nin/docs/benchmark-plan.md).

## Tests on GitHub

`.github/workflows/python-app.yml` installs `cryptography`, runs the BS.AI unittest suite, `--verify-BS.AI`, the RO-Nin suite, and `cargo test` for Shakujo.

From the repo root, the same Python tests are:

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
