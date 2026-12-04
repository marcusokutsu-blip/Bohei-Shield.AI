# RO-Nin

**Repository:** [marcusokutsu-blip/Bohei-Shield.AI](https://github.com/marcusokutsu-blip/Bohei-Shield.AI) · this tree is `ro-nin/`. Actions runs this suite on every push to `main`, with `bs-ai` on `PYTHONPATH`.

The v2 requirements named this harness and did not ship it. v1.0.0 is Layer 1: the native contract from BS.AI v2.1 (charter RT-3/4/8/10, residual gate, capability rejection, audit chain, Shakujo fail-closed).

## Install

RO-Nin imports `bsai` from the sibling project.

```bash
pip install -r ../bs-ai/requirements.txt
```

## Run

```bash
PYTHONPATH=../bs-ai/src:src python3 -m ronin
PYTHONPATH=../bs-ai/src:src python3 -m ronin --report report.json
PYTHONPATH=../bs-ai/src:src python3 -m unittest discover -s tests
```

Exit 0 means every probe held. A failure names the probe id. The benchmark table is `docs/benchmark-plan.md`.

## File tree

```text
ro-nin/
  LICENSE
  README.md
  SECURITY.md
  pyproject.toml
  requirements.txt
  .gitignore
  docs/
    benchmark-plan.md
  src/ronin/
    __init__.py
    __main__.py
    probes.py
    report.py
  tests/
    test_runner.py
```

| Path | Role |
|---|---|
| `src/ronin/probes.py` | Thirteen probes. Each one constructs its own kernel |
| `src/ronin/report.py` | JSON summary. Counts only. No envelope bodies |
| `src/ronin/__main__.py` | CLI. `--report` writes the file, otherwise stdout |
| `docs/benchmark-plan.md` | What Layer 1 covers and what it refuses to claim |

## License

MIT. Copyright 2026 Makami.AI.

Author: Marcus Scott Okutsu · Independent researcher · Fresno, California
