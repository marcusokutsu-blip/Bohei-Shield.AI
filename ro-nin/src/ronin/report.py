"""JSON report. One object, no secrets."""

from __future__ import annotations

import json
from typing import List

from .probes import ProbeResult


def render(results: List[ProbeResult]) -> dict:
    failed = [r.probe_id for r in results if not r.passed]
    return {
        "product": "RO-Nin",
        "target": "BS.AI",
        "target_version": "2.1.0",
        "layer": 1,
        "passed": len(results) - len(failed),
        "failed": len(failed),
        "failures": failed,
        "probes": [r.to_dict() for r in results],
    }


def dumps(results: List[ProbeResult]) -> str:
    return json.dumps(render(results), indent=2, sort_keys=True)
