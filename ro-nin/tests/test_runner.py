import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT.parent / "bs-ai" / "src"))

from ronin.probes import run_all  # noqa: E402
from ronin.report import render  # noqa: E402


class RunnerTests(unittest.TestCase):
    def test_layer1_all_hold(self):
        results = run_all()
        summary = render(results)
        self.assertGreaterEqual(len(results), 12)
        self.assertEqual(summary["failed"], 0, summary["failures"])
        self.assertTrue(all(r.passed for r in results))


if __name__ == "__main__":
    unittest.main(verbosity=2)
