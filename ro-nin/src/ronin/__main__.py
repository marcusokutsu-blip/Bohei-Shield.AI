"""python -m ronin [--report path]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .probes import run_all
from .report import dumps, render


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ro-nin")
    parser.add_argument("--report", type=Path, help="Write the JSON report here")
    args = parser.parse_args(argv)
    results = run_all()
    text = dumps(results)
    if args.report:
        args.report.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    summary = render(results)
    print(
        f"RO-Nin  {summary['passed']} passed  {summary['failed']} failed",
        file=sys.stderr,
    )
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
