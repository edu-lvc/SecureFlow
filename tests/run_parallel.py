#!/usr/bin/env python3
"""Run every test class in its own process, several at a time.

Equivalent to ``python -m unittest discover -s tests`` but faster on multi-core machines.
Usage: python tests/run_parallel.py [-j N] [module ...]
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(module: str) -> tuple:
    started = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-m", "unittest", "tests.%s" % module],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
    )
    return module, done.returncode, done.stdout, time.monotonic() - started


def _classes(module: str) -> list:
    source = (ROOT / "tests" / (module + ".py")).read_text(encoding="utf-8")
    blocks = re.split(r"^(?=class )", source, flags=re.M)[1:]
    names = [re.match(r"class (\w+)", block).group(1) for block in blocks if re.search(r"^    def test_", block, re.M)]
    return ["%s.%s" % (module, name) for name in names] or [module]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-j", "--jobs", type=int, default=max(1, min(8, (os.cpu_count() or 2) * 3 // 4)))
    parser.add_argument("-v", "--verbose", action="store_true", help="List every class with its duration.")
    parser.add_argument("modules", nargs="*")
    args = parser.parse_args()
    modules = args.modules or sorted(p.stem for p in (ROOT / "tests").glob("test_*.py"))
    # Classes, not modules, are the unit of work, so one large module does not dominate.
    modules = [name for module in modules for name in _classes(module)]
    total = skipped = 0
    failed = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for module, code, output, seconds in pool.map(_run, modules):
            ran = re.search(r"^Ran (\d+) tests?", output, re.M)
            skip = re.search(r"skipped=(\d+)", output)
            total += int(ran.group(1)) if ran else 0
            skipped += int(skip.group(1)) if skip else 0
            if args.verbose or code != 0:
                print("%-4s %-52s %5.1fs" % ("ok" if code == 0 else "FAIL", module, seconds))
            if code != 0:
                failed.append(module)
                print(output)
    print("\nRan %d tests in %d classes (skipped=%d): %s" % (
        total, len(modules), skipped, "FAILED " + ", ".join(failed) if failed else "OK"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
