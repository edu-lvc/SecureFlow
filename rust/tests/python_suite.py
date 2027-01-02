#!/usr/bin/env python3
"""Run the tests of the Python package that use the command line against the Rust program.

The tests stay as they are: only the two helpers that start the command line are replaced.

Usage: python rust/tests/python_suite.py [--release]
"""

from __future__ import annotations

import io
import subprocess
import sys
import unittest

from parity import BINARY, ROOT

sys.path.insert(0, str(ROOT))
import tests.support as support  # noqa: E402

PROGRAM = str(ROOT / "rust" / "target" / ("release" if "--release" in sys.argv else "debug") / BINARY)
used = set()
current = [""]


def run(*args, cwd=None):
    used.add(current[0])
    return subprocess.run([PROGRAM, *args], cwd=str(cwd or ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)


class Result(unittest.TextTestResult):
    def startTest(self, test):
        current[0] = test.id()
        super().startTest(test)


def main():
    support.run_cli = support.run_cli_in_process = run
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    wanted = unittest.TestSuite()
    for module in suite:
        for case in module:
            for test in case if isinstance(case, unittest.TestSuite) else [case]:
                source = sys.modules[type(test).__module__]
                if hasattr(source, "run_cli") or hasattr(source, "run_cli_in_process"):
                    wanted.addTest(test)
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, resultclass=Result).run(wanted)
    bad = {test.id(): text for test, text in result.failures + result.errors if test.id() in used or "." not in test.id()}
    for name, text in sorted(bad.items()):
        print("FAIL %s\n%s" % (name, text[-1500:]))
    print("%d tests ran the Rust program, %d failed" % (len(used), len(bad)))
    return 1 if bad or not used else 0


if __name__ == "__main__":
    sys.exit(main())
