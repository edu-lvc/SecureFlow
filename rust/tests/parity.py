#!/usr/bin/env python3
"""Compare the Rust program with the Python reference implementation.

Every case runs the same commands in the same directory with both programs and compares
exit codes, output and every file written. Fuzz cases change the inputs at random; a
failing case prints its seed, so it can be repeated with --only.

Usage: python rust/tests/parity.py [--release] [--fuzz N] [--only TEXT] [--seed N]
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "skill" / "secureflow" / "scripts"), str(Path(__file__).resolve().parent)]
BINARY = "secureflow.exe" if os.name == "nt" else "secureflow"
# Midnight is kept: it is the end of an accepted risk, not the time of the run.
_TIMES = re.compile(r"\d{4}-\d\d-\d\d[T ](?!00:00:00)\d\d:\d\d:\d\d(?:\.\d+)?(?:\+00:00|Z)?")
_IDS = re.compile(r"SFA-\d{8}T\d{6}Z-[0-9a-f]{8}")
_NUMBERED = re.compile(r"\{id(\d)\}")


class Case:
    """Files to create and commands to run. A command is a list, or (list, standard input).

    {work} stands for the directory of the case, {hash} for the last result hash printed and
    {id0}, {id1}... for the assessment ids in the order in which they were printed. A function
    between the commands changes files of the case; it receives the directory.
    """

    def __init__(self, name, files, commands, tree=None, env=None, normalize=None):
        self.name, self.files, self.commands = name, files, commands
        self.tree, self.env, self.normalize = tree, env or {}, normalize


def _reference(argv, stdin):
    from secureflow_gate import cli

    out, err = io.StringIO(), io.StringIO()
    sys.argv = ["secureflow"]
    saved, sys.stdin = sys.stdin, io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
            except Exception:  # noqa: BLE001 - a crash of the reference is reported as such
                traceback.print_exc()
                code = "crash"
    finally:
        sys.stdin = saved
    return code, out.getvalue(), err.getvalue()


def _program(binary, argv, stdin):
    done = subprocess.run([binary, *argv], input=stdin, capture_output=True)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def _empty(folder):
    """Delete a folder. Windows can report an entry as present a moment after its deletion."""
    for _ in range(50):
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            return
        time.sleep(0.05)
    raise OSError("%s could not be emptied" % folder)


def _run(case, work, run):
    _empty(work)
    if case.tree:
        shutil.copytree(case.tree, work)
    work.mkdir(parents=True, exist_ok=True)
    for name, data in case.files.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    before = {p: p.read_bytes() for p in work.rglob("*") if p.is_file()}
    os.chdir(work)
    results, shown, ids = [], "0" * 64, []
    try:
        for index, command in enumerate(case.commands):
            if callable(command):
                command(work)
                continue
            argv, stdin = command if isinstance(command, tuple) else (command, b"")
            label = "%d %s" % (index, " ".join(argv)[:70])
            argv = [a.replace("{work}", str(work)).replace("{hash}", shown) for a in argv]
            argv = [_NUMBERED.sub(lambda m: (ids + [m.group(0)] * 9)[int(m.group(1))], a) for a in argv]
            if isinstance(stdin, str):
                stdin = stdin.replace("{work}", json.dumps(str(work))[1:-1]).replace("{hash}", shown).encode("utf-8")
            code, out, err = run(argv, stdin)
            found = re.search(r"Result hash: ([0-9a-f]{64})", out)
            shown = found.group(1) if found else shown
            ids += [i for i in dict.fromkeys(_IDS.findall(out)) if i not in ids]
            results += [(label + " exit", str(code)), (label + " stdout", out), (label + " stderr", err)]
    finally:
        os.chdir(ROOT)
    for path in sorted(p for p in work.rglob("*") if p.is_file()):
        data = path.read_bytes()
        if before.get(path) != data:
            results.append(("file " + path.relative_to(work).as_posix(), data.decode("utf-8", "backslashreplace")))
    order = {name: "<id%d>" % number for number, name in enumerate(ids)}

    def clean(text):
        text = _IDS.sub(lambda m: order.get(m.group(0), "<id>"), text)
        return case.normalize(text) if case.normalize else text

    return [(clean(k), clean(_TIMES.sub("<time>", v.replace("\r\n", "\n")))) for k, v in results]


def check(case, binary):
    """Return None when both programs agree, or a description of the first differences."""
    work = Path(tempfile.gettempdir()).resolve() / ("sf-parity-%d" % os.getpid()) / "case"
    saved = {k: os.environ.get(k) for k in case.env}
    os.environ.update({"COLUMNS": "80", **case.env})
    try:
        expected = _run(case, work, _reference)
        actual = _run(case, work, lambda argv, stdin: _program(binary, argv, stdin))
    finally:
        for key, value in saved.items():
            os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
        shutil.rmtree(work.parent, ignore_errors=True)
    if any(k.endswith(" exit") and v == "crash" for k, v in expected):
        trace = next(v for k, v in expected if k.endswith("stderr") and "Traceback" in v)
        codes = [v for k, v in actual if k.endswith(" exit")]
        return "reference-crash", trace.strip().splitlines()[-1] + "  (rust exits: %s)" % codes
    left, right = dict(expected), dict(actual)
    lines = []
    for key in list(left) + [k for k in right if k not in left]:
        a, b = left.get(key, "<absent>"), right.get(key, "<absent>")
        if a != b:
            lines.append("--- %s" % key)
            diff = difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=0)
            lines += [line[:400] for line in list(diff)[2:14]]
        if len(lines) > 40:
            break
    return ("different", "\n".join(lines)) if lines else None


def _job(item):
    group, seed, binary = item
    import parity_cases

    case = parity_cases.build(group, seed)
    try:
        return case.name, group, seed, check(case, binary)
    except Exception:  # noqa: BLE001
        return case.name, group, seed, ("harness", traceback.format_exc())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--fuzz", type=int, default=20, help="Random cases per fuzz group.")
    parser.add_argument("--only", default="", help="Only cases whose name contains this text.")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--show", type=int, default=6, help="How many differences to print.")
    parser.add_argument("-j", "--jobs", type=int, default=max(1, min(8, (os.cpu_count() or 2) * 2 // 3)))
    args = parser.parse_args()
    import parity_cases

    source = ROOT / "rust" / "target" / ("release" if args.release else "debug") / BINARY
    # A copy, so a build can run at the same time.
    folder = Path(tempfile.mkdtemp(prefix="sf-bin-"))
    binary = str(shutil.copy2(source, folder / BINARY))
    items = [(g, s, binary) for g, s in parity_cases.items(args.fuzz, args.seed) if args.only in "%s:%s" % (g, s)]
    started, bad, crashes = time.monotonic(), [], {}
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        for name, group, seed, problem in pool.map(_job, items, chunksize=2):
            if problem and problem[0] == "reference-crash":
                crashes.setdefault(problem[1], []).append(name)
            elif problem:
                bad.append((name, problem))
    shutil.rmtree(folder, ignore_errors=True)
    for name, (kind, text) in bad[: args.show]:
        print("== %s (%s)\n%s\n" % (name, kind, text))
    if len(bad) > args.show:
        print("... also different: %s\n" % ", ".join(name for name, _ in bad[args.show:][:40]))
    for message, names in sorted(crashes.items()):
        print("The reference crashes in %d case(s), for example %s: %s" % (len(names), names[0], message))
    print("%d cases, %d different, %.1fs" % (len(items), len(bad), time.monotonic() - started))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
