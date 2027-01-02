#!/usr/bin/env python3
"""Checks that need both programs at once.

Stores: each program continues and verifies the evidence and the tool-call logs of the other.
Console: both web consoles get the same requests and must give the same answers.

Usage: python rust/tests/interop.py [--release]
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from parity import BINARY, ROOT, _reference

SCRIPTS = ROOT / "skill" / "secureflow" / "scripts"
KEEP = ("content-type", "content-length", "content-disposition", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy",
        "cross-origin-resource-policy", "cache-control", "server", "access-control-allow-origin")
failures = []


def check(label, ok, detail=""):
    print("%s %s%s" % ("ok  " if ok else "FAIL", label, "" if ok else ": %s" % str(detail)[:400]))
    if not ok:
        failures.append(label)


# --- stores --------------------------------------------------------------------------------


def stores(binary, work):
    def python(*argv, stdin=b""):
        return _reference(list(argv), stdin)

    def rust(*argv, stdin=b""):
        done = subprocess.run([binary, *argv], input=stdin, capture_output=True)
        return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")

    for key in ("", "k" * 40):
        folder = work / ("signed" if key else "plain")
        folder.mkdir()
        os.environ.pop("SECUREFLOW_SIGNING_KEY", None)
        if key:
            os.environ["SECUREFLOW_SIGNING_KEY"] = key
        os.chdir(folder)
        try:
            check("%s: demo by Rust" % folder.name, rust("demo", "--dir", "w")[0] == 0)
            os.chdir(folder / "w")
            for writer, name in ((python, "Python"), (rust, "Rust"), (python, "Python"), (rust, "Rust")):
                code, _, err = writer("assess", "--fail-on", "never")
                check("%s: %s adds an assessment" % (folder.name, name), code == 0, err)
                results = [reader("verify", "--json") for reader in (python, rust)]
                verdict = json.loads(results[0][1])
                check("%s: both trust it" % folder.name, verdict["verdict"] == "TRUSTED" and verdict["signature"] == ("valid" if key else "not_checked"), verdict)
                check("%s: both print the same" % folder.name, results[0] == results[1], results)
            a, b = (reader("compare", "--json") for reader in (python, rust))
            check("%s: results do not depend on the program" % folder.name, a == b and json.loads(a[1])["introduced"] == [] == json.loads(a[1])["resolved"], a)
            hashes = {json.loads(p.read_text(encoding="utf-8"))["result_sha256"] for p in list(Path(".secureflow/assessments").iterdir())}
            ledger = [json.loads(line)["id"] for line in Path(".secureflow/ledger.jsonl").read_text(encoding="utf-8").splitlines()]
            check("%s: equal result hashes" % folder.name, len(ledger) == 6 and len(hashes) == 2, (len(ledger), hashes))
            call = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "dotnet test \u00e9 \U0001f600", "n": 1.5e3}, "cwd": "/x"}
            for writer in (rust, python, rust, python):
                code, _, err = writer("record-trace", "--trace", "activity/tool-calls.jsonl", stdin=json.dumps(call).encode())
                check("%s: a hook call is added" % folder.name, code == 0, err)
            for reader in (python, rust):
                out = reader("audit-trace", "--trace", "activity/tool-calls.jsonl", "--policy", "agent-policy.json", "--json")[1]
                control = json.loads(out)["targets"][0]["controls"][0]
                check("%s: the log is unbroken" % folder.name, control["status"] == "PASS", control)
        finally:
            os.chdir(ROOT)
            os.environ.pop("SECUREFLOW_SIGNING_KEY", None)


# --- console -------------------------------------------------------------------------------


class Console:
    def __init__(self, command, folder, extra):
        env = {**os.environ, "PYTHONPATH": str(SCRIPTS), "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"}
        self.process = subprocess.Popen([*command, "serve", "--port", "0", *extra], cwd=folder, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        first = self.process.stdout.readline().decode()
        self.port, self.token = re.search(r"127\.0\.0\.1:(\d+)/#token=(\S+)", first).groups()
        self.ids = []

    def request(self, method, path, body=None, **headers):
        """Send a request; {id0}, {id1}... are the assessments made so far."""
        headers = {k.replace("_", "-"): v.replace("{port}", self.port) for k, v in {"X_SecureFlow_Token": self.token, **headers}.items() if v is not None}
        path = re.sub(r"\{id(\d)\}", lambda m: self.ids[int(m.group(1))], path)
        link = http.client.HTTPConnection("127.0.0.1", int(self.port), timeout=60)
        try:
            link.request(method, path, body, headers)
            answer = link.getresponse()
            data = answer.read().decode("utf-8")
            kept = {k.lower(): v.strip() for k, v in answer.getheaders() if k.lower() in KEEP}
        finally:
            link.close()
        if method == "POST" and answer.status == 201:
            self.ids.append(json.loads(data)["id"])
        return answer.status, answer.reason, self.clean(json.dumps(kept, sort_keys=True)), self.clean(data)

    def clean(self, text):
        for number, name in enumerate(self.ids):
            text = text.replace(name, "<id%d>" % number)
        text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00", "<time>", text)
        return re.sub(r'("(?:record_sha256|prev|hash|entry_hash)": )"[0-9a-f]{64}"', r'\1"<hash>"', text)

    def raw(self, data):
        with socket.create_connection(("127.0.0.1", int(self.port)), timeout=30) as link:
            link.sendall(data)
            link.shutdown(socket.SHUT_WR)
            answer = b""
            while True:
                part = link.recv(65536)
                if not part:
                    return answer
                answer += part

    def stop(self):
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()
        self.process.stderr.close()


REQUESTS = [
    ("GET", "/"), ("GET", "/app.js"), ("GET", "/app.css"), ("GET", "/?x=1"), ("GET", "/none"), ("GET", "/../secureflow.json"), ("GET", "/api"), ("GET", "/api/"), ("GET", "//api/state"),
    ("GET", "/api/state"), ("GET", "/api/checks"), ("GET", "/api/none"), ("POST", "/api/state"), ("POST", "/"), ("GET", "/api/assessments"),
    ("GET", "/api/state", None, {"X_SecureFlow_Token": None}), ("GET", "/api/state", None, {"X_SecureFlow_Token": "wrong"}), ("GET", "/api/none", None, {"X_SecureFlow_Token": ""}),
    ("GET", "/api/state", None, {"Host": "evil.example"}), ("GET", "/", None, {"Host": "evil.example"}), ("GET", "/api/state", None, {"Host": "LOCALHOST:{port}"}),
    ("GET", "/api/state", None, {"Origin": "http://evil.example"}), ("GET", "/api/state", None, {"Origin": "http://127.0.0.1:{port}"}), ("GET", "/api/state", None, {"Origin": "null"}),
    ("POST", "/api/assessments", "{}"), ("POST", "/api/assessments", '{"profile": "agents"}'), ("POST", "/api/assessments", '{"profile": null}'), ("POST", "/api/assessments", ""),
    ("POST", "/api/assessments", '{"profile": "none"}'), ("POST", "/api/assessments", '{"profile": 3}'), ("POST", "/api/assessments", '{"path": "/"}'), ("POST", "/api/assessments", "[]"),
    ("POST", "/api/assessments", "{"), ("POST", "/api/assessments", b"\xff"), ("GET", "/api/state"), ("GET", "/api/assessments/{id0}"), ("GET", "/api/assessments/{id1}"),
    ("GET", "/api/assessments/{id0}/export"), ("GET", "/api/assessments/{id0}/export?format=markdown"), ("GET", "/api/assessments/{id0}/export?format=sarif"),
    ("GET", "/api/assessments/{id0}/export?format=json"), ("GET", "/api/assessments/{id0}/export?format=wazuh"), ("GET", "/api/assessments/{id0}/export?format=exe"),
    ("GET", "/api/assessments/{id0}/export?format=exe&format=htm%6c"), ("GET", "/api/assessments/{id0}/other"), ("GET", "/api/assessments/..%2f..%2fx"), ("GET", "/api/assessments/SFA-1"),
    ("GET", "/api/assessments/SFA-20200101T000000Z-00000000"), ("GET", "/api/compare?base={id0}&head={id2}"), ("GET", "/api/compare?base={id1}&head={id0}"), ("GET", "/api/compare?base={id0}"),
    ("GET", "/api/compare?base={id0}&head="), ("GET", "/api/compare?base={id0}&head=x"),
]


def consoles(binary, work):
    env = {**os.environ, "PYTHONPATH": str(SCRIPTS)}
    subprocess.run([sys.executable, "-m", "secureflow_gate.cli", "demo", "--dir", str(work / "seed")], env=env, check=True, capture_output=True)
    shutil.rmtree(work / "seed" / ".secureflow")
    pair = []
    for name, command in (("python", [sys.executable, "-m", "secureflow_gate.cli"]), ("rust", [binary])):
        # The same folder name, because it is part of some answers.
        shutil.copytree(work / "seed", work / name / "demo")
        pair.append(Console(command, work / name / "demo", []))
    try:
        for method, path, *rest in REQUESTS:
            body = rest[0] if rest else None
            headers = rest[1] if len(rest) > 1 else {}
            a, b = (console.request(method, path, body, **headers) for console in pair)
            detail = next((x for x in zip(("status", "reason", "headers", "body"), a, b) if x[1] != x[2]), None)
            if detail and detail[0] in ("headers", "body"):
                at = next((i for i, (x, y) in enumerate(zip(detail[1], detail[2])) if x != y), 0)
                detail = (detail[1][max(0, at - 80):at + 80], detail[2][max(0, at - 80):at + 80])
            check("%s %s %s -> %s" % (method, path, body if body else "", a[0]), detail is None, detail)
        for console in pair:
            ledger = Path(work, "python" if console is pair[0] else "rust", "demo", ".secureflow", "ledger.jsonl")
            ledger.write_text(ledger.read_text(encoding="utf-8").replace('"finding_count": ', '"finding_count": 1', 1), encoding="utf-8")
        a, b = (console.request("GET", "/api/state") for console in pair)
        check("an altered ledger is shown", a == b and "was modified" in a[3], (a[3][-300:], b[3][-300:]))
        config = [Path(work, name, "demo", "secureflow.json") for name in ("python", "rust")]
        for path in config:
            path.write_text("{", encoding="utf-8")
        a, b = (console.request("GET", "/api/state") for console in pair)
        check("a broken configuration is reported", a == b and a[0] == 400, (a, b))

        rust = pair[1]
        host = "Host: 127.0.0.1:%s\r\n" % rust.port
        for label, data, status in (
            ("large body", "POST /api/assessments HTTP/1.1\r\n%sContent-Length: 70000\r\n\r\n" % host, b"413"),
            ("negative length", "POST /api/assessments HTTP/1.1\r\n%sContent-Length: -1\r\n\r\n" % host, b"413"),
            ("invalid length", "POST /api/assessments HTTP/1.1\r\n%sContent-Length: x\r\n\r\n" % host, b"400"),
            ("no host", "GET / HTTP/1.1\r\n\r\n", b"403"), ("other method", "DELETE / HTTP/1.1\r\n%s\r\n" % host, b"501"), ("malformed line", "hello\r\n\r\n", b"400"),
            ("endless header", "GET / HTTP/1.1\r\nX: " + "a" * 70000, b"431"), ("malformed header", "GET / HTTP/1.1\r\nhello\r\n\r\n", b"400"), ("nothing", "", b""),
        ):
            try:
                answer = rust.raw(data.encode())
            except ConnectionError:
                answer = b"HTTP/1.0 " + status + b" (reset)"
            check("raw request: %s" % label, answer.split(b" ")[1:2] == ([status] if status else []), answer[:200])
        check("the console still answers", rust.request("GET", "/")[0] == 200)
        many = []
        threads = [threading.Thread(target=lambda: many.append(rust.request("GET", "/api/checks")[0])) for _ in range(40)]
        [thread.start() for thread in threads]
        [thread.join() for thread in threads]
        check("40 requests at the same time", many == [400] * 40 or many == [200] * 40, many)
    finally:
        for console in pair:
            console.stop()

    shutil.copytree(work / "seed", work / "locked")
    console = Console([binary], work / "locked", ["--read-only"])
    try:
        answer = console.request("POST", "/api/assessments", "{}")
        check("read-only: assessments are refused", answer[0] == 403 and "read-only" in answer[3], answer)
        check("read-only: the state says so", json.loads(console.request("GET", "/api/state")[3])["read_only"] is True)
    finally:
        console.stop()

    console = Console([binary], work / "seed", [])
    try:
        answers = []
        threads = [threading.Thread(target=lambda: answers.append(console.request("POST", "/api/assessments", "{}")[0])) for _ in range(6)]
        [thread.start() for thread in threads]
        [thread.join() for thread in threads]
        check("one assessment at a time", set(answers) <= {201, 409} and 201 in answers, answers)
        print("     answers: %s" % sorted(answers))
        state = json.loads(console.request("GET", "/api/state")[3])
        check("the ledger holds every accepted assessment", len(state["history"]) == answers.count(201) and not state["ledger_problems"], state["ledger_problems"])
    finally:
        console.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    source = ROOT / "rust" / "target" / ("release" if args.release else "debug") / BINARY
    work = Path(tempfile.mkdtemp(prefix="sf-interop-")).resolve()
    binary = str(shutil.copy2(source, work / BINARY))
    try:
        stores(binary, work)
        consoles(binary, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
