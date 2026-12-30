"""Tests for the local web console: real HTTP requests against a real workspace."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from tests.support import write_project

from secureflow_gate.assessment.ledger import Store
from secureflow_gate.assessment.runner import run_assessment
from secureflow_gate.assessment.workspace import load_workspace
from secureflow_gate.web.server import create_server

CONFIG = {
    "schema_version": "secureflow.workspace/v1", "name": "Web", "targets": [{"id": "agent", "kind": "agent", "path": "app"}],
    "profiles": {"agents": ["agent"]},
}


class WebTests(unittest.TestCase):
    read_only = False

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory(prefix="secureflow-web-")
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        write_project(self.dir, {"secureflow.json": json.dumps(CONFIG), "app/CLAUDE.md": "Be careful.\n"})
        self.workspace = load_workspace(self.dir / "secureflow.json")
        self.server = create_server(self.dir / "secureflow.json", 0, read_only=self.read_only)
        self.port = self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method: str, path: str, body=None, token=True, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"X-SecureFlow-Token": self.server.token} if token else {}
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response, data

    def store_assessment(self) -> str:
        record = run_assessment(self.workspace)
        Store(self.workspace).save(record)
        return record["id"]


class ConsoleTests(WebTests):
    def test_page_and_assets_load_without_a_token(self) -> None:
        for path, kind in (("/", "text/html"), ("/app.js", "text/javascript"), ("/app.css", "text/css")):
            response, data = self.request("GET", path, token=False)
            self.assertEqual(200, response.status, path)
            self.assertTrue(response.getheader("Content-Type").startswith(kind))
            self.assertTrue(data)
            self.assertNotIn(self.server.token.encode(), data)

    def test_security_headers(self) -> None:
        response, _ = self.request("GET", "/", token=False)
        policy = response.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", policy)
        self.assertNotIn("unsafe-inline", policy)
        self.assertEqual("nosniff", response.getheader("X-Content-Type-Options"))
        self.assertEqual("no-store", response.getheader("Cache-Control"))

    def test_api_requires_the_token(self) -> None:
        for token in ({}, {"X-SecureFlow-Token": "wrong"}, {"X-SecureFlow-Token": "\u00e9"}):
            response, _ = self.request("GET", "/api/state", token=False, headers=token)
            self.assertEqual(401, response.status)

    def test_foreign_host_and_origin_are_rejected(self) -> None:
        response, _ = self.request("GET", "/api/state", headers={"Host": "attacker.example"})
        self.assertEqual(403, response.status)
        response, _ = self.request("POST", "/api/assessments", body="{}", headers={"Origin": "https://attacker.example"})
        self.assertEqual(403, response.status)

    def test_empty_workspace_state(self) -> None:
        response, data = self.request("GET", "/api/state")
        state = json.loads(data)
        self.assertEqual(200, response.status)
        self.assertEqual([], state["history"])
        self.assertIsNone(state["latest"])

    def test_run_view_verify_and_export(self) -> None:
        response, data = self.request("POST", "/api/assessments", body="{}")
        self.assertEqual(201, response.status, data)
        record_id = json.loads(data)["id"]
        _, data = self.request("GET", "/api/assessments/" + record_id)
        view = json.loads(data)
        self.assertEqual("TRUSTED", view["verification"]["verdict"])
        self.assertEqual("PASS", view["record"]["summary"]["overall_status"])
        for fmt in ("html", "markdown", "sarif", "json", "wazuh"):
            response, data = self.request("GET", "/api/assessments/%s/export?format=%s" % (record_id, fmt))
            self.assertEqual(200, response.status, fmt)
            self.assertIn("attachment", response.getheader("Content-Disposition"))

    def test_history_marks_verdicts(self) -> None:
        self.store_assessment()
        write_project(self.dir, {"app/CLAUDE.md": "Changed.\n"})
        state = json.loads(self.request("GET", "/api/state")[1])
        self.assertEqual("STALE", state["latest"]["verification"]["verdict"])

    def test_compare(self) -> None:
        first, second = self.store_assessment(), self.store_assessment()
        response, data = self.request("GET", "/api/compare?base=%s&head=%s" % (first, second))
        self.assertEqual((200, []), (response.status, json.loads(data)["introduced"]))

    def test_invalid_requests(self) -> None:
        cases = (
            ("GET", "/api/nope", None, 404), ("GET", "/../secureflow.json", None, 404), ("GET", "/%2e%2e/secureflow.json", None, 404),
            ("GET", "/api/assessments/..%2f..%2fsecureflow", None, 404),
            ("GET", "/api/assessments/SFA-20260101T000000Z-00000000", None, 404),
            ("GET", "/api/compare?base=x", None, 400), ("POST", "/api/assessments", "[1]", 400), ("POST", "/api/assessments", "{bad", 400),
            ("POST", "/api/assessments", '{"profile": "nope"}', 400), ("POST", "/api/state", "{}", 404),
            ("POST", "/api/assessments", '{"path": "/etc"}', 400),
        )
        for method, path, body, status in cases:
            response, data = self.request(method, path, body=body)
            self.assertEqual(status, response.status, (path, body, data))
            self.assertIn("error", json.loads(data))

    def test_oversized_body_is_refused(self) -> None:
        response, _ = self.request("POST", "/api/assessments", body="{}", headers={"Content-Length": "99999999"})
        self.assertEqual(413, response.status)

    def test_parallel_assessment_is_refused(self) -> None:
        with self.server.assessment_lock:
            response, _ = self.request("POST", "/api/assessments", body="{}")
        self.assertEqual(409, response.status)

    def test_broken_configuration_is_reported(self) -> None:
        (self.dir / "secureflow.json").write_text("{", encoding="utf-8")
        response, data = self.request("GET", "/api/state")
        self.assertEqual(400, response.status)
        self.assertIn("not valid JSON", json.loads(data)["error"])

    def test_tampered_ledger_is_shown_not_hidden(self) -> None:
        self.store_assessment()
        path = self.dir / ".secureflow" / "ledger.jsonl"
        path.write_text(path.read_text(encoding="utf-8").replace('"PASS"', '"FAIL"'), encoding="utf-8")
        state = json.loads(self.request("GET", "/api/state")[1])
        self.assertTrue(state["ledger_problems"])
        self.assertEqual("TAMPERED", state["latest"]["verification"]["verdict"])


class ReadOnlyTests(WebTests):
    read_only = True

    def test_assessments_cannot_be_started(self) -> None:
        self.assertEqual(403, self.request("POST", "/api/assessments", body="{}")[0].status)
        self.assertTrue(json.loads(self.request("GET", "/api/state")[1])["read_only"])


class FrontendSourceTests(unittest.TestCase):
    def test_script_never_builds_markup_from_data(self) -> None:
        source = (Path(__file__).resolve().parents[1] / "skill/secureflow/scripts/secureflow_gate/web/static/app.js").read_text(encoding="utf-8")
        for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            self.assertNotIn(unsafe, source)


if __name__ == "__main__":
    unittest.main()
