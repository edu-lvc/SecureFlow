"""Runs every documented example command, and every firewall edit request of the library."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.support import EXAMPLES, REPO_ROOT

from secureflow_gate.cli import build_parser, main
from secureflow_gate.firewall.edit import prepare_edit

_COMMAND = re.compile(r"^secureflow (.+?)(?:\s+# exit (\d))?$", re.M)
_REQUESTS = sorted((EXAMPLES / "firewall").glob("*/edits/*.json"))
_FOLDERS = sorted(path.parent for path in EXAMPLES.glob("*/README.md"))


def _run(folder: Path, arguments: str):
    output = io.StringIO()
    before = os.getcwd()
    os.chdir(str(folder))
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            try:
                code = main(shlex.split(arguments))
            except SystemExit as stop:
                code = stop.code
    finally:
        os.chdir(before)
    return code, output.getvalue()


class ExampleCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="secureflow-examples-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "examples"
        shutil.copytree(str(EXAMPLES), str(self.root), ignore=shutil.ignore_patterns("bin", "obj", ".secureflow"))
        # The accepted risk has a real date. The commands must not start to fail when it has passed.
        policy = self.root / "workspace" / "accepted-risks.json"
        data = json.loads(policy.read_text(encoding="utf-8"))
        data["suppressions"][0]["expires"] = "2999-12-31"
        policy.write_text(json.dumps(data), encoding="utf-8")

    def commands(self, name: str) -> int:
        text = (EXAMPLES / name / "README.md").read_text(encoding="utf-8")
        blocks = "\n".join(re.findall(r"```bash\n(.*?)```", text, re.S))
        found = _COMMAND.findall(blocks)
        self.assertEqual(len(found), blocks.count("secureflow "), "A command is not in the expected form")
        for arguments, expected in found:
            with self.subTest(command=arguments):
                code, output = _run(self.root / name, arguments)
                self.assertEqual(int(expected or 0), code or 0, output)
        return len(found)

    def test_firewall(self) -> None:
        self.assertGreater(self.commands("firewall"), 10)

    def test_agent_security(self) -> None:
        self.assertGreater(self.commands("agent-security"), 5)

    def test_wazuh(self) -> None:
        self.assertEqual(3, self.commands("wazuh"))

    def test_workspace(self) -> None:
        self.assertGreater(self.commands("workspace"), 5)
        code, output = _run(self.root / "workspace", "assess --profile firewalls --json")
        self.assertEqual(1, code)
        accepted = [item for target in json.loads(output)["targets"] for item in target["suppressed_findings"]]
        self.assertEqual(["FW-RULE-003"], [item["rule_id"] for item in accepted])

    def test_csharp(self) -> None:
        self.assertEqual(2, self.commands("csharp-secure"))
        self.assertEqual(3, self.commands("csharp-vulnerable"))
        _, output = _run(self.root / "csharp-vulnerable", "scan --root VulnerableOrders.Api --claims overstated-claims.json")
        self.assertIn("contradictions=1", output)


class EditLibraryTests(unittest.TestCase):
    def test_each_request_is_accepted_or_refused_as_its_name_says(self) -> None:
        self.assertGreater(len(_REQUESTS), 20)
        for path in _REQUESTS:
            with self.subTest(request=path.name):
                request = json.loads(path.read_text(encoding="utf-8"))
                folder = path.parent.parent
                names = ["multi-vdom.conf"] if "vdom" in request else ["config.xml", "config.conf"]
                config = next(folder / name for name in names if (folder / name).is_file())
                result = prepare_edit(str(config), request)
                self.assertEqual(path.name.startswith("refused-"), bool(result.problems), result.problems)

    def test_each_request_is_listed(self) -> None:
        text = (EXAMPLES / "firewall" / "README.md").read_text(encoding="utf-8")
        for path in _REQUESTS:
            self.assertIn("(%s)" % path.relative_to(EXAMPLES / "firewall").as_posix(), text)


class TemplateTests(unittest.TestCase):
    def test_commands_and_options_in_templates_exist(self) -> None:
        commands = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction)).choices
        templates = [p for p in (EXAMPLES / "ci").iterdir() if p.suffix in (".yml", ".sh")]
        templates.append(REPO_ROOT / "integrations" / "github-actions" / "secureflow.yml")
        for path in templates:
            text = re.sub(r"\\\n\s*", " ", path.read_text(encoding="utf-8"))
            found = re.findall(r"(?:run: |exec |- |^\s+)secureflow ([a-z-]+)([^\n|]*)", text, re.M)
            self.assertTrue(found, path.name)
            for name, rest in found:
                with self.subTest(template=path.name, command=name):
                    self.assertIn(name, commands)
                    known = {option for action in commands[name]._actions for option in action.option_strings}
                    self.assertEqual(set(), set(re.findall(r"(?<=\s)--[a-z-]+", rest)) - known)

    def test_every_example_folder_is_in_the_index(self) -> None:
        index = (EXAMPLES / "README.md").read_text(encoding="utf-8")
        for folder in EXAMPLES.iterdir():
            if folder.is_dir():
                self.assertIn("(%s/README.md)" % folder.name, index)
                self.assertIn(folder, _FOLDERS)


if __name__ == "__main__":
    unittest.main()
