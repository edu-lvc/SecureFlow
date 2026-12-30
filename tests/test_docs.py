"""Keeps the documentation in step with the code."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import unittest

from tests.support import REPO_ROOT

from secureflow_gate.cli import build_parser

PAGES = [REPO_ROOT / name for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md")] + sorted(
    path for path in (REPO_ROOT / "docs").rglob("*.md") if "samples" not in path.parts or path.name == "README.md"
) + sorted((REPO_ROOT / "integrations").rglob("*.md")) + sorted((REPO_ROOT / "examples").glob("**/README.md"))
_COMMAND = re.compile(r"^\s*(?:\$ )?(?:secureflow|python \S*secureflow-gate\.py) ([a-z][a-z-]+)([^\n#|>]*)", re.M)


def _anchor(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


class DocumentationTests(unittest.TestCase):
    def test_check_reference_is_generated_from_the_catalog(self) -> None:
        done = subprocess.run([sys.executable, str(REPO_ROOT / "tools" / "generate_docs.py"), "--check"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr)

    def test_documented_commands_and_options_exist(self) -> None:
        parser = build_parser()
        commands = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices
        seen = set()
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for block in re.findall(r"```(?:bash|powershell|sh)\n(.*?)```", text, re.S):
                for name, rest in _COMMAND.findall(re.sub(r"\\\n\s*", " ", block)):
                    with self.subTest(page=page.name, command=name):
                        self.assertIn(name, commands)
                        known = {option for action in commands[name]._actions for option in action.option_strings}
                        self.assertEqual(set(), set(re.findall(r"(?<=\s)--[a-z-]+", rest)) - known)
                        seen.add(name)
        self.assertEqual(set(), set(commands) - seen, "Commands without a documented example")

    def test_relative_links_resolve(self) -> None:
        for page in PAGES:
            text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
            for target in re.findall(r"\]\((?!https?://|mailto:)([^)\s]+)\)", text):
                path, _, fragment = target.partition("#")
                resolved = (page.parent / path).resolve() if path else page
                with self.subTest(page=page.name, link=target):
                    self.assertTrue(resolved.exists())
                    if fragment and resolved.suffix == ".md":
                        headings = re.findall(r"^#+ (.+)$", resolved.read_text(encoding="utf-8"), re.M)
                        self.assertIn(fragment, [_anchor(item) for item in headings])


if __name__ == "__main__":
    unittest.main()
