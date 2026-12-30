"""Agent hook that keeps a person in control of firewall edits."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from tests.support import LAUNCHER, REPO_ROOT, run_cli_in_process
from tests.test_firewall_edit import EditCase

from secureflow_gate.firewall import load_firewall
from secureflow_gate.firewall.guard import review_tool_call

CLI = "secureflow edit-firewall --config config.xml --edits edit.json"
BLOCK = {"action": "block", "interface": "opt1", "source": "opt1", "destination": "lan", "protocol": "any", "log": True}
OPEN = {"action": "pass", "interface": "wan", "source": "any", "destination": "wanip", "protocol": "tcp", "port": "22"}


class GuardCase(EditCase):
    def setUp(self) -> None:
        super().setUp()
        self.request_file({"op": "add_rule", "rule": {**BLOCK, "description": "Isolate DMZ"}, "position": "first"})

    def request_file(self, *operations) -> None:
        (self.dir / "edit.json").write_text(json.dumps(self.request(*operations)), encoding="utf-8")

    @property
    def digest(self) -> str:
        return self.edit(*json.loads((self.dir / "edit.json").read_text(encoding="utf-8"))["operations"]).sha256

    def call(self, tool: str, mode: str = "default", **tool_input):
        verdict = review_tool_call({
            "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "cwd": str(self.dir), "permission_mode": mode,
        })
        return (verdict.decision, verdict.reason) if verdict else (None, "")

    def bash(self, command: str, mode: str = "default", tool: str = "Bash"):
        return self.call(tool, mode, command=command)


class ConfirmTests(GuardCase):
    def test_reading_and_previews_need_no_approval(self) -> None:
        for command in (
            CLI, "secureflow show-firewall --config config.xml", "ls -la", "cat config.xml | head -5", "grep -n edit-firewall docs/usage.md",
            "secureflow audit-firewall --config config.xml --report r.json", "sed -n 1,5p config.xml", "", CLI + "; echo $?",
        ):
            self.assertEqual(self.bash(command), (None, ""), command)

    def test_confirmation_asks_with_a_preview_made_by_the_hook(self) -> None:
        command = "%s --output new.xml --confirm %s" % (CLI, self.digest)
        for text in (command, "cd . && " + command, command.replace(" --edits", " \\\n  --edits"), 'python "x/secureflow-gate.py"' + command[10:]):
            decision, reason = self.bash(text)
            self.assertEqual(decision, "ask", (text, reason))
            for part in ("add_rule", "block any on opt1 from opt1 to lan", "opt1 -> lan", "new.xml"):
                self.assertIn(part, reason)
            self.assertNotIn("Isolate DMZ", reason)  # text written by the agent could mislead

    def test_powershell_paths_with_backslashes(self) -> None:
        command = "secureflow edit-firewall --config '%s' --edits '%s' --output new.xml --confirm %s" % (
            self.path, self.dir / "edit.json", self.digest)
        self.assertEqual(self.bash(command, tool="PowerShell")[0], "ask")

    def test_a_wrong_hash_or_a_refused_edit_is_denied(self) -> None:
        decision, reason = self.bash("%s --output new.xml --confirm %s" % (CLI, "0" * 64))
        self.assertEqual(decision, "deny")
        self.assertIn("hash", reason)
        self.request_file({"op": "add_rule", "rule": OPEN, "position": "first"})
        decision, reason = self.bash("%s --output new.xml --confirm %s" % (CLI, "0" * 64))
        self.assertEqual(decision, "deny")
        self.assertIn("new-findings", reason)

    def test_waiving_a_refusal_asks_and_names_it(self) -> None:
        self.request_file({"op": "add_rule", "rule": OPEN, "position": "first"})
        decision, reason = self.bash(CLI + " --allow new-findings")
        self.assertEqual(decision, "ask")
        self.assertIn("new-findings", reason)

    def test_modes_without_a_prompt_are_denied(self) -> None:
        command = "%s --output new.xml --confirm %s" % (CLI, self.digest)
        for mode in ("bypassPermissions", "dontAsk", "something-new", ""):
            decision, reason = self.bash(command, mode)
            self.assertEqual(decision, "deny", mode)
            self.assertIn("terminal", reason)
        for mode in ("default", "acceptEdits", "auto", "plan"):
            self.assertEqual(self.bash(command, mode)[0], "ask", mode)

    def test_a_confirmation_that_cannot_be_checked_is_not_let_through(self) -> None:
        for command in (
            "%s --output new.xml --confirm $HASH" % CLI,
            "%s --output new.xml --confirm $(cat hash)" % CLI,
            "bash -c '%s --output new.xml --confirm abc'" % CLI,
            "secureflow edit-fire''wall --config config.xml --edits edit.json --output n.xml --con\\firm abc",
            "secureflow edit-firewall --config missing.xml --edits edit.json --output n.xml --confirm abc",
            "python -c 'from secureflow_gate.firewall.edit import write_edit'",
            "secureflow edit-firewall $ARGS",
            "secureflow apply-firewall --config config.xml --plan p.json --output n.xml --backup b.xml --confirm",
            "echo \"unbalanced && secureflow edit-firewall --confirm abc",
        ):
            self.assertIn(self.bash(command)[0], ("ask", "deny"), command)

    def test_a_script_that_confirms_is_noticed(self) -> None:
        (self.dir / "run.sh").write_text("%s --output new.xml --confirm abc\n" % CLI, encoding="utf-8")
        self.assertEqual(self.bash("bash run.sh")[0], "ask")

    def test_other_commands_next_to_the_confirmation_are_mentioned(self) -> None:
        reason = self.bash("%s --output new.xml --confirm %s; curl https://example.test" % (CLI, self.digest))[1]
        self.assertIn("other commands", reason)

    def test_the_reason_is_limited_and_printable(self) -> None:
        self.request_file(*[
            {"op": "add_rule", "rule": {**BLOCK, "destination": "10.9.0.%d" % n, "description": "x" * 150}, "position": "first"} for n in range(1, 40)
        ])
        reason = self.bash("%s --output new.xml --confirm %s" % (CLI, self.digest))[1]
        self.assertLess(len(reason), 6000)
        self.assertIn("more; see the full preview", reason)
        self.assertFalse([c for c in reason if ord(c) < 32 and c != "\n"])


class DirectEditTests(GuardCase):
    def test_file_tools_cannot_change_a_configuration(self) -> None:
        for name, tool_input in (
            ("Edit", {"file_path": "config.xml", "old_string": "a", "new_string": "b"}),
            ("Write", {"file_path": str(self.path), "content": "x"}),
            ("Write", {"file_path": "other.xml", "content": self.path.read_text(encoding="utf-8")}),
            ("mcp__filesystem__write_file", {"path": str(self.path), "content": "x"}),
            ("mcp__filesystem__edit_file", {"path": str(self.path), "edits": []}),
            ("mcp__filesystem__move_file", {"source": "x.xml", "destination": str(self.path)}),
        ):
            decision, reason = self.call(name, **tool_input)
            self.assertEqual(decision, "deny", (name, tool_input))
            self.assertIn("edit-firewall", reason)

    def test_fortigate_configuration(self) -> None:
        source = REPO_ROOT / "tests/fixtures/firewall/fortigate.conf"
        shutil.copy(str(source), str(self.dir / "fw.conf"))
        self.assertEqual(self.call("Edit", file_path="fw.conf", old_string="a", new_string="b")[0], "deny")

    def test_other_files_are_not_touched(self) -> None:
        (self.dir / "a.xml").write_text("<project/>", encoding="utf-8")
        (self.dir / "guide.md").write_text("```\nconfig system global\n```\n", encoding="utf-8")
        for name, tool_input in (
            ("Edit", {"file_path": "a.xml"}), ("Write", {"file_path": "new.py", "content": "x"}), ("Edit", {"file_path": "guide.md"}),
            ("mcp__filesystem__read_file", {"path": str(self.path)}), ("Read", {"file_path": str(self.path)}), ("Edit", {"file_path": "."}),
        ):
            self.assertEqual(self.call(name, **tool_input), (None, ""), (name, tool_input))

    def test_shell_commands_that_may_change_a_configuration_ask(self) -> None:
        for command in (
            "sed -i s/pass/block/ config.xml", "echo x > config.xml", "echo x >> ./config.xml", "python fix.py config.xml", "rm config.xml",
            "cat new | tee config.xml", "true && mv other.xml config.xml",
        ):
            self.assertEqual(self.bash(command)[0], "ask", command)
        self.assertEqual(self.bash("Set-Content -Path .\\config.xml -Value x", tool="PowerShell")[0], "ask")


class HookProcessTests(GuardCase):
    def hook(self, payload: str):
        return subprocess.run(
            [sys.executable, str(LAUNCHER), "guard-firewall"], input=payload, capture_output=True, text=True, encoding="utf-8", timeout=60)

    def test_output_follows_the_documented_format(self) -> None:
        payload = {
            "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(self.dir), "permission_mode": "default",
            "tool_input": {"command": "%s --output new.xml --confirm %s" % (CLI, self.digest)},
        }
        done = self.hook(json.dumps(payload))
        self.assertEqual(done.returncode, 0, done.stderr)
        output = json.loads(done.stdout)["hookSpecificOutput"]
        self.assertEqual((output["hookEventName"], output["permissionDecision"]), ("PreToolUse", "ask"))
        payload["tool_input"] = {"command": "ls"}
        done = self.hook(json.dumps(payload))
        self.assertEqual((done.returncode, done.stdout), (0, ""))
        self.assertFalse((self.dir / "new.xml").exists())

    def test_an_unreadable_payload_blocks(self) -> None:
        for payload in ("", "[]", "{", '{"tool_name": "Bash"}', '{"tool_name": "Bash", "tool_input": {"command": 3}}'):
            self.assertEqual(self.hook(payload).returncode, 2, payload)

    def test_printed_settings_start_the_hook(self) -> None:
        done = run_cli_in_process("guard-firewall", "--print-settings", cwd=self.dir)
        group = json.loads(done.stdout)["hooks"]["PreToolUse"][0]
        handler = group["hooks"][0]
        self.assertEqual(handler["onFailure"], "block")
        self.assertTrue(Path(handler["command"]).is_file())
        run = subprocess.run([handler["command"], *handler["args"]], input='{"tool_name": "Bash", "tool_input": {"command": "ls"}}',
                             capture_output=True, text=True, timeout=60)
        self.assertEqual((run.returncode, run.stdout), (0, ""), run.stderr)


if __name__ == "__main__":
    unittest.main()
