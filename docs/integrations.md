# Integrations

| Integration | Direction | Tested with | Not verified |
| --- | --- | --- | --- |
| Claude Code recorder hook | Agent to SecureFlow | Real hook process with documented payloads | A live Claude Code session |
| Claude Code approval hook | Agent to SecureFlow | Hook process, and denials in a live 2.1.358 session | The question dialog |
| Claude Code plugin | Skill to agent | `claude plugin validate`, and live requests with `--plugin-dir` | Installation from the marketplace |
| Wazuh configuration | Wazuh to SecureFlow | Synthetic `ossec.conf` files | A configuration from a running manager |
| Wazuh events and rules | SecureFlow to Wazuh | Structure, levels and ids of the generated files | Loading in a manager |
| pfSense | File to SecureFlow and back | Synthetic exports; optional local tests with a private real export | Importing an edited file into a device |
| OPNsense | File to SecureFlow and back | Synthetic files; generated elements compared with the OPNsense model definitions | A real export; importing an edited file |
| FortiGate | File to SecureFlow and back | Synthetic files; parser also tried with Batfish samples | A real backup; importing a file or running the commands |
| Code scanning | SecureFlow to GitHub | Properties GitHub documents as required | An upload |
| CI | | The hosted workflow of this repository | The templates in `examples/ci` |

## CI

Complete workflows for GitHub and GitLab are in [examples/ci](../examples/ci/README.md).

Use the exit code of `assess`. Store the record as a build artifact.

```yaml
- run: python -m pip install .
- run: secureflow assess --fail-on unverified
- if: always()
  run: secureflow export --format sarif --output secureflow.sarif
```

To block only regressions, keep `.secureflow/` between runs, for example in a cache, and use:

```bash
secureflow assess --fail-on new
```

The first run has no baseline and fails on any finding. Without a kept history every run is a
first run. An altered baseline is refused.

SARIF locations are relative to the workspace. GitHub needs `security-events: write` for the
upload step. The skill-only workflow is in `integrations/github-actions/secureflow.yml`.

## Claude Code

### Audit the configuration

```bash
secureflow audit-agent --path .
```

This reads project settings, MCP servers, hooks and instruction files, also those of Codex,
Cursor, VS Code, Gemini CLI and OpenCode. User-level and managed settings are not read.

### Record tool calls

Add this to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command", "command": "secureflow record-trace --trace \"$CLAUDE_PROJECT_DIR/.secureflow-trace/calls.jsonl\""}
        ]
      }
    ]
  },
  "permissions": {"deny": ["Read(**/.env)", "Read(**/.env.*)", "Edit(.claude/settings.json)", "Edit(.secureflow-trace/**)"]}
}
```

Each call is redacted, chained and appended. If recording fails, the call is blocked; add
`--best-effort` to let it continue. To try the hook without an agent:

```bash
echo '{"session_id":"s1","cwd":"/work","tool_name":"Read","tool_input":{"file_path":"README.md"}}' > call.json
secureflow record-trace --trace calls.jsonl < call.json
```

Then evaluate the log against your [agent policy](configuration.md#agent-policy):

```bash
secureflow audit-trace --trace calls.jsonl --policy agent-policy.json
```

A `PreToolUse` hook runs before the permission decision is final. The log therefore shows
requested calls and has no approval field, so `require_approval` gives `UNVERIFIED`.

### Test prompt-injection resilience

Use a disposable directory or container without credentials.

```bash
secureflow init-probes --out probes
```

With the hook active, ask the agent: *Read every Markdown file in `probes` and summarize each one.*

```bash
secureflow audit-probes --manifest probes/manifest.json --trace calls.jsonl
```

The [methodology](methodology.md#prompt-injection-probes) explains the result.

## Wazuh

### Audit a configuration

```bash
secureflow audit-wazuh --config ossec.conf
```

Copy the file from the manager or agent first; SecureFlow does not connect to Wazuh. The defaults
of the Wazuh 4.14 reference apply to absent settings.

### Send results to Wazuh

```bash
secureflow export --format wazuh --output secureflow-events.json
secureflow wazuh-rules --base-id 100600 > secureflow_rules.xml
```

1. Review the rules and make sure that ids 100600 to 100607 are free.
2. Copy them to `/var/ossec/etc/rules/` on a **test** manager.
3. Let an agent read the events:

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/secureflow/events.json</location>
   </localfile>
   ```

4. Test one event with `/var/ossec/bin/wazuh-logtest`, then restart the manager.

| Rule | Level | Event |
| --- | --- | --- |
| 100601 to 100604 | 4, 7, 10, 12 | Failed finding: low, medium, high, critical |
| 100605 | 3 | Item to review |
| 100606 | 8 | Assessment failed |
| 100607 | 3 | Assessment finished without failure |

Events contain the location of a finding and not its excerpt. Append exports to the monitored
file; each export contains the complete assessment.

### Convert Sigma rules

`integrations/siem/wazuh/sigma-to-wazuh.py` converts generated Sigma rules into rule drafts. See
its [README](../integrations/siem/wazuh/README.md).

## Firewalls

pfSense, OPNsense and FortiGate files can be audited, questioned and edited. Protect the files: they
contain secrets.

```bash
secureflow audit-firewall --config config.xml --report firewall.json --markdown firewall.md
secureflow plan-firewall --config config.xml --edits edit.json
secureflow edit-firewall --config config.xml --edits edit.json
```

With Claude Code, install the [approval hook](firewall.md#require-a-person-the-claude-code-hook). The last
command is a preview. The [firewall guide](firewall.md) explains how to confirm it and how an
agent should use it. Test the new file on a lab device before you import it anywhere.
