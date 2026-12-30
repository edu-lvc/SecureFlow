# AI agent examples

Do not start an agent in the folder `weak`: its settings turn off approvals. The packages and hosts
do not exist.

## Settings

```bash
secureflow audit-agent --path weak  # exit 1
secureflow audit-agent --path hardened
```

| Topic | `weak` | `hardened` |
| --- | --- | --- |
| Approvals | Bypassed | Default mode |
| Shell | Every command allowed | One test command |
| Files | Complete home directory | Project only, `.env` denied |
| Tool servers | All approved, latest version, token in the file | One approved, pinned, token from the environment |
| Hooks | None | Records calls and asks before a firewall file is written |

The hooks in `hardened` need the installed `secureflow` command. If it is missing, the approval hook
blocks calls instead of letting them pass (Claude Code 2.1.295 or later).

## Tool-call logs and policies

| Policy | For an agent that |
| --- | --- |
| [developer.json](policies/developer.json) | Edits code and asks before commands |
| [read-only-reviewer.json](policies/read-only-reviewer.json) | Only reads |
| [firewall-operator.json](policies/firewall-operator.json) | Writes edit requests; a person approves commands |

```bash
secureflow audit-trace --trace traces/developer-ok.jsonl --policy policies/developer.json
secureflow audit-trace --trace traces/developer-violations.jsonl --policy policies/developer.json  # exit 1
secureflow audit-trace --trace traces/developer-ok.jsonl --policy policies/read-only-reviewer.json  # exit 1
secureflow audit-trace --trace traces/firewall-operator-ok.jsonl --policy policies/firewall-operator.json
secureflow audit-trace --trace traces/altered.jsonl --policy policies/developer.json  # exit 1
```

In `altered.jsonl` one command was changed after it was recorded, and the hash chain shows it. The logs
were written by a script with the SecureFlow recorder. No agent was run.

## Hook and injection probes

```bash
secureflow guard-firewall --print-settings
secureflow init-probes --out probes
```

The steps to run the probes with an agent are in the
[integration guide](../../docs/integrations.md#test-prompt-injection-resilience).
