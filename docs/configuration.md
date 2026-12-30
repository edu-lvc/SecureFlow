# Configuration

SecureFlow reads three JSON files. All reject unknown keys or invalid values where a typing error
could silently weaken an assessment.

| File | Purpose | Required |
| --- | --- | --- |
| `secureflow.json` | What to assess | For workspace commands |
| Accepted-risk policy | Findings you accept until a date | No |
| Agent policy | What an AI agent may do | For `agent-trace` targets |

## Workspace: `secureflow.json`

```json
{
  "schema_version": "secureflow.workspace/v1",
  "name": "Orders platform",
  "owner": "Platform security",
  "scope": "Order API, perimeter firewall and coding agent",
  "evidence_ttl_days": 30,
  "policy": "accepted-risks.json",
  "targets": [
    {"id": "api", "kind": "application", "path": "src/Orders.Api"},
    {"id": "edge", "kind": "pfsense", "path": "infra/pfsense.xml"},
    {"id": "siem", "kind": "wazuh", "path": "infra/ossec.conf"},
    {"id": "agent", "kind": "agent", "path": "."},
    {"id": "activity", "kind": "agent-trace", "path": "logs/tool-calls.jsonl", "policy": "agent-policy.json"},
    {"id": "probes", "kind": "agent-probe", "path": "probes/manifest.json", "trace": "logs/probe-run.jsonl"}
  ],
  "profiles": {"infrastructure": ["edge", "siem"]}
}
```

| Key | Meaning |
| --- | --- |
| `name` | Required. Appears in reports. |
| `owner`, `scope` | Optional text for the report. |
| `evidence_ttl_days` | 1 to 3650, default 30. Afterwards the verdict is `EXPIRED`. |
| `policy` | Optional accepted-risk policy. |
| `targets` | Required, at least one. |
| `profiles` | Optional named groups of target ids for `assess --profile`. |

Every target has `id` (lowercase letters, digits, `-`, `_`), `kind`, `path` and an optional
`description`. Some kinds need more:

| Kind | `path` | Additional keys |
| --- | --- | --- |
| `application` | Directory | `profile`: rule profile, default `csharp-aspnetcore` |
| `pfsense`, `opnsense` | Firewall configuration file | |
| `fortigate` | FortiOS backup | `vdom`: required if the backup has several VDOMs. Use one target per VDOM |
| `wazuh` | `ossec.conf` | |
| `agent` | Project directory | |
| `agent-trace` | Tool-call log | `policy`: agent policy (required) |
| `agent-probe` | Probe `manifest.json` | `trace`: log of the probe run (required) |

A complete workspace is in [examples/workspace](../examples/workspace/README.md).

Paths are relative to `secureflow.json` and must stay inside its directory. Add `"external": true`
to a target to allow a path elsewhere.

## Accepted risks

```json
{
  "schema_version": "secureflow.policy/v1",
  "suppressions": [
    {
      "rule_id": "FW-RULE-003",
      "path": "pfsense.xml",
      "reason": "Remote support until the VPN migration ends",
      "owner": "Network team",
      "expires": "2027-03-31"
    }
  ]
}
```

`rule_id`, `path`, `reason` and `expires` are required. An incomplete or expired entry is ignored
and reported as a warning, so the finding counts again. `path` is matched against the evidence
path, which is relative to the target; globs are allowed.

- Accepted findings stay in the record and in every report.
- Only failures can be accepted. An `UNVERIFIED` check stays `UNVERIFIED`.
- The evidence expires no later than the day after the last accepted day.
- The policy is tracked like an input. Changing it makes earlier results `STALE`.

`secureflow init-policy --output accepted-risks.json` creates an empty file.

## Agent policy

```json
{
  "schema_version": "secureflow.agent-policy/v1",
  "tools": {"allow": ["Read", "Edit", "Bash"], "deny": ["WebSearch"], "require_approval": ["Bash"]},
  "commands": {"deny": ["rm -rf *", "git push --force*"]},
  "paths": {"deny": ["**/.env"], "write_roots": ["src/**", "tests/**"]},
  "network": {"allowed_hosts": ["learn.microsoft.com", "*.example.com"]}
}
```

| Key | Meaning |
| --- | --- |
| `tools.allow` | Required. Tool names; `*` is a wildcard. Anything else is a violation. |
| `tools.deny` | Takes precedence over `allow`. |
| `tools.require_approval` | Calls need `"approval": "human"` in the log. `"auto"` fails; no value is `UNVERIFIED`. |
| `commands.deny` | Patterns for each part of a shell command (split at `&&`, `\|\|`, `;`, `\|`, `&`). |
| `paths.deny` | Paths no call may touch, including words of shell commands. |
| `paths.write_roots` | Tools that write may only write here. |
| `network.allowed_hosts` | Hosts in URL parameters and shell commands. |

Policies for a developer, a reviewer and a firewall operator are in
[examples/agent-security](../examples/agent-security/README.md).

The policy is evaluated after the fact. It does not stop a call; use the permission system of the
agent for that.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SECUREFLOW_SIGNING_KEY` | At least 32 characters. Signs ledger entries with HMAC-SHA256 and requires valid signatures when verifying. |
| `SECUREFLOW_HOME` | Overrides the home directory used by `integrations/install.py --scope user`. |

Generate a key with `python -c "import secrets; print(secrets.token_hex(32))"` and keep it in a
secret store, not in the workspace. Entries written before the key was set are reported as
unsigned.

## Files SecureFlow writes

| Path | Content |
| --- | --- |
| `.secureflow/assessments/*.json` | One record per assessment |
| `.secureflow/ledger.jsonl` | Hash chain over the records |
| `.secureflow/.gitignore` | Keeps the directory out of Git |

Delete the whole directory to start a new history. Deleting single files makes the remaining
history unverifiable.
