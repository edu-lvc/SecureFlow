# Assessment with evidence

Use this reference when the task covers more than application source, or when a result must be
verifiable later. Replace `secureflow` with the path to `scripts/secureflow-gate.py` when the
package is not installed.

## Commands

| Goal | Command |
| --- | --- |
| Propose targets | `secureflow init` |
| Evaluate and store | `secureflow assess` |
| Block only regressions | `secureflow assess --fail-on new` |
| Check a stored result | `secureflow verify` |
| Show changes | `secureflow compare` |
| Write a report | `secureflow export --format markdown --output report.md` |
| Audit agent settings | `secureflow audit-agent --path .` |
| Audit a Wazuh configuration | `secureflow audit-wazuh --config ossec.conf` |
| Evaluate recorded tool calls | `secureflow audit-trace --trace calls.jsonl --policy agent-policy.json` |
| Explain a check | `secureflow checks --id AGT-PERM-001` |

## Rules for the agent

1. Confirm the scope with the user. Assess only files the user is authorized to inspect.
2. Report a stored result only after `verify` returns `TRUSTED`. `STALE` and `EXPIRED` results need a
   new assessment. Report `TAMPERED` to the user and do not repair the ledger.
3. Do not edit `.secureflow/`, a tool-call log, or the hook that writes it.
4. Do not add an accepted risk on your own. Propose it with reason and end date.
5. Do not run injection probes on yourself outside a disposable environment the user prepared.
6. State the limitations listed in the record together with the result.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `TRUSTED` | Unaltered, inputs unchanged, within its lifetime |
| `STALE` | An input or the accepted-risk policy changed |
| `EXPIRED` | The lifetime or an accepted risk ended |
| `TAMPERED` | The record or ledger does not match what was written |
