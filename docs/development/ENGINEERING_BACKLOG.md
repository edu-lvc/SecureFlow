# Engineering backlog

State on 2026-12-29. Verification levels: **tested** means automated tests with synthetic input;
**verified** means also run by hand as a user would, or in the real environment named.

## DONE

| Item | Level |
| --- | --- |
| Firewall audit and plan corrections | Tested |
| Neutral firewall model, OPNsense and FortiGate | Tested |
| Firewall questions and edits with confirmation | Tested, verified with the installed wheel |
| Workspaces, profiles, runner | Tested, verified with the installed wheel |
| Ledger, verification, comparison, accepted risks | Tested, verified with the installed wheel |
| Exports: HTML, Markdown, SARIF, JSON, Wazuh events | Tested; generated for the samples |
| Agent configuration audit | Tested |
| Tool-call recorder and policy audit | Tested, including the real hook process |
| Injection probes | Tested with a scripted agent |
| Wazuh configuration audit and rules | Tested |
| Local console | Tested, verified in Chromium |
| Demo, package, documentation | Tested, verified with the installed wheel |
| Python 3.9 and 3.12 on Windows | Verified |

## IN_PROGRESS

None.

## BLOCKED

| Item | Needs |
| --- | --- |
| Load rules and events in Wazuh | A test manager |
| Import edited pfSense, OPNsense and FortiGate files | Lab devices |
| Live hook and probe run | An isolated agent session and its account |
| Hosted CI run, SARIF upload | A push, which needs the owner's decision |
| Release 0.3.0 | Review and approval by the owner |

## DEFERRED

| Item | Reason |
| --- | --- |
| Type checking in CI | mypy reports 45 items, mostly missing narrowing after validation |
| Pin CI actions to commit hashes | Needs a decision on how to update them |
| PAN-OS, Cisco, MikroTik and other firewall vendors | Depth before breadth |
| Other application ecosystems | Same |
| Remote or multi-user console | Outside the local security model |

## NOT_STARTED

| Priority | Item |
| --- | --- |
| High | External anchor for the newest ledger entry |
| High | Compare a tool-call log with the agent transcript to find gaps |
| Medium | Detect changed MCP server definitions between assessments |
| Medium | JSON Schema for the assessment record |
| Medium | Evaluate static routes, outbound NAT and 1:1 NAT |
| Medium | FortiGate files with several VDOMs; IPv6 policy edits |
| Low | Accept `UNVERIFIED` items with a documented reason |
| Low | Fuzz tests for parsers; accessibility audit of the console |
