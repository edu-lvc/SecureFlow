# Engineering backlog

State on 2026-12-30. Verification levels: **tested** means automated tests with synthetic input;
**verified** means also run by hand as a user would, or in the real environment named.

## DONE

| Item | Level |
| --- | --- |
| Firewall audit and plan corrections | Tested |
| Neutral firewall model, OPNsense and FortiGate with VDOMs, IPv6, NAT and IPS sensors | Tested |
| Approval hook for Claude Code | Tested; denials verified in a live session |
| Examples, run by the test suite | Tested |
| Skill description and firewall recipes | Tried in live Claude Code sessions |
| Hosted CI on Windows and Ubuntu; type checking | Verified |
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
| Injection probes with a real agent | An isolated agent session |
| SARIF upload | A repository with code scanning |
| Release 1.0.0 | Tag and release by the owner |

## DEFERRED

| Item | Reason |
| --- | --- |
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
| Medium | FortiGate: links between VDOMs, central SNAT |
| Low | Accept `UNVERIFIED` items with a documented reason |
| Low | Fuzz tests for parsers; accessibility audit of the console |
