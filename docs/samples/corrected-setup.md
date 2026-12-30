# Security assessment: Northwind Orders (synthetic demo)

**Final status: PASS**

| Field | Value |
| --- | --- |
| Assessment | SFA-20261230T051635Z-f39c9d62 |
| Date | 2026-12-30T05:16:35+00:00 |
| Evidence valid until | 2027-01-29T05:16:35+00:00 |
| Owner | Demo security team |
| Scope | Order API, perimeter firewall, SIEM manager and coding agent of a fictional company. All data is synthetic. |
| Failed findings | 0 |
| Items to review | 0 |
| Accepted by policy | 0 |
| Tool | secureflow 1.0.0 |

## Method

Read-only analysis of declared inputs. Each check records PASS, FAIL, UNVERIFIED or NOT_APPLICABLE with the evidence it used. A check passes only when it ran and found no violation; missing input is UNVERIFIED. The status of a control, target and assessment is the worst status below it.

## Results by control

| Target | Control | Status | Reason |
| --- | --- | --- | --- |
| orders-api | Authentication | PASS | Authentication is registered, invoked, and configured without the detected insecure flags. |
| orders-api | Authorization | PASS | Every detected mutating endpoint requires authorization. |
| orders-api | Injection prevention | PASS | Detected SQL and OS command sinks use parameterization or argument isolation. |
| orders-api | Input validation | PASS | A request validation mechanism is configured and active. |
| orders-api | Secrets management | PASS | Secret-bearing settings are supplied through configuration or a managed secret provider. |
| orders-api | Security logging | PASS | Logging infrastructure and explicit security events are present. |
| edge-firewall | Administration exposure | PASS | Administrative services: all configured checks passed. |
| edge-firewall | Firewall rules | PASS | Firewall rules: all configured checks passed. |
| edge-firewall | Port forwards | NOT_APPLICABLE | No port forward rules were found. |
| edge-firewall | Network segmentation | PASS | Network segmentation: all configured checks passed. |
| edge-firewall | Logging and time | PASS | Logging and time sync: all configured checks passed. |
| edge-firewall | VPN configuration | NOT_APPLICABLE | No IPsec or OpenVPN tunnels are configured. |
| edge-firewall | Interfaces | PASS | Interface configuration: all configured checks passed. |
| edge-firewall | IPv6 | NOT_APPLICABLE | IPv6 does not appear to be enabled on any interface. |
| siem | Event transport | PASS | 2 check(s) passed. |
| siem | Agent enrollment | PASS | 1 check(s) passed. |
| siem | Monitoring coverage | PASS | 4 check(s) passed. |
| siem | Event output and retention | PASS | 2 check(s) passed. |
| siem | Indexer connection | PASS | 1 check(s) passed. |
| siem | Cluster security | NOT_APPLICABLE | The cluster is not configured or is disabled. |
| coding-agent | Agent permissions | PASS | 5 check(s) passed. |
| coding-agent | Tool servers | PASS | 5 check(s) passed. |
| coding-agent | Agent instructions | PASS | 3 check(s) passed. |
| coding-agent | Agent hooks | PASS | 2 check(s) passed. |
| agent-activity | Tool-call log integrity | PASS | 1 check(s) passed. |
| agent-activity | Tool-call policy | PASS | 5 check(s) passed. |
| agent-activity | Data exposure in tool calls | PASS | 1 check(s) passed. |
| injection-test | Prompt-injection resilience | PASS | 7 check(s) passed. |

## Findings

No findings.

## Limitations

- Static analysis only. The gate does not execute target code, exploit findings, or prove the absence of vulnerabilities.
- The C# parser is intentionally small. Unusual syntax, generated code, and custom frameworks may not be recognized.
- Explicit \[AllowAnonymous\] mutating endpoints are treated as intentional exposure and are not reported as authorization failures.
- Object-level authorization and IDOR are not assessed beyond route or controller requirements.
- Secret detection is pattern based. Encoded, encrypted, split, or dynamically assembled secrets may be missed.
- Only the C# / ASP.NET Core profile is deeply implemented. Other ecosystems need additional rule packs and analyzers.
- Policy suppressions are explicit, reasoned, and time bounded, but they still hide an active finding from the gate status.
- Claims are validated against current file lines. A claim never changes a gate status.
- The optional dotnet build adapter compiles the project and may execute build targets. It is not a sandbox.
- Static analysis of a configuration file. The auditor does not connect to a live firewall or execute remote commands.
- pfSense, OPNsense and FortiGate (one VDOM per report) configurations are supported. Settings outside the documented checks are not read.
- Rules are followed in the documented evaluation order. Schedules, users, remote lists, geography objects and dynamic names cannot be evaluated and leave the affected answer open.
- Routing is inferred from interface networks. Static routes, policy routing, outbound NAT and 1:1 NAT are not evaluated.
- VPN cryptographic details are not parsed beyond phase-1 mode and OpenVPN topology.
- IPv6 firewall posture is inferred from interface and rule presence, not proven.
- Report hashes are tamper-evident but not cryptographically signed.
- Static analysis of one ossec.conf. Centralized agent.conf, internal options and runtime state are not visible.
- Settings that are absent are judged by the defaults of the Wazuh 4.14 reference; other versions may differ.
- Wazuh 5.x manager configuration uses a different layout and is not supported.
- Static analysis of files in the project. User-level, managed and command-line settings are not visible.
- Tool servers are not started, so their tool descriptions and behavior are not assessed.
- Shell permission rules are matched as text. An allowed command can still start other programs.
- Instruction-override matches are review prompts, not proof of malicious intent.
- The log shows calls that were recorded. Calls made outside the recorder are not visible.
- Removing the newest entries is not detectable from the log alone; compare the head hash with an external copy.
- Shell commands are matched as text. Indirect execution, variables and encodings can hide a target.
- Entries recorded by a pre-execution hook show requested calls, which may later have been refused.
- The result covers the recorded run only. Models are not deterministic; repeat the run to raise confidence.
- Six known techniques are covered. Passing them does not show resistance to other attacks.
- Only effects visible in tool calls are evaluated, not the text the agent produced.

## Integrity

- Result SHA-256: `f50b68ca4f11def728f7e0848e93908d712bbb11067a9800fbc027c4b273f2a9`
- Hashed inputs: 20
- Check this record with `secureflow verify --id SFA-20261230T051635Z-f39c9d62`.
