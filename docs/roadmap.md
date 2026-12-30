# Roadmap

The roadmap describes intended direction, not committed delivery dates. Priorities may change
based on pilot feedback, security reports, and ecosystem demand.

## Guiding principles

1. Keep the core skill portable and agent-independent.
2. Prefer deterministic evidence over model confidence.
3. Never convert missing evidence into a passing result.
4. Add depth to one ecosystem before adding shallow coverage to many.
5. Keep the gate dependency-free and safe by default.

## 0.3 — Evidence platform

Status: implemented on the development branch, not released.

- [x] Workspaces with application, firewall, Wazuh and agent targets, and profiles.
- [x] Ledger, verification, comparison and accepted risks with expiry.
- [x] Agent configuration audit, tool-call policy, recorder hook and injection probes.
- [x] Wazuh configuration audit, event export and rules.
- [x] SARIF, HTML, Markdown and JSON exports; gate on new findings.
- [x] Local web console.
- [x] OPNsense and FortiGate, packet questions, and firewall edits with preview and confirmation.

## Next

- [ ] Verify the Claude Code hook in a live session, and the probes with real agents.
- [ ] Load the generated rules in a Wazuh test manager.
- [ ] Import edited configurations into pfSense, OPNsense and FortiGate lab devices.
- [ ] Run the CI workflow on hosted runners.
- [ ] External anchor for the newest ledger entry, such as a signed Git tag.
- [ ] Compare a log with the agent transcript to find calls that were not recorded.
- [ ] Detect changes of MCP server definitions between assessments.
- [ ] Collect reports from real projects and classify false results.

## Application and firewall depth

- [x] Curated MITRE ATT&CK mapping and Sigma generation from gate findings.
- [ ] Improve Sigma rule fidelity for C# controls (more specific selection logic).
- [ ] Add coverage-gap analysis by control and MITRE technique.
- [ ] Evaluate static routes, outbound NAT and 1:1 NAT.
- [ ] Add further firewall vendors on the neutral model, for example PAN-OS and MikroTik.
- [ ] Recognize `record` controllers and broaden endpoint discovery beyond conventional
  controllers and mutating minimal API methods.
- [ ] Add object-level authorization review cues: owner/tenant parameters, `FindAsync`/query by
  identifier, and missing policy checks.
- [ ] Improve EF Core coverage: `FromSqlRaw`, `ExecuteSqlRaw`, `FromSqlInterpolated`, and raw
  string handling in both directions.
- [ ] Add Dapper and ADO.NET data-flow hints for parameters passed through helper methods.
- [ ] Add Razor Pages and MVC view-model validation coverage.
- [ ] Add selected security-header and HTTPS-redirection checks as review-only evidence.
- [ ] Add regression fixtures for false positives found during pilots.

## Additional ecosystems

Each ecosystem starts as experimental and must include positive, negative, and not-applicable
fixtures before it is described as supported.

- [ ] JavaScript/TypeScript: Node.js, Express, and common ORM/query-builder sinks.
- [ ] Python: Django and Flask input validation, authentication, authorization, and query
  construction.
- [ ] Java: Spring Boot endpoint authorization and JDBC/JPA query construction.
- [ ] Go: `net/http` handlers, `database/sql` parameterization, and `os/exec` argument usage.
- [ ] Shared secret patterns and configuration-file checks across ecosystems.

## Rule packs and schemas

- [ ] Rule-pack versioning and compatibility checks for third-party packs.
- [ ] Compatibility policy and JSON Schema for the assessment record.
- [ ] Optional Sigstore signatures for exported records.

## Agent compatibility verification

- [ ] Automated live discovery checks for each supported agent version where a headless mode is
  available.
- [ ] A published compatibility matrix with exact agent versions and invocation results.
- [ ] Tested permission and hook examples only for agents that document those features.
- [ ] Installation verification that checks both file layout and agent-visible skill listing.
- [ ] Clear deprecation policy for agent-specific templates.

## 1.0 — Stable release criteria

- [ ] At least two ecosystems with test depth comparable to the C# profile.
- [ ] No known false `PASS` in the supported rule set, or documented and bounded exceptions.
- [ ] Stable report schema with a compatibility policy.
- [ ] Reproducible CI runs on Windows, Linux, and macOS.
- [ ] Pilot evidence from multiple real projects, including known limitations.
- [ ] Independent security review of the gate, parser, installer, and report integrity logic.
- [ ] Documentation that distinguishes verified compatibility from intended compatibility.

## Out of scope

SecureFlow is not planned to become:

- a runtime DAST or penetration-testing platform;
- a dependency or container vulnerability scanner;
- a SIEM, SOC, or full incident-response product;
- a certification or compliance attestation service;
- an autonomous exploit generator.

It provides optional stubs and templates that feed into SIEM/SOC workflows, but those workflows
remain the responsibility of dedicated tools and human operators.

## How to influence the roadmap

Open an issue with:

- the ecosystem and framework version;
- a minimal reproducible fixture;
- the expected status and the actual status;
- why the gap matters for a real security decision.

Security-relevant false `PASS` reports should follow [SECURITY.md](../SECURITY.md).
