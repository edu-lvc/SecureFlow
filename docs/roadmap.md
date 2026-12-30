# Roadmap

The roadmap describes intended direction, not committed delivery dates. Priorities may change
based on pilot feedback, security reports, and ecosystem demand.

## Guiding principles

1. Keep the core skill portable and agent-independent.
2. Prefer deterministic evidence over model confidence.
3. Never convert missing evidence into a passing result.
4. Add depth to one ecosystem before adding shallow coverage to many.
5. Keep the gate dependency-free and safe by default.

## 1.0 — Evidence platform

Status: ready for release, not tagged.

- [x] Workspaces with application, firewall, Wazuh and agent targets, and profiles.
- [x] Ledger, verification, comparison and accepted risks with expiry.
- [x] Agent configuration audit, tool-call policy, recorder hook and injection probes.
- [x] Wazuh configuration audit, event export and rules.
- [x] SARIF, HTML, Markdown and JSON exports; gate on new findings.
- [x] Local web console.
- [x] pfSense, OPNsense and FortiGate, with VDOMs and IPv6: audit, questions and confirmed edits.
- [x] Approval hook for Claude Code.
- [x] Examples that the test suite runs.
- [x] Compatibility policy for commands and formats.

### Criteria that 1.0 does not meet

An earlier version of this page listed criteria for a stable release. Version 1.0 promises stable
**interfaces** and does not claim the following, which remain open:

- [ ] A second application ecosystem with the depth of the C# profile.
- [ ] Evidence from pilots in several real projects.
- [ ] An independent security review of the parsers, the installer and the integrity logic.
- [ ] Imports of edited configurations into lab devices.

## Next

- [ ] Import edited configurations into pfSense, OPNsense and FortiGate lab devices.
- [ ] Load the generated rules in a Wazuh test manager.
- [ ] Run the injection probes with real agents.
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
- [ ] JSON Schema for the assessment record and the firewall edit request.
- [ ] Optional Sigstore signatures for exported records.

## Agent compatibility verification

- [ ] Automated live discovery checks for each supported agent version where a headless mode is
  available.
- [ ] A published compatibility matrix with exact agent versions and invocation results.
- [ ] Tested permission and hook examples only for agents that document those features.
- [ ] Installation verification that checks both file layout and agent-visible skill listing.
- [ ] Clear deprecation policy for agent-specific templates.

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
