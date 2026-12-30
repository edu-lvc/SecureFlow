# Known limitations

Version 1.0 has stable interfaces; it was not reviewed independently and has no published pilots. It is designed to make security work visible and repeatable,
not to certify an application as secure. This page lists the boundaries that matter when you
interpret a result.

## Verification status of integrations

Tested with files and simulations only: Wazuh configuration, events and rules; injection probes, whose
demo agent is a script; the recorder hook; edited pfSense, OPNsense and FortiGate files. None of these has
been verified against a live system. The denials of the approval hook were verified in Claude Code; its
question dialog was not.

## Assessment and evidence

- The ledger does not detect that its newest entries were removed. Keep the entry hash elsewhere.
- Without `SECUREFLOW_SIGNING_KEY`, someone with write access can recompute the complete history.
- Times come from the local clock.
- Evidence is not marked `STALE` when a newer SecureFlow version would judge differently. The record
  names the version that was used.
- At most 100 findings per check are listed. The total is in the check detail.
- Accepting an `UNVERIFIED` item does not change the status of its check.

## AI agent checks

- Only files in the project are read. User-level, managed and command-line settings can be weaker or
  stricter.
- MCP servers are not started, so their tool descriptions and behavior are not assessed.
- Shell commands are matched as text. Variables, encodings, scripts and aliases can hide a target.
- The tool-call log contains what the hook recorded. An agent that ignores or edits its hooks is not
  covered.
- Six injection techniques are probed. A pass describes one run and not general resistance.
- Phrases that look like instruction overrides are hints for review.

## Wazuh checks

- One `ossec.conf` per target. `agent.conf`, `internal_options.conf` and runtime state are not read.
- Absent settings are judged by the defaults of the 4.14 reference. Wazuh 5 is not supported.

## Scope of verification

- **Six baseline controls.** The `csharp-aspnetcore` profile verifies input validation,
  authentication, authorization, secrets management, injection prevention, and security logging.
  It does not verify cryptography, session management beyond selected cookie/JWT flags, CSRF,
  SSRF, deserialization, file upload, rate limiting, transport security, business logic, or
  cloud configuration.
- **C# and ASP.NET Core only.** `csharp-aspnetcore` is the only deeply validated
  application-security profile. Firewall support covers pfSense, OPNsense and FortiGate. PAN-OS,
  Cisco ASA, MikroTik and others are not implemented.
- **Static analysis by default.** The gate reads files. It does not run the application, exercise
  endpoints, inspect a database, test runtime policy behavior, or connect to live firewalls. A
  static `PASS` can miss vulnerabilities that only appear at runtime.
- **Security logging is limited to code evidence.** The analyzer distinguishes logging
  infrastructure from explicit security-relevant log events, but it cannot prove that events are
  actually written, shipped, or retained.
- **Sigma rules are experimental stubs.** Generated rules contain curated MITRE mappings and
  telemetry sources, but their detection logic is a starting point for review, not a production
  deployment.
- **Not a vulnerability scanner.** Dependency CVEs, container images, secrets in Git history,
  infrastructure as code, penetration testing, and active firewall assessment are out of scope.
- **Not a replacement for human review.** High-risk systems still need threat modeling, design
  review, penetration testing, and an accountable security owner.

## Parser and analyzer limits

The C# parser is a masked structural parser, not Roslyn or a full syntax tree. It deliberately
favors predictable behavior over complete language coverage.

Known gaps include:

- Controllers declared as `record` types are not recognized.
- Custom routing frameworks, endpoint filters, dynamic policy providers, generated controllers,
  source generators, and runtime middleware ordering are not modeled.
- `[AllowAnonymous]` mutating endpoints are excluded from the authorization finding and reported
  as a review item. The gate does not decide whether anonymity is appropriate for that endpoint.
- GET-only APIs are reported `UNVERIFIED` for authorization because object-level and
  resource-level authorization cannot be established from route attributes alone.
- Protected endpoints are reported `PASS` for route-level authorization, with an explicit note
  that object-level authorization was not assessed. An endpoint can be protected at the route
  and still leak another user's object through an insecure direct object reference.
- The input-validation analyzer recognizes common mechanisms and attributes, but it can be
  satisfied by a mechanism that is present yet not applied to every endpoint. Manual validation
  combined with global suppression is `UNVERIFIED`, not `PASS`.
- Authentication analysis checks registration, `UseAuthentication`, cookie flags, and selected
  JWT flags. It does not prove that a scheme is correctly configured, that tokens are validated
  against the right issuer and audience, or that account recovery and MFA are safe.
- Secrets detection is pattern-based. It can miss custom credential formats and can flag
  documentation, fixtures, or generated samples. Placeholder allowlists reduce noise but do not
  eliminate false positives.
- Injection analysis recognizes common SQL and process-execution sinks. It does not perform
  data-flow analysis across methods, does not understand every ORM, and may classify an
  unresolved expression as `UNVERIFIED` rather than proving it safe or unsafe.
- Suppressing a finding removes it from the active set and marks the related check `PASS` only
  when every rule ID for that check is suppressed. This is an audited policy decision, not
  evidence that the underlying code is safe.

## Evidence and reporting limits

- A `PASS` means the configured static checks found positive evidence for the detected surface.
  It is not proof of security, correctness, or compliance.
- `UNVERIFIED` is the correct result when evidence is missing or ambiguous. Do not rewrite it as
  `PASS` in a summary.
- The report hash is tamper-evident, not a digital signature. Someone who can rewrite the report
  can recompute the hash. Use artifact signing or protected CI storage when authenticity matters.
- `verify-report` detects changed, missing, and added files under the recorded scan root. It does
  not detect a replaced file with an identical hash (a collision is computationally impractical
  but the guarantee is integrity, not authenticity), and it does not protect the report after
  verification.
- The Markdown report is a rendering of the JSON. The JSON report is the source of truth.
- File inventory skips symlinks, non-regular files, binary files, files larger than 2 MiB,
  common build/dependency/VCS directories, and installed agent-skill directories (such as
  `.opencode`, `.claude`, `.agents`, `.cursor`, and `.github/skills`) to avoid self-scanning.
  Findings in skipped files are not evaluated and the report records skip reasons, but readers
  must check the skipped list.

## Policy and claims limits

- Claims are untrusted annotations. A claim cannot raise a control status, and a `PASS` claim
  against a `FAIL` gate is recorded as an overstated contradiction.
- A claim can still be misleading if its evidence line exists but does not actually implement the
  control. The gate checks location and snippet integrity, not semantic sufficiency.
- Policy suppressions require a reason and an expiry, and suppressed findings remain in the
  report. An expired or malformed suppression is ignored with a warning.
- A policy can hide a real finding from the active set for its lifetime. Use short expiries and
  review the suppressed-findings section.

## Firewall limits

- The OPNsense and FortiGate adapters are tested with synthetic files only. No edited file of any
  vendor has been imported into a device.
- The analyzer uses the file only. It does not connect to the device or check that the running
  configuration matches.
- Rule order, aliases, interface groups and floating rules are evaluated. Schedules, users, remote
  lists, country objects, static routes, outbound NAT and 1:1 NAT are not.
- FortiGate: each VDOM is evaluated alone, without links between VDOMs. Central SNAT, `firewall policy6`
  edits and policy-based NGFW mode are not supported. The syntax of files with several VDOMs was taken from
  the known backup format and not checked with a real backup.
- A network that is not named DMZ or guest and reaches the LAN is reported for review, because its purpose
  is not in the file.
- A rule hidden by several earlier rules together, but by none of them alone, is not reported.
- The edit checks compare selected flows, not every possible packet. Use `expect` for the flows that
  matter to you.
- `--confirm` proves which result was approved, not who approved it. The `guard-firewall` hook asks a
  person, for Claude Code only, and does not stop a program that hides what it does.
- NAT and port-forward analysis looks for common risky patterns; it cannot prove that a forwarded
  service is exploitable.

## Detection Engineering limits

- MITRE ATT&CK mappings are curated per rule. Findings without a mapping do not generate Sigma
  rules.
- Generated Sigma rules contain placeholder detection logic derived from the finding. They must be
  reviewed, tuned, and tested against real telemetry before deployment.
- The Sigma adapter for Wazuh writes drafts. It ignores the Sigma condition except as a comment and
  has not been loaded in a manager.

## Execution and safety limits

- The default scan never executes target code.
- `--build` runs `dotnet build` and is not a sandbox. It can execute MSBuild targets, analyzers,
  and package build scripts from the target repository. Do not enable it on untrusted code.
- The gate does not make network requests, but a build invoked with `--build` may restore
  packages from the network depending on the project and local NuGet cache.
- The optional examples use `Microsoft.Data.Sqlite` and are reference code, not production
  templates. They lack production identity, migrations, rate limiting, observability, and
  deployment hardening.

## Agent compatibility limits

- The installation paths follow each vendor's published Agent Skills documentation. The installer
  and resulting file layout are covered by automated tests.
- **Live discovery and invocation inside OpenCode, OpenAI Codex, Cursor, and GitHub Copilot were not
  tried.** In Claude Code 2.1.358 the skill was loaded for one of two plain requests; the description was
  then corrected and three of three requests loaded it. That is a small sample with one model. Agent versions change; verify that the skill is
  listed by your installed version before relying on implicit invocation or permissions.
- Agent-specific templates are optional and may need adjustment for your installed version.
- The core skill assumes file read/write and command execution. An agent that cannot execute the
  gate cannot produce gate evidence; the resulting control status is `UNVERIFIED`, not `PASS`.

## Platform limits

- The hosted CI workflow runs on Windows and Ubuntu with Python 3.9 and 3.12, and on macOS with
  Python 3.12.
- Symlink installation depends on operating-system privileges and developer mode. Use `--copy`
  when symlinks are unavailable.
- Paths are normalized to forward slashes in reports. Case sensitivity follows the host
  filesystem.
- The parser targets modern ASP.NET Core patterns. Older `Startup.cs`-only applications may be
  partially analyzed and should be reviewed manually.

## What would change a result

A control can move from `PASS` to `FAIL` or `UNVERIFIED` when:

- a new file introduces a dangerous sink or a hardcoded credential;
- an endpoint attribute or fallback policy changes;
- a rule pack or analyzer is updated;
- a policy suppression expires;
- the report is verified against a different root;
- the project uses a construct the parser does not understand.

Treat the report as a snapshot bound to the inventory hash, not as a permanent property of the
repository.

## Reporting a limitation

If a limitation causes a false `PASS`, treat it as a security issue in SecureFlow and follow
[SECURITY.md](../SECURITY.md). If it causes noise or a false `FAIL`, open a regular issue with a
minimal fixture and the expected result.
