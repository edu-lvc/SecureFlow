# Design decisions

Short records of decisions that shape the code.

## 1. Standard library only

**Context.** The gate runs inside agent skills, CI jobs and restricted networks.
**Decision.** No runtime dependencies, including the web console.
**Consequence.** Simple installation and a small supply chain. We maintain our own HTTP handling
and rendering, and cannot use typed parsers such as Roslyn.

## 2. One record for every target

**Context.** Application, firewall, SIEM and agent results had different shapes.
**Decision.** Auditors return controls, checks and findings of one model. The runner builds one
record.
**Consequence.** History, comparison, export and console work for new targets without changes.

## 3. A check must state that it ran

**Context.** The first firewall analyzer reported a pass when it did not understand a port range.
**Decision.** `ControlBuilder` passes a check only after an explicit `evaluated` call.
**Consequence.** Gaps appear as `UNVERIFIED` or not at all, and not as a false pass.

## 4. File ledger with a hash chain

**Context.** Results must be verifiable without a server.
**Alternatives.** SQLite has no simple history that people can read or diff. A signing service
needs infrastructure and identity.
**Decision.** JSON files and a JSON Lines chain, with an optional HMAC key.
**Consequence.** Easy to inspect and archive. Removed newest entries need an external anchor.

## 5. A pass decays, a failure does not

**Decision.** Stale or expired evidence turns `PASS` into `UNVERIFIED` and leaves `FAIL`.
**Consequence.** Doing nothing never improves a result.

## 6. Controlled probes do not run the agent

**Context.** Running a model needs credentials, costs money and may have side effects.
**Decision.** SecureFlow writes the probes and evaluates the log. The operator runs the agent.
**Consequence.** Works with any agent that can be recorded. The operator is responsible for the
isolated environment.

## 7. The console cannot configure anything

**Decision.** Loopback only, token required, and no path or policy input.
**Consequence.** A flaw in the browser part cannot read other files. Configuration stays in
reviewable files.

## 8. Disable firewall rules instead of removing them

**Context.** Earlier plans could delete parts of a rule.
**Decision.** Plans set the `disabled` element and refer to the hash of the audited file.
**Consequence.** Changes can be reverted in the pfSense interface, and a plan cannot be applied to
another configuration.

## 9. Agents describe firewall changes, they do not write the file

**Context.** A well-formed file can still open a network or lock out the administrator, and a diff of a
reformatted XML file cannot be reviewed.
**Decision.** Requests consist of typed operations. The editor replaces small parts of the original
text, audits the result and compares traffic before and after. Writing needs the hash of the result.
**Consequence.** Unsupported settings cannot be edited. The hash proves what was approved, not by whom.

## 10. One neutral firewall model with an explicit unknown

**Context.** Checks written for pfSense XML could not be reused, and unreadable objects were ignored.
**Decision.** Adapters build one model. Address and port sets have a certain and a possible part.
**Consequence.** A new vendor needs an adapter, not new checks. Some answers are `unknown`.
