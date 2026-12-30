# Architecture

SecureFlow has two parts that work without each other: an agent skill that guides secure
development, and a Python package that assesses targets and keeps evidence.

## Principles

1. **Evidence over claims.** Every result refers to a location in an input.
2. **Fail closed.** Missing or ambiguous evidence is `UNVERIFIED`.
3. **Read-only by default.** Inputs are data. Nothing is executed or contacted.
4. **Reproducible.** The same inputs and version give the same result hash.
5. **Agent independent.** The skill uses portable frontmatter only.

The reasons for the main choices are in [design decisions](decisions/README.md).

## Overview

```mermaid
flowchart LR
  subgraph Inputs
    A[ASP.NET Core source]
    F[Firewall configuration]
    W[Wazuh ossec.conf]
    G[Agent settings and instructions]
    T[Tool-call log]
    P[Probe run]
  end
  C[secureflow.json<br/>and policies] --> R
  A & F & W & G & T & P --> R[Runner<br/>one auditor per target]
  R --> REC[Assessment record]
  REC --> L[(Hash-chained ledger)]
  L --> V[Verify]
  L --> D[Compare]
  L --> E[Exports: HTML, Markdown,<br/>SARIF, JSON, Wazuh]
  L --> UI[Local console]
```

## Assessment flow

```mermaid
sequenceDiagram
  participant U as User or CI
  participant R as Runner
  participant A as Auditor
  participant S as Store
  U->>R: assess
  loop each target
    R->>R: hash inputs
    R->>A: evaluate
    A-->>R: controls, checks, findings
    Note over R: unusable input gives UNVERIFIED,<br/>the other targets continue
  end
  R->>R: apply accepted risks, aggregate, set expiry
  R->>S: save record, append ledger entry (locked)
  S-->>U: status and exit code
  U->>S: verify later
  S->>S: check chain and record, re-hash inputs, check age
  S-->>U: TRUSTED, STALE, EXPIRED or TAMPERED
```

## Components

### Agent skill

- `skill/secureflow/SKILL.md` is the portable entry point. It contains the six phases, core
  rules, status semantics, gate commands, claims rules, and progressive-disclosure map.
- `references/` contains on-demand detail: workflow, threat modeling, control requirements,
  C# guidance, checklists, gate design, agent compatibility, and reporting.
- `assets/` contains threat-model, requirements, claims, policy, and report templates.
- `scripts/` contains the executable gate.

The skill works without the gate. When the gate is available, the skill requires its evidence
for the supported profile.

### Python package

A standard-library package under `skill/secureflow/scripts/secureflow_gate/`.

| Module | Responsibility |
| --- | --- |
| `cli.py` | Application, firewall and detection commands. |
| `platform_cli.py` | Workspace, evidence and agent commands. |
| `assessment/` | Workspace configuration, runner, ledger, comparison and exports. |
| `agents/` | Agent configuration audit, tool-call log and injection probes. |
| `wazuh/` | `ossec.conf` audit, event export and rules. |
| `outcome.py`, `catalog.py` | Shared result builder and check definitions. |
| `web/` | Local console: loopback server, API and static files. |
| `locking.py` | Lock for writers of the ledger and logs. |
| `demo.py`, `data/demo/` | Synthetic demo. |
| `engine.py` | Orchestration: scan, rules, analyzers, policy, claims, build adapter, report, detections. |
| `scanner.py` | Safe deterministic file inventory with exclusions and hashes. |
| `rules.py` | Rule-pack loading, validation, profiles, explain output, MITRE/telemetry metadata. |
| `rulepacks/base.json` | Cross-language secret and policy-independent rules. |
| `rulepacks/csharp-aspnetcore.json` | C#/ASP.NET Core rules, analyzers, control definitions, security logging. |
| `csharp.py` | Comment/string masking and a small ASP.NET Core endpoint/auth parser. |
| `analyzers.py` | Control checks for validation, authentication, authorization, secrets, injection, logging. |
| `firewall/` | Vendor adapters, neutral model, analyzer, packet evaluator and safe editor. See below. |
| `firewall_cli.py` | Commands to read, question and edit firewall files. |
| `detections/` | MITRE mapping, telemetry sources, Sigma generation, coverage ledger. |
| `data/` | Curated MITRE mapping, telemetry sources, and incident response templates. |
| `policy.py` | Time-bounded suppressions with audit metadata. |
| `claims.py` | Evidence validation and claim-versus-gate verdicts. |
| `report.py` | Canonical JSON, report hash, Markdown, integrity verification. |
| `redact.py` | Credential-value masking in report snippets. |
| `globs.py` | Bounded glob matching used by rules and policies. |
| `model.py` | Status, evidence, check, finding, control, and scan-file types. |
| `schema/report.schema.json` | Machine-readable report contract. |

The launcher `scripts/secureflow-gate.py` adds its own directory to `sys.path`, so the gate runs
from a copied skill without installation. The package is also installable through
`pyproject.toml`.

## Application scan flow

The `application` target and the `scan` command share this engine.

```text
validate root and profile
        │
        ▼
inventory files (sorted, excludes applied, SHA-256 per file)
        │
        ├── regex rule pass (line-oriented, allowlists, dedupe)
        │
        ├── parse C# once (masked structural view)
        │
        └── analyzer pass (control-specific semantics)
        │
        ▼
apply policy suppressions (findings move to audit list)
        │
        ▼
audit claims against final control statuses
        │
        ▼
optional dotnet build adapter
        │
        ▼
aggregate control statuses → overall status
        │
        ▼
build report → canonical hash → JSON / Markdown
```

### Status aggregation

- A control is `FAIL` if it has an unsuppressed `FAIL` finding.
- Otherwise it is `NOT_APPLICABLE` if no applicable surface exists.
- Otherwise it is `UNVERIFIED` if any required check is unverified.
- Otherwise it is `PASS`.

The overall status is the worst control status using the order
`NOT_APPLICABLE < PASS < UNVERIFIED < FAIL`.

A claim cannot modify this computation.

## C# parsing strategy

The gate does not use Roslyn or a full C# syntax tree. It uses a masked structural view:

- Comments, string contents, and character literals are blanked while preserving length and
  newlines. This prevents strings and comments from spoofing attributes or sinks.
- Class and method attributes are read only at the correct brace depth.
- Controllers are recognized by name or API attributes. Methods are recognized by HTTP verb
  attributes. Minimal APIs are recognized by `MapPost`, `MapPut`, `MapPatch`, and `MapDelete`.
- Global fallback policy and `[Authorize]`/`[AllowAnonymous]` are combined to decide whether a
  mutating endpoint is protected.
- SQL and process-execution sinks are classified as dynamic, constant, or unresolved.

This is deliberately partial. It is predictable and auditable, but it does not understand every
C# construct, generated code, custom routing framework, or runtime policy provider. Those gaps
are reported as limitations and usually become `UNVERIFIED`.

## Rule-pack model

A profile merges one or more packs:

```json
{
  "profiles": {
    "csharp-aspnetcore": ["base", "csharp-aspnetcore"]
  }
}
```

Each rule declares:

- `id` (`SF-<AREA>-<NNN>`), `control`, `title`, `kind` (`regex` or `analyzer`), `mode`
  (`finding` or `review`), severity, confidence
- file include/exclude globs
- regex pattern and optional allow pattern for regex rules
- message, remediation, CWE, ASVS, OWASP mappings
- optional `mitre_attack` technique IDs and `telemetry_sources`
- `min_matches` for minimum regex match count

Controls declare applicability and the analyzers that implement them. New languages can ship a
rule-only pack; new frameworks can add a Python analyzer module and register it in a control
definition. The engine does not execute target code.

## Evidence model

Every finding carries:

- relative path using forward slashes
- 1-based line and column
- redacted snippet
- SHA-256 of the trimmed snippet
- rule, control, severity, confidence, result
- remediation and standard mappings
- stable fingerprint derived from rule, location, and snippet hash

Secret values are masked before the snippet is hashed or written. The report never needs the
original secret value.

## Policy suppressions

Suppressions require `rule_id`, `path`, `reason`, and ISO `expires`; `owner` is optional.
Expired or malformed entries are ignored with a warning. A matched finding is removed from the
active set, annotated with its suppression, and retained in `suppressed_findings`. Only `FAIL`
checks whose rule IDs are all suppressed can become `PASS`; `UNVERIFIED` checks are never
upgraded.

## Claims audit

Claims are untrusted assertions. For each claim the gate verifies:

- known control and valid status
- evidence present for `PASS` and `FAIL`
- relative path resolves inside the scan root
- file exists and line is in range
- trimmed snippet matches the actual line
- optional SHA-256 matches the trimmed snippet

Verdicts are `confirmed`, `contradiction_overstated`, `contradiction_understated`,
`unverified`, or `rejected`. Contradictions are reported in the summary and never change a
control status.

## Report integrity

The report has three integrity layers:

1. Per-file SHA-256 and size for every scanned file.
2. Inventory SHA-256 over the canonical list of `path`, `hash`, and `size`.
3. `report_sha256` over canonical JSON excluding the hash field itself.

`verify-report` recomputes the report hash, re-hashes listed files, rescans the root with the
recorded excludes, and detects modified, added, missing, or newly excluded files. Timestamps are
excluded from the report hash, so two scans of unchanged content have the same hash.

## Safety boundaries

- No symlink following during inventory.
- Files larger than 2 MiB and binary files are skipped.
- Common build, dependency, and VCS directories are excluded.
- No target code execution during a normal scan.
- Optional `--build` runs `dotnet build` with `shell=False` and a timeout. It is an adapter, not
  a sandbox; enable it only when compilation is acceptable.
- Reports and Markdown output are excluded from the scan when placed inside the root.

## Firewall module

```mermaid
flowchart LR
  P[pfSense XML] --> A1[pf adapter]
  O[OPNsense XML] --> A1
  G[FortiOS text] --> A2[FortiGate adapter]
  A1 & A2 --> M[Neutral model]
  M --> AN[Analyzer]
  M --> SIM[Packet evaluator]
  REQ[Edit request] --> ED[Editor] --> NEW[New text] --> M2[Neutral model]
  AN & SIM --> CHK[Edit checks]
  M2 --> CHK --> PRE[Preview and hash]
```

- `sets.py` keeps two bounds for every address or port set: what is certainly and what is possibly in
  it. This is how an unreadable alias becomes `unknown` and not a pass.
- `simulate.py` follows the evaluation order of each product. Rules that only possibly match are
  followed both ways; the answer is certain only if all paths agree.
- `xmlsource.py` maps every element to its position in the text and refuses to edit if that map
  differs from the XML parser. Edits are small replacements, so a difference is reviewable.
- `edit_values.py` validates the request, `edit_pf.py` and `edit_fortigate.py` write it, and `edit.py`
  compares before and after.

## Extensibility

To add a language:

1. Create a rule pack with controls, include globs, and regex rules for secrets, injection
   sinks, and configuration hazards.
2. Add a profile entry.
3. Add tests with positive, negative, and not-applicable fixtures.
4. Only add a Python analyzer when regex cannot express framework semantics; register it on the
   control and test it independently.

To add a firewall vendor:

1. Write an adapter that builds the neutral model (`firewall/ir.py`) from the file. Set what cannot be
   read to unknown; never leave it out.
2. Register it in `firewall/registry.py` and in the workspace kinds. The analyzer, the evaluator and
   the edit checks then work without changes.
3. For editing, write a class with the methods of `PfEditor` and select it in `firewall/edit.py`.
4. Add tests with synthetic fixtures, and state in the documentation what was not checked on a real
   device.

To add detection coverage:

1. Add curated `mitre_attack` and `telemetry_sources` metadata to relevant rules.
2. Add or update entries in `data/mitre-mapping.json` and `data/telemetry-sources.json`.
3. Extend `detections/sigma.py` only to improve rule fidelity; never generate a rule without a
   justified technique and source.
4. Update `detections/coverage.py` if new coverage dimensions are needed.

To add an agent:

1. Confirm the vendor's documented skill location.
2. Add an installer destination and test it.
3. Keep the core frontmatter portable.
4. Add optional templates only for features the vendor documents.
5. Do not claim live runtime verification without executing that agent.
