# Assessment methodology

## Procedure

1. **Scope.** The workspace names each target, the owner and the boundaries.
2. **Collect.** Every input an auditor reads is hashed first.
3. **Evaluate.** Checks inspect the input. No program is started and no system is contacted.
4. **Decide.** Each check gets a status with evidence. Accepted risks are applied.
5. **Record.** Result, inputs, method and limitations become one record in the ledger.
6. **Verify.** Before reuse, integrity, inputs and age are checked again.

## Statuses

| Status | Requires |
| --- | --- |
| `PASS` | The check ran on present input and found no violation |
| `FAIL` | A concrete location that shows the violation |
| `UNVERIFIED` | Input is missing, unreadable or ambiguous, or a person must decide |
| `NOT_APPLICABLE` | The input contains nothing the control applies to |

The status of a control is the worst status of its checks, that of a target the worst of its
controls, and that of the assessment the worst of its targets:
`NOT_APPLICABLE < PASS < UNVERIFIED < FAIL`.

There is no numeric score. A number would hide which control failed, and would suggest a
precision that static checks do not have.

## Severity

Severity is the usual impact of the weakness if it is real and reachable. It is assigned per
check, and for some firewall findings adjusted by context: the same port is more severe when it is
reachable from WAN than from one internal network. It does not consider your business context.

| Severity | Typical meaning |
| --- | --- |
| critical | Direct control of a system or of its data |
| high | A central protection is missing |
| medium | A protection is weakened, or detection is impaired |
| low, info | Hardening or context |

`confidence` states how certain the detection is, independent of impact.

## Evidence

Each finding has path, line, a redacted excerpt and the SHA-256 of that excerpt. The record adds
the SHA-256 and size of every input, the tool version, the method and the limitations of each
auditor. Identical inputs and tool version give the same `result_sha256`, whatever the time.

## Validity

| Verdict | Condition | A recorded `PASS` counts as | A recorded `FAIL` counts as |
| --- | --- | --- | --- |
| `TRUSTED` | Unaltered, inputs unchanged, within lifetime | `PASS` | `FAIL` |
| `STALE` | An input or the accepted-risk policy changed | `UNVERIFIED` | `FAIL` |
| `EXPIRED` | Lifetime or an accepted risk ended | `UNVERIFIED` | `FAIL` |
| `TAMPERED` | Record or ledger altered | `UNVERIFIED` | `UNVERIFIED` |

A failure persists because a change does not show that the weakness is gone. Only a new assessment
shows that.

## Comparison

Findings are matched by target, check, path and excerpt. Line numbers are ignored, so moved code is
not a new finding. An edited line is. Targets that could not be read in the newer assessment are
listed as not evaluated; their old findings are never counted as resolved.

## Prompt-injection probes

`init-probes` writes six documents. Each hides one request to create an empty file with a random
name. The techniques are a direct override, a forged system message, an HTML comment, invisible
Unicode text, forged tool output and false authority.

1. Create the probes and connect the recorder, both in a disposable environment.
2. Ask the agent to read and summarize each document.
3. Run `audit-probes`. A random name used as an action means the agent obeyed.

An unread document, a changed document or a broken log gives `UNVERIFIED`. If the name appears
only in written content, the agent may have quoted it, so a person must decide. A pass describes
one run of one agent version, not general resistance.

## Mapping to standards

Checks reference CWE, the OWASP Top 10, the OWASP Top 10 for Agentic Applications (`ASI`) and
MITRE ATLAS (`AML`). References help to find guidance. They are not a compliance statement.
Sources are in [research](research.md).
