# Security model

What SecureFlow protects, against whom, and where the protection ends.

## Trust boundaries

```text
 untrusted                         trusted                        reader
┌──────────────────────┐   ┌───────────────────────────┐   ┌──────────────────┐
│ source code, exports │──▶│ parsers (text only)       │──▶│ reports, console │
│ agent logs, claims   │   │ redaction before storage  │   │ SARIF, Wazuh     │
│ hook payloads        │   │ record + ledger           │   │ (escaped output) │
└──────────────────────┘   └───────────────────────────┘   └──────────────────┘
                              ▲ workspace and policies,
                                signing key: operator
```

The operator who writes `secureflow.json` and the policies is trusted. The assessed content is
not: it may try to crash a parser, inject markup into a report, or leak a secret into it.

## Threats and controls

| Threat | Control | Limit |
| --- | --- | --- |
| Input executes code | Inputs are read as text. Only the opt-in `scan --build` starts a program. | `--build` is not a sandbox |
| XML entity attacks | DOCTYPE and entity declarations are rejected before parsing | |
| Path escape | Workspace paths must stay inside the workspace unless marked `external`; symlinks are not followed in scans | |
| Secrets in results | Excerpts are redacted before hashing and storage, by format and by parameter name | Unknown formats without a telling name can pass |
| Markup injection in reports | All values are escaped; HTML has no scripts and a restrictive CSP | |
| A stored result is edited | Record hash in a hash-chained ledger; verdict `TAMPERED` | See below |
| The whole history is rewritten | HMAC with `SECUREFLOW_SIGNING_KEY` | Whoever holds the key can forge it |
| An outdated `PASS` is reused | Input hashes, lifetime and accepted-risk expiry | |
| An edited baseline hides regressions | `--fail-on new` refuses a baseline that fails verification | |
| An unreadable input looks clean | The target is `UNVERIFIED` and `assess` exits with 2 | `--fail-on never` exits with 0 |

## What the ledger proves

Without a key, the ledger detects accidental and partial changes. Someone with write access can
recompute every hash. With a key, that person also needs the key.

Neither variant detects that the **newest** entries were removed, because a shorter chain is still
a valid chain. To detect it, store the ledger entry hash that `secureflow verify` prints somewhere
else, for example in a ticket or a CI log. The same applies to the head hash of a tool-call log.

The timestamp is the local clock of the machine. It is not a trusted timestamp.

## Web console

- Listens on 127.0.0.1 only. There is no option to change that.
- Every API call needs a random token created at start. It is passed in the URL fragment, which
  browsers do not send to servers, and kept in session storage.
- Host and Origin headers are checked, against DNS rebinding and cross-site requests.
- The browser can start an assessment of configured targets. It cannot choose paths or change
  configuration. `--read-only` removes the first ability as well.
- Traffic is plain HTTP on the loopback interface. Do not publish the port through a proxy.

Other processes of the same user can read the workspace directly, so the console does not try to
protect against them.

## Agent recorder

`record-trace` runs as a hook before each tool call. If the call cannot be recorded, it exits with
2, which blocks the call; `--best-effort` lets it continue. A log therefore covers all calls of the
tools the hook matches, as long as the agent honors its hooks. An agent that can edit its own
settings can remove the hook, so protect that file with a deny rule. A tool-call log is not signed.

`guard-firewall` is a second hook. It makes a person approve firewall edits and blocks when it fails. It
reads commands, so it cannot recognize a program that hides its purpose.

## Data handling

SecureFlow makes no network requests and sends no telemetry. `scan --build` may let NuGet restore
packages. Records contain file names, excerpts and weaknesses: treat `.secureflow/` and exported
reports as confidential.

Report vulnerabilities as described in the [security policy](../SECURITY.md).
