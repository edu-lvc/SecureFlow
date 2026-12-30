# Overnight engineering report

2026-12-29 · Branch `feature/secureflow-product-evolution` · Version 0.3.0, unreleased

## 1. Executive summary

SecureFlow was an agent skill with a static gate for ASP.NET Core and a pfSense audit. It is now
an assessment platform for applications, firewalls, Wazuh configuration and AI agents. It stores
results as verifiable evidence and shows them in a command line, reports and a local console.

The work also found that the 0.2.1 firewall audit **passed exposed configurations** and could write
secrets to reports. Both are corrected. Results of that version should not be relied on.

All 405 tests pass on Python 3.9 and 3.12 (5 skipped). The Wazuh, firewall and agent integrations are
tested with synthetic data only and are not verified live.

## 2. Product vision implemented

One question connects the parts: *can this result still be relied on?* A result names its inputs and
evidence, ages when they change, and can be checked by someone else. The same model covers what an
application contains, how infrastructure is configured, and what an AI agent did.

## 3. Architecture changes

- Auditors return one result model. A runner builds one record per assessment.
- A hash-chained file ledger stores records. Verification compares inputs, age and integrity.
- Exports and the console read the same record.

See [architecture](../architecture.md) and [decisions](../decisions/README.md).

## 4. Features completed

| Area | Features |
| --- | --- |
| Assessment | Workspaces, profiles, accepted risks with expiry, gate on new findings |
| Evidence | Ledger, optional HMAC, verdicts, comparison |
| AI security | Configuration audit, tool-call recorder, policy audit, injection probes |
| Infrastructure | Wazuh audit; pfSense, OPNsense and FortiGate audit, questions and confirmed edits |
| Reporting | HTML, Markdown, SARIF, JSON, Wazuh events and rules |
| Interface | Local console, demo, check catalog |

## 5. Partially completed

| Item | Missing |
| --- | --- |
| Wazuh events and rules | Loading in a manager |
| Claude Code recorder | A live session |
| Injection probes | A run with a real agent |
| Sigma converter for Wazuh | Conditions and field names; output is a draft |
| CI workflow | Execution on hosted runners |

## 6. Important technical decisions

1. No runtime dependencies.
2. A check passes only if it states that it ran.
3. A pass decays, a failure does not.
4. SecureFlow does not run agents. It evaluates their logs.
5. The console is loopback only and cannot configure anything.
6. Firewall plans disable rules and do not delete them.

## 7. Files and modules changed

133 files before this report: about 12,000 lines added and 960 removed, including samples and
documentation.

- New: `assessment/`, `agents/`, `wazuh/`, `web/`, `platform_cli.py`, `outcome.py`, `catalog.py`,
  `locking.py`, `demo.py`, `data/checks.json`, `data/demo/`, `tools/generate_docs.py`, six test
  files and `tests/run_parallel.py`.
- Changed: `firewall/*`, `redact.py`, `report.py`, `engine.py`, `cli.py`, the Sigma converter, CI,
  packaging and all documentation. Unused code was removed in several older modules.

## 8. Dependencies added or removed

None at run time. CI installs ruff, bandit and build as development tools.

## 9. Tests executed and exact results

| Command | Result |
| --- | --- |
| `python tests/run_parallel.py` (3.12) | `Ran 405 tests in 55 classes (skipped=5): OK` |
| `py -3.9 tests/run_parallel.py` | `Ran 405 tests in 55 classes (skipped=5): OK` |
| `python tests/ci_gate_smoke.py` | `CI gate smoke test passed.` |
| `ruff check skill integrations tests tools` | `All checks passed!` |
| `bandit -r skill integrations --severity-level high` | No findings |
| `dotnet build`, both examples | 0 warnings, 0 errors |
| Wheel in a clean environment, `secureflow demo` | 35 failed and 8 to review, then 0 and 0; `TRUSTED` |
| Console in Chromium | No console errors, no horizontal overflow at 390 px |

The skipped tests need a private pfSense export. A log of 50,000 tool calls was audited in 9.7
seconds on the development machine; this is one measurement, not a benchmark.

## 10. Security validations

- Tests for tampering, forged signatures, foreign Host and Origin, wrong tokens, path escape, markup
  injection, XML entities and secret leakage.
- Self-review found eight fail-open or leakage defects in the new code. Each has a regression test.
- Bandit reports three medium findings on XML parsing. Entity declarations are rejected before
  parsing.
- The repository contains synthetic credentials only, in tests and demo files.

## 11. Known defects

- `tests/test_web.py` fails at commit `934ad0b`, because the module followed in `f2cd863`. This affects
  only `git bisect`.
- mypy reports 35 type issues, mostly values that are validated but not narrowed. It is not part
  of CI.
- Building the wheel prints setuptools warnings about data directories. The files are included.

No defect that produces a false pass is known beyond the documented limitations.

## 12. Remaining limitations

- Removed newest ledger entries are not detected without an external copy of the hash.
- Without a signing key, someone with write access can rewrite the history.
- Shell commands are matched as text.
- Static checks do not prove that a system is secure.

The complete list is in [limitations](../limitations.md).

## 13. Installation and execution

```bash
python -m pip install .
secureflow init
secureflow assess
secureflow serve --open
```

Without installation: `python skill/secureflow/scripts/secureflow-gate.py <command>`.

## 14. Demonstration

```bash
secureflow demo --dir secureflow-demo
cd secureflow-demo
secureflow serve --open
```

1. **Overview**: the corrected setup passes and the evidence is trusted.
2. **History**: open the older assessment and look at its findings and evidence.
3. **Compare**: 43 findings resolved.
4. Edit `infrastructure/pfsense.xml` and reload. The evidence becomes stale.
5. In a terminal, change a value in `.secureflow/assessments/` and run `secureflow verify`. The verdict
   is `TAMPERED`.

[Sample results](../samples/README.md) show the same output without running anything.

## 15. Git branch and commit history

Branch `feature/secureflow-product-evolution`, from `6c52312`. `main`, tags and releases are
unchanged. Nothing was pushed.

| Commit | Content |
| --- | --- |
| `db73b49` | Firewall corrections |
| `934ad0b` | Platform, agent and Wazuh auditors |
| `f2cd863` | Local console |
| `3cc3324` | Sigma converter corrections |
| `9524f73` | Package 0.3.0 |
| `a48d0c3` | Corrections from self-review |
| `697e70b` | CI |
| `e1e249d` | Check reference, samples, screenshots |
| `51ba1ce` | Skill documentation |
| `a38a123` | Product documentation |
| `02d6cf1` | Neutral firewall model, OPNsense and FortiGate |

The firewall editor, its documentation and this report follow in the last commits.

## 16. Recommended next steps

1. Review the branch, starting with `db73b49` and `a48d0c3`.
2. Decide whether to publish an advisory for the 0.2.1 firewall results and report contents.
3. Push the branch and let CI run on Linux and Windows.
4. Verify the hook and probes in an isolated agent session, and the rules in a Wazuh test manager.
5. Release 0.3.0 after these checks.

## 17. Honest assessment of readiness

| Use | Ready |
| --- | --- |
| Demonstration and evaluation | Yes |
| Local assessment of own projects, with human review of results | Yes, as beta |
| CI gate | After a trial run in the target pipeline |
| Wazuh, live agent and firewall workflows in production | No, not verified live |
| Compliance evidence for third parties | No. There is no trusted timestamp, and the code has not been reviewed independently |

The code was written and reviewed in one session by the same author. An independent review is the
most valuable next step before a release.
