# Testing

What is tested, how, and what is not. The suite needs only Python; .NET is needed only to build the
examples. No test uses the network, apart from the loopback interface for the console.

## Run the tests

```bash
python tests/run_parallel.py
python tests/ci_gate_smoke.py
```

`run_parallel.py` runs each test class in its own process. `python -m unittest discover -s tests` runs
the same tests one after another. Pass module names to run a part:

```bash
python tests/run_parallel.py test_agents test_web
```

Static checks, with tools from a virtual environment:

```bash
ruff check skill integrations tests tools
mypy
bandit -q -r skill integrations --severity-level high
```

## Results for 1.0.0

Run on 2026-12-30 on Windows 11.

| Check | Result |
| --- | --- |
| Suite, Python 3.12 | 453 tests, OK, 5 skipped |
| Suite, Python 3.9 | 453 tests, OK, 5 skipped |
| Gate smoke test | Passed |
| ruff 0.17.8 (`E9`, `F`) | No findings |
| mypy | No errors in 66 files |
| bandit 1.9.4 | No high findings; 3 medium (XML parsing, see below); low findings reviewed by type |
| Wheel, installed in a clean environment | `secureflow demo` reproduces 35 failures, then PASS and `TRUSTED` |
| Skill in Claude Code 2.1.358 with a small model | Loaded for three of three plain requests after a correction; no original file changed |

The .NET examples are built by the hosted workflow. The console was checked in Chromium on 2026-12-29 and has
not changed since.

The five skipped tests need a private pfSense export that is not in the repository. The three XML
findings concern parsers that reject DOCTYPE and entity declarations before parsing.

## Inventory

| File | Tests | Covers |
| --- | --- | --- |
| `test_assessment.py` | 39 | Workspaces, runner, accepted risks, ledger, comparison, exports, commands, demo |
| `test_agents.py` | 36 | Agent configuration, tool-call log, recorder hook, injection probes |
| `test_web.py` | 15 | Token, Host and Origin checks, headers, limits, API, read-only mode |
| `test_wazuh.py` | 11 | `ossec.conf` audit, events and rules |
| `test_firewall_hardening.py` | 30 | Port ranges and aliases, floating rules, redaction, plans, verification |
| `test_firewall_vendors.py` | 46 | OPNsense and FortiGate adapters, rule order, address sets, unknown answers |
| `test_firewall_edit.py` | 67 | Edits for all three vendors, refusals, format preservation, seeded random edits, writing |
| `test_firewall_fortigate.py` | 20 | VDOMs, IPv6 policies, NAT, IPS sensors, administrators |
| `test_firewall_guard.py` | 17 | Approval hook: commands, file tools, permission modes, failures |
| `test_firewall.py` | 51 | pfSense parser, controls, evidence lines, plan and apply |
| `test_engine.py`, `test_csharp.py`, `test_rulepacks.py` | 37 | Application auditor |
| `test_report.py`, `test_claims.py`, `test_policy.py`, `test_cli.py` | 34 | Reports, claims, suppressions, exit codes |
| `test_detections.py`, `test_wazuh_adapter.py`, `test_incident.py` | 20 | Sigma, converter for Wazuh, templates |
| `test_installer.py`, `test_skill_structure.py`, `test_python_compat.py` | 18 | Installation, skill metadata, portability |
| `test_examples.py` | 9 | Every documented example command, the 21 edit requests, CI templates |
| `test_docs.py` | 3 | Documented commands and options exist, links resolve, check reference is current |
| **Total** | **453** | |

Longer random edit runs were done by hand: 1,651 accepted edits in the last run, with a check that no
other object, order or section changed. A generated file with 2,000 rules took about 4 seconds to audit
and 12 seconds to edit; this is one measurement, not a benchmark.

## Failure cases covered

| Situation | Expected behavior |
| --- | --- |
| Missing, malformed or oversized input | Target `UNVERIFIED`, other targets continue, exit 2 |
| Missing or invalid workspace or policy | Message without traceback, exit 3 |
| Edited record, edited, removed or reordered ledger entries | `TAMPERED` |
| Wrong, missing or short signing key | Rejected |
| Changed, added or removed input | `STALE` |
| Expired evidence or accepted risk | `EXPIRED` |
| Empty log, unread probe | `UNVERIFIED`, never `PASS` |
| Firewall edit that exposes, locks out, does nothing or misses its expectation | Refused, exit 1, nothing written |
| Firewall edit for another file, unknown object or field, wrong result hash | Rejected, exit 3, nothing written |
| Recorder cannot write | Exit 2, which blocks the call |
| Secrets in any input | Not present in records or exports |
| Markup in names and excerpts | Escaped in HTML and Markdown |
| Foreign Host or Origin, wrong token, path in the request | Rejected |

## Simulated and real

| Simulated | Real |
| --- | --- |
| Demo company, credentials, `ossec.conf`, firewall exports | All parsing, checks, hashing and exports |
| Agent of the injection demo (a script) | Probe documents, recording and evaluation |
| Hook payloads, from the documented format | The hook process and its exit codes |

## Not tested

- Live Wazuh and firewall systems, agent sessions other than the approval hook and a few skill
  requests, and SARIF uploads.
- The workflows in `examples/ci`. Linux and macOS run only in the hosted workflow of this repository.
- Fuzzing of parsers with malformed input, and very large repositories.
- Accessibility with a screen reader. Keyboard focus, labels and contrast were considered in design
  but not audited.
- Whether generated Sigma and Wazuh rules trigger on real telemetry.

## Adding tests

- Put shared helpers in `tests/support.py`.
- Use `temporary_project` or `tempfile.TemporaryDirectory`; never write into the repository.
- Assert both the control status and the expected rule IDs.
- Add a negative case that should not produce a finding.
- For every new status or exit code, update this document and `docs/usage.md`.
- Keep tests deterministic and offline.

## Reproduce the wheel check

```bash
python -m build --wheel
python -m venv clean
clean/bin/pip install --no-index dist/*.whl
clean/bin/secureflow demo --dir demo
```
