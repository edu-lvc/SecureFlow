# Developer guide

## Setup

The package has no runtime dependencies. Development tools are optional and belong in a virtual
environment.

```bash
python -m venv .venv
.venv/bin/python -m pip install ruff bandit build
python tests/run_parallel.py
```

On Windows use `.venv\Scripts\python`. Run the CLI from the checkout with
`python skill/secureflow/scripts/secureflow-gate.py`.

## Where things are

| Path under `secureflow_gate/` | Responsibility |
| --- | --- |
| `cli.py`, `platform_cli.py` | Commands and exit codes |
| `assessment/workspace.py` | `secureflow.json` |
| `assessment/runner.py` | Runs auditors, builds the record |
| `assessment/ledger.py` | Storage and verification |
| `assessment/compare.py`, `render.py` | Comparison and exports |
| `agents/`, `wazuh/`, `firewall/` | Auditors |
| `engine.py`, `analyzers.py`, `csharp.py`, `rulepacks/` | Application auditor |
| `outcome.py`, `model.py` | Shared result types |
| `catalog.py`, `data/checks.json` | Texts, severity and references of checks |
| `redact.py` | Masking of credentials |
| `web/` | Local console |
| `demo.py`, `data/demo/` | Synthetic demo |

## Add a check

1. Write a failing test with an input that violates the check, and one that does not.
2. Add the definition to `data/checks.json`.
3. In the auditor, call `control.evaluated(id, detail)` when the check **ran**, and
   `control.finding(id, evidence, …)` for each violation. `ControlBuilder` derives the status.
   Without `evaluated`, the check does not pass.
4. Use `result=Status.UNVERIFIED` when the input cannot decide.
5. Redact text with `redact_snippet` before `make_evidence`.
6. Run `python tools/generate_docs.py`.

Rules for ASP.NET Core are described in [CONTRIBUTING](../../CONTRIBUTING.md).

## Add a target kind

1. Write an auditor that returns an `AuditResult`. Raise a `ValueError` subclass for unusable
   input; the runner turns it into an `UNVERIFIED` target.
2. Register the kind in `KINDS` and `_EXTRA` (`assessment/workspace.py`), in `_assess_target`, and in
   `collect_sources` (`assessment/runner.py`). An input missing from `collect_sources` would never
   become `STALE`.
3. Add a weak and a corrected example to `data/demo/`.
4. Update `docs/configuration.md` and `docs/limitations.md`.

## Web console

Static files are plain HTML, CSS and JavaScript without a build step; they are read on each
request. Build DOM nodes with the `el` helper and never assign HTML strings. The server sends a
Content Security Policy that blocks inline scripts and styles.

## Conventions

- Python 3.9 syntax, standard library only. Networking modules only in `web/`.
- Explicit errors. Do not catch an exception to make a check pass.
- Synthetic data in fixtures, with documentation addresses such as 203.0.113.0/24.
- Public texts state what was checked, never that a system is secure.

## Release checklist

1. Update the version in `pyproject.toml`, `secureflow_gate/__init__.py` and `SKILL.md`.
2. Update `CHANGELOG.md`; run `tools/generate_docs.py`, all tests, ruff and bandit.
3. Build the wheel, install it in a clean environment and run `secureflow demo`.
4. Recreate `docs/samples/` and the screenshots if output changed.
5. Tag and publish. This needs a maintainer decision.
