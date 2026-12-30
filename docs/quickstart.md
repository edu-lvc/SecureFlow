# Quick start

You need Python 3.9 or newer and a checkout of this repository.

## 1. Install

```bash
python -m pip install .
secureflow version
```

Without installing, replace `secureflow` in every example with
`python skill/secureflow/scripts/secureflow-gate.py`.

## 2. See a complete cycle

```bash
secureflow demo --dir secureflow-demo
```

Expected output:

```text
1. Weak setup: FAIL, 35 failed finding(s), 8 to review
2. Corrected setup: PASS, 0 failed finding(s), 0 to review
3. Compared: 43 resolved, 0 new
4. Verified the newest result: TRUSTED
```

The systems in the demo are synthetic. The checks, records and ledger are the real ones.

## 3. Look around

```bash
cd secureflow-demo
secureflow serve --open
```

The console opens in your browser. In **History**, open the older assessment to see the failed
findings, or compare both. Stop the server with Ctrl+C.

![Finding detail with evidence and remediation](images/console-findings.png)

## 4. Assess your own project

In the project directory:

```bash
secureflow init
```

This writes `secureflow.json` with the targets it recognized. Check the paths, add an owner and
scope, then run:

```bash
secureflow assess
```

The result is stored in `.secureflow/`, which is excluded from Git by default because records
describe weaknesses.

## 5. Fix, compare, verify

After a correction, assess again. The output states what changed since the previous run.

```bash
secureflow assess
secureflow compare
secureflow verify
```

Edit any assessed file and run `secureflow verify` again. The verdict becomes `STALE`, because the
stored result no longer describes the current files.

## 6. Share a report

```bash
secureflow export --format html --output report.html
```

The HTML file is self-contained and has no scripts.

## Next

- [Configuration](configuration.md): targets, profiles, accepted risks and agent policy
- [Integrations](integrations.md): CI, Claude Code, Wazuh and firewalls
- [Firewall guide](firewall.md): questions, edits and their checks
- [Methodology](methodology.md): how to read a result
