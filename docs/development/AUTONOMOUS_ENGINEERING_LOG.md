# Autonomous engineering log

Session of 2026-12-29. Branch `feature/secureflow-product-evolution`, created from `edu-lvc/deb` at
`6c52312`. Work was local: nothing was pushed, tagged or published.

## 1. Baseline and discovery

- The suite passed at the start: 157 tests, 5 skipped.
- Review of the firewall module with a probe script showed passes for exposed port ranges, port
  aliases and TCP any-to-any rules, secrets in truncated excerpts, and plans that changed nothing or
  the wrong element.
- Many tools scan MCP configuration or operating systems. None of those reviewed connected
  results of several domains with validity over time. That became the product direction.

**Decision.** Repair existing results first, then build one evidence model for all targets.

## 2. Firewall corrections (`db73b49`)

- Tests written first: 20 failures and 3 errors before the change, all passing after it.
- Ranges, aliases, floating rules and negated sources are resolved. Plans disable exact elements and
  are bound to the file hash. `verify-report` supports firewall reports.

## 3. Platform (`934ad0b`)

- Added workspaces, runner, ledger, comparison, exports, agent auditors, Wazuh auditor and demo.
- Problem: controls without input had no status. Solution: an explicit `NOT_APPLICABLE` check.
- `tests/test_web.py` was committed here before its module, so that file fails at this commit. It
  passes from `f2cd863` on. History was not rewritten to hide this.

## 4. Console (`f2cd863`)

- Checked in a real browser, which unit tests could not replace. A top-level function named `history`
  replaced `window.history` and broke navigation. The script is now a module.
- The first mobile layout stacked the navigation vertically. Corrected and checked again.

## 5. Compatibility and Wazuh converter (`3cc3324`, `9524f73`)

- The Python 3.9 run failed: a test helper used an argument added in 3.10. The syntax check alone had
  not found it.
- The Sigma converter wrote text ids, which Wazuh does not accept. Corrected with failing tests first.

## 6. Self-review (`a48d0c3`)

Each defect below was reproduced with a failing test before the correction.

| Defect | Effect |
| --- | --- |
| Recorder ignored parameter names | A value such as `{"password": "…"}` was stored in clear |
| Unexpected recorder errors exited with 1 | The agent would have continued unrecorded |
| Accepted risk could end before the evidence | A `PASS` stayed `TRUSTED` too long |
| Policy was not a tracked input | Changing it left results `TRUSTED` |
| Findings after the first 100 were dropped by order | A failure could be hidden behind review items |
| `--fail-on new` used an unverified baseline | An edited baseline could hide regressions |
| Unreadable target gave exit 0 | A gate could pass without evaluating |
| Incomplete ledger lines | Traceback instead of a message |

## 7. Documentation, packaging and CI

- The check reference is generated. Tests verify documented commands, options and links.
- The wheel was built from the committed tree, installed in a clean environment and run.
- The CI workflow was extended but not run on hosted runners.

## 8. Firewall model and safe editing

- The owner asked for agents to edit firewall files, with OPNsense and other vendors.
- pfSense, OPNsense and FortiGate now share one model. It follows rule order and answers `unknown`
  when the file is not enough.
- Agents send typed operations. A preview shows the difference and effect; writing needs its hash.
- Generated OPNsense elements were compared with the official model definitions.

| Defect found while testing | Effect |
| --- | --- |
| Only the interface named `wan` counted as exposed | A second WAN passed |
| DMZ isolation ignored rule order | A block after a broad allow passed |
| `apply-firewall` rewrote the complete file | Changes could not be reviewed |
| Undoing a change in one request, without rule identifiers | The program did not end |
| Identical rules were renumbered during a request | A later operation failed or could reach the wrong copy |
| Deleting an OPNsense port forward left its rule | Now reported in the preview |

## 9. Approval hook, FortiGate and version 1.0.0

- The approval hook was merged in pull request 2 after its denials were tried in a live session.
- FortiGate gained VDOMs, IPv6 policies, NAT, IPS sensors and administrator checks.
- Examples were written for every command, and a test runs them.
- The skill was tried with plain requests in Claude Code. One review request did not load it, so the
  description was changed and tried again.

| Defect found while writing examples | Effect |
| --- | --- |
| Segments not named DMZ or guest were not evaluated | An IoT network that reached the LAN passed |
| The GitHub Actions template called a script of this repository | It failed in every other repository |
| The installer wrote version 0.1.0 | The marker of an installed skill was wrong |

## Limitations of this session

- No live Wazuh, firewall or agent was available, so these integrations are not verified live.
- Local tests ran on Windows only; the hosted workflow added Linux.
- No independent person reviewed the changes.

## Next priorities

See the [backlog](ENGINEERING_BACKLOG.md).
