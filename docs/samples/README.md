# Sample results

These files come from a real run of `secureflow demo` (version 1.0.0). The **tool output is
real; the assessed systems are synthetic**. The company, hosts, credentials and agent activity
are invented, and the "agent" in the injection test is a script, not a language model.

| File | What it shows |
| --- | --- |
| [weak-setup.md](weak-setup.md) | Markdown report of the weak setup: 35 failed findings, 8 to review |
| [weak-setup.html](weak-setup.html) | The same assessment as a self-contained HTML report |
| [weak-setup.sarif](weak-setup.sarif) | The same assessment as SARIF 2.1.0 |
| [weak-setup.wazuh.jsonl](weak-setup.wazuh.jsonl) | The same assessment as events for Wazuh |
| [corrected-setup.md](corrected-setup.md) | Report after the corrections: every applicable check passes |
| [comparison.txt](comparison.txt) | `secureflow compare` between both assessments |
| [verification.txt](verification.txt) | `secureflow verify` of the corrected assessment |

Identifiers, dates and probe markers differ on every run. To reproduce the results:

```bash
secureflow demo --dir secureflow-demo
```
