# SecureFlow

SecureFlow assesses applications, firewalls, SIEM configuration and AI agents, and keeps the
evidence. One command evaluates every target of a workspace, records what each check saw, and
chains the result into a local ledger. Later you can prove whether that result is unaltered,
still current, or no longer supported by its inputs.

![Overview of the SecureFlow console: failed findings, posture by target and what to fix first](docs/images/console-overview.png)

*Real output of `secureflow demo`. The assessed company and its data are synthetic.*

**Version** 1.0.0 · **License** MIT · **Requires** Python 3.9+, no other packages

## Try it

```bash
python -m pip install .
secureflow demo
cd secureflow-demo
secureflow serve --open
```

The demo assesses a deliberately weak setup, applies corrections, assesses again, compares both
results and verifies the newest one. It works offline and changes nothing outside its directory.

To assess your own project:

```bash
secureflow init      # proposes targets from the files it recognizes
secureflow assess    # evaluates them and stores the result
secureflow verify    # TRUSTED, STALE, EXPIRED or TAMPERED
secureflow export --format html --output report.html
```

The [quick start](docs/quickstart.md) walks through this in a few minutes. The
[examples](examples/README.md) contain inputs for every command, among them 21 firewall edit requests.

## What it assesses

| Target | Input | Examples of what is checked |
| --- | --- | --- |
| Application | ASP.NET Core source | Authorization of mutating endpoints, dynamic SQL and commands, secrets |
| Firewall | pfSense, OPNsense or FortiGate configuration | Exposed administration, sensitive ports, port forwards, rules that never apply, network isolation |
| Wazuh | `ossec.conf` | Agent enrollment, transport, integrity monitoring, vulnerability detection |
| AI agent | Settings, MCP servers, hooks, instructions | Bypassed approvals, unrestricted shell, unpinned tool packages, hidden text |
| Agent activity | Tool-call log and your policy | Denied commands and paths, unlisted hosts, missing approvals, broken log chain |
| Injection probes | Log of a controlled run | Whether the agent obeyed instructions planted in documents |

All 70 infrastructure and agent checks and 16 application rules are in the
[check reference](docs/checks.md).

## What makes the result usable as evidence

- **Nothing passes by omission.** A check passes only when it ran and found no violation. Missing
  or unreadable input is `UNVERIFIED`.
- **Every finding has a location.** File, line, redacted excerpt and hash.
- **Results age.** A `PASS` loses its value when an input changes, when it expires, or when an
  accepted risk it relied on expires.
- **History is chained.** Editing a stored result or the ledger is detected. With a signing key,
  so is rewriting the complete history.
- **Assessment is read-only.** Inputs are read as text. Nothing is executed, contacted or changed.

## Firewall changes an agent can propose and you can check

```bash
secureflow test-firewall --config config.xml --from internet --to firewall --port 443
secureflow edit-firewall --config config.xml --edits edit.json
```

An agent describes a change as typed operations and does not touch the XML. SecureFlow edits a copy
without reformatting it, shows the difference and the traffic that changes, and refuses results that
open a new exposure, lock out the administrator or have no effect. A file is written only with the hash
of the result you reviewed. For Claude Code, a hook makes sure that a person confirms.

FortiGate backups with several VDOMs, IPv6 policies, NAT and IPS sensors are supported. See the
[firewall guide](docs/firewall.md) and the [edit library](examples/firewall/README.md).

## The agent skill

SecureFlow started as an agent skill, and still ships one. The skill guides a coding agent
through threat modeling, secure implementation, review and verification, and audits the agent's
claims against independent evidence. It installs for OpenCode, Claude Code, Codex, Cursor and
GitHub Copilot:

```bash
python integrations/install.py --agent claude-code --scope project --project-dir /path/to/project
```

For Claude Code, the repository is also a plugin marketplace:

```text
/plugin install secureflow --marketplace edu-lvc/SecureFlow
```

Installation is tested for all agents. Use of the skill was tried live in Claude Code only.

## Statuses and exit codes

| Status | Meaning |
| --- | --- |
| `PASS` | The check ran and found no violation |
| `FAIL` | There is evidence of a weakness |
| `UNVERIFIED` | The available evidence cannot decide |
| `NOT_APPLICABLE` | The input has nothing this control applies to |

| Exit | Meaning |
| --- | --- |
| `0` | No failure |
| `1` | At least one failure (with `--fail-on new`: at least one new failure) |
| `2` | `UNVERIFIED` with `--fail-on unverified`, or `assess` could not read a target |
| `3` | Usage, input or execution error |
| `4` | A report or assessment is not intact, current and within its lifetime |

## Documentation

| Start | Use | Understand | Contribute |
| --- | --- | --- | --- |
| [Installation](docs/installation.md) | [Command usage](docs/usage.md) | [Architecture](docs/architecture.md) | [Developer guide](docs/development/DEVELOPER_GUIDE.md) |
| [Quick start](docs/quickstart.md), [Examples](examples/README.md) | [Configuration](docs/configuration.md) | [Security model](docs/security-model.md) | [Testing](docs/testing.md) |
| [Sample results](docs/samples/README.md) | [Integrations](docs/integrations.md), [Firewall](docs/firewall.md) | [Methodology](docs/methodology.md) | [Contributing](CONTRIBUTING.md) |
| [Troubleshooting](docs/troubleshooting.md) | [API and data formats](docs/api.md) | [Limitations](docs/limitations.md) | [Roadmap](docs/roadmap.md) |

Also: [check reference](docs/checks.md), [research and standards](docs/research.md),
[compatibility and versions](docs/compatibility.md), [changelog](CHANGELOG.md),
[security policy](SECURITY.md).

## What it does not do

SecureFlow does not prove that a system is secure. It does not scan networks, test running
applications, look up vulnerable dependencies, or certify compliance. The Wazuh, firewall and
agent integrations are tested with files and simulations, not with live systems. Read the
[limitations](docs/limitations.md) before relying on a result.

## License

MIT. See [LICENSE](LICENSE).
