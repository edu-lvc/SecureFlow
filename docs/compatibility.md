# Compatibility and versions

SecureFlow follows [semantic versioning](https://semver.org/). Version 1.0.0 means that the interfaces
below are stable. It does not mean that every integration was tried on a live system; see
[Known limitations](limitations.md).

## Stable in 1.x

| Interface | Promise |
| --- | --- |
| Commands, options and exit codes | Not removed or given another meaning |
| `secureflow.workspace/v1`, `secureflow.policy/v1`, `secureflow.agent-policy/v1`, `secureflow.claims/v1` | Files that are valid today stay valid |
| `secureflow.firewall.edit/v1` | Valid requests stay valid. New optional fields and operations may appear |
| `secureflow.assessment/v1`, `secureflow.gate.report/v1`, `secureflow.firewall.report/v1` | Fields are not removed or renamed. New fields may appear |
| Ledger and tool-call log | Entries written by 1.x can be verified by later 1.x versions |
| Check identifiers, such as `FW-RULE-003` | Not reused for something else |

Programs that read these files should ignore fields they do not know.

## Not covered

- Python modules. Use the commands.
- The local HTTP API of `serve`, the layout of HTML and Markdown reports, and messages on the terminal.
- **Results.** A minor version can add checks or judge more precisely, so the same input can get another
  result. The changelog names such changes. The assessment record names the version that was used.
- The result hash of a firewall edit. Confirm with the version that made the preview.

An interface is announced as deprecated in the changelog at least one minor version before a major
version removes it.

## Upgrade from 0.2.1

1. Run every firewall audit again. Results of 0.2.1 for port ranges, aliases, floating rules and
   isolation can be wrong, and its reports can contain parts of pre-shared keys. Delete them or restrict
   access.
2. Create remediation plans again. A plan is now bound to the hash of its configuration.
3. Prefer `edit-firewall` to `apply-firewall`.
4. Existing `scan` commands, policies and claims work without changes.

Version 0.3.0 was never released. Its changes are part of 1.0.0.

## Requirements

Python 3.9 or newer. Support for a Python version can end in a minor version after that Python version
has reached its end of life.
