# SecureFlow in Rust

A port of the `secureflow` command line to Rust. It has the same commands, options, exit codes,
reports and file formats as the Python package in `skill/secureflow/scripts/secureflow_gate`, and
both can work on the same workspace: each one continues and verifies the ledger of the other.

It is one executable without a runtime. The Python package stays the reference: the rules, the
schemas, the demo and the web page are read from it when the crate is compiled, so both must be at
the same version.

## Build and use

```text
cd rust
cargo build --release
target/release/secureflow version
```

Use the executable in the place of the Python command. For the approval hook of a coding agent,
`secureflow guard-firewall --print-settings` prints settings that call this executable.

## What is not ported

| Script | Reason |
| --- | --- |
| `integrations/install.py` | It copies the Python skill, which needs Python anyway |
| `integrations/siem/wazuh/sigma-to-wazuh.py` | A separate converter that is not part of the command line |
| `tools/*.py` | They generate documentation from the Python package |

## Dependencies

| Crate | Why |
| --- | --- |
| `fancy-regex` | The rules use look-ahead and look-behind, which `regex` does not have |
| `sha2` | Hashes of evidence, reports and the ledger |
| `chrono` | Calendar arithmetic and the local date |
| `getrandom` | Assessment ids, probe markers and the token of the web console |

JSON, XML, FortiOS, TOML, HTTP and the command line are parsed by this crate, because their results
and messages have to match the reference.

## Checks

The tests compare the executable with the Python package, so they need Python 3.9 or later.

```text
cargo build
python tests/parity.py --fuzz 20          # the same commands with both programs
python tests/interop.py                   # each program continues the history of the other
python tests/python_suite.py              # the command-line tests of the repository, unchanged
```

`parity.py` compares exit codes, output and every written file. Fixed cases cover each command, the
fixtures and all the examples; the other groups build configurations, edit requests, source files,
logs and workspaces at random. A difference prints its case: repeat it with `--only fortigate_edit
--seed 1036 --fuzz 1`. Add `--release` to test the release build.

## Deliberate differences

- Files are written with LF on every system. On Windows the Python version writes some with CRLF.
- Output is always UTF-8, and messages of the operating system are in English.
- An error inside an edit operation always names the operation.
- A hook call that is not a JSON object is refused with a message instead of a traceback.
- `generate-sigma` on a report that is not an object exits with 3. The reference crashes.
- An internal error exits with 3, and with 2 in the hook, so it never looks like a passed check.
- Source lines end only at a line feed. The reference counts form feeds and other separators in some
  places, and then reports wrong lines.
- Text outside the root element of an XML file is reported where it starts. The reference sometimes
  names a later column. Both reject the file.
- The web console answers malformed requests and unsupported methods with a JSON error.
