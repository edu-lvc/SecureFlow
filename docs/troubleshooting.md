# Troubleshooting

| Message or symptom | Cause | Solution |
| --- | --- | --- |
| `No workspace configuration at secureflow.json` | No workspace in this directory | Run `secureflow init`, or pass `--workspace <file>` |
| `… is outside the workspace` | A target path leaves the workspace directory | Move the file, or add `"external": true` to the target |
| `unknown keys for …` | Typing error, or a key of another target kind | Compare with [configuration](configuration.md) |
| Target shows `Not evaluated: …` | Missing or malformed input | Fix the input named in the message; exit code is 2 |
| Verdict `STALE` right after `assess` | An assessed file changes constantly, such as an active log | Assess a copy, or accept that a live log is always newer |
| Verdict `STALE` without a change | Another target path, another policy, or converted line endings | Assess again |
| Verdict `EXPIRED` earlier than expected | An accepted risk ended | Renew the acceptance or fix the finding, then assess |
| Verdict `TAMPERED` | A record or ledger line differs from what was written | Restore `.secureflow` from a backup, or move it away and start a new history |
| `The entry has no signature although a signing key is configured` | The assessment is older than the key | Assess again with the key set |
| `The baseline … cannot be used` | The stored baseline fails verification | See `TAMPERED` |
| `Could not lock …` | Another process is writing, or one was interrupted | If no SecureFlow process is running, delete the named `.lock` file |
| Agent calls are blocked by the hook | The log cannot be written, or its last line is damaged | Read the hook error; move the damaged log away and keep it for review |
| Hook error, but calls continue | Wrong command line (exit 3) or `secureflow` not found | Run the command from the [example](integrations.md#record-tool-calls) by hand |
| Console: `Open the address printed by 'secureflow serve'` | The token is missing or the server was restarted | Open the newly printed address |
| Console: address already in use | Another program uses the port | `secureflow serve --port 0` |
| A false finding | Pattern checks do not know your intent | Accept it with a reason and a date, and report it with a minimal example |

`secureflow checks --id AGT-PERM-002` explains a check. `secureflow explain --rule SF-INJ-001` does
the same for application rules.

To start over, move `.secureflow/` away. It is the only state SecureFlow keeps.
