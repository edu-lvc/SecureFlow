# Workspace example

One `secureflow.json` for a company with two locations, a campus and an agent. It uses the files of
the other examples, so its targets have `"external": true`. In your project, keep the inputs below the
workspace and leave that out.

```bash
secureflow assess  # exit 1
secureflow assess --profile firewalls  # exit 1
secureflow assess --profile release
secureflow history
secureflow verify
secureflow export --format html --output report.html
secureflow export --format sarif --output report.sarif
```

- `campus-office` and `campus-plant` are two VDOMs of the same FortiGate backup.
- [accepted-risks.json](accepted-risks.json) accepts one finding of `office-fw` until a date. It stays
  visible in every report and counts again afterwards.
- `verify` answers for the newest assessment. Change an input and run it again: the result becomes
  `STALE`.

Results are stored in `.secureflow`, which Git ignores. Use `secureflow serve --open` to browse them.
