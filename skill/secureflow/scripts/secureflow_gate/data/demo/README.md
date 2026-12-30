# SecureFlow demo workspace

Everything in this directory is synthetic. The hosts, addresses, credentials and people do not
exist, and the agent activity was scripted by `secureflow demo`; no AI agent was run.

The demo stored two assessments: the first of a deliberately weak setup, the second after the
weaknesses were corrected.

```bash
secureflow history
secureflow compare
secureflow verify
secureflow export --format html --output report.html
secureflow serve --open
```

Change any input file, for example `infrastructure/pfsense.xml`, and run `secureflow verify`
again. The newest result becomes STALE because its evidence no longer matches the input.
