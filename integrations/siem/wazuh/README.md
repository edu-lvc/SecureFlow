# Sigma to Wazuh converter

Converts the Sigma rules that SecureFlow generates into Wazuh rule drafts. Review them before use.

To send assessment **results** to Wazuh, use `secureflow export --format wazuh` and
`secureflow wazuh-rules` instead. See [integrations](../../../docs/integrations.md#wazuh).

## Usage

```bash
python integrations/siem/wazuh/sigma-to-wazuh.py --sigma-out sigma-rules --out wazuh-rules.xml --base-id 100700
```

- Rules get numeric ids from `--base-id` (default 100700, allowed 100000 to 119000). Make sure they
  are free. The Sigma id stays in the description.
- Sigma wildcards become case-insensitive PCRE2 expressions.
- MITRE ATT&CK techniques are kept.

Test the file with `wazuh-logtest` on a test manager before you copy it to `/var/ossec/etc/rules/`.

## Limitations

- The Sigma condition is kept only as a comment. All fields of a rule must match, which differs from
  conditions with `or` or `not`.
- Field names are not mapped to the names of Wazuh decoders.
- Only the subset of YAML that SecureFlow writes is read.
- The output is tested as XML, not in a Wazuh manager.
