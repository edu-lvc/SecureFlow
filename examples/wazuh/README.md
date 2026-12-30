# Wazuh examples

```bash
secureflow audit-wazuh --config weak.conf  # exit 1
secureflow audit-wazuh --config hardened.conf
secureflow wazuh-rules --base-id 100600
```

| Setting | `weak.conf` | `hardened.conf` |
| --- | --- | --- |
| Syslog listener | Accepts any source | Removed |
| Agent enrollment | Without password | With password |
| Vulnerability detection | Off | On |
| Indexer | HTTP | HTTPS |
| JSON archive | Off | On; plan disk space |

The last command prints rules for results that you export with `secureflow export --format wazuh`. The
files are synthetic and were not loaded in a manager.
