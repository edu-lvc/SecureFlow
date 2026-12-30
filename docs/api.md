# API and data formats

## Local HTTP API

`secureflow serve` provides the API that its console uses. It is for local automation. It is not
versioned separately and may change between minor versions.

- Base address: `http://127.0.0.1:<port>`
- Header on every `/api/` request: `X-SecureFlow-Token: <token>`, the value after `#token=` in the
  printed address
- Errors: `{"error": "<message>"}`

| Method and path | Result |
| --- | --- |
| `GET /api/state` | Workspace, history (newest first), ledger problems and the latest assessment |
| `GET /api/checks` | Infrastructure and agent check catalog |
| `GET /api/assessments/{id}` | `{"record": …, "verification": …}` |
| `GET /api/assessments/{id}/export?format=html` | Download; also `markdown`, `sarif`, `json`, `wazuh` |
| `GET /api/compare?base={id}&head={id}` | New, resolved and unchanged findings |
| `POST /api/assessments` | Runs an assessment. Body `{}` or `{"profile": "name"}`. Returns 201 and the id |

| Status | Reason |
| --- | --- |
| 400 | Invalid request or workspace |
| 401 | Missing or wrong token |
| 403 | Unexpected Host or Origin, or the console is read-only |
| 404 | Unknown path or assessment |
| 409 | An assessment is already running |
| 413 | Body larger than 64 KiB |

```bash
curl -s -H "X-SecureFlow-Token: $TOKEN" http://127.0.0.1:8765/api/state
```

## Assessment record: `secureflow.assessment/v1`

Printed by `secureflow assess --json` and stored in `.secureflow/assessments/`.

| Field | Content |
| --- | --- |
| `id` | `SFA-<UTC time>-<random>` |
| `created_at`, `expires_at` | ISO 8601, UTC |
| `tool`, `workspace`, `profile`, `method` | Context of the run |
| `policy` | Path, hash and size of the accepted-risk policy, or `null` |
| `summary` | `overall_status`, `status_counts` (controls), `severity_counts`, `finding_count` (failed), `review_count`, `suppressed_count`, `error_count` |
| `targets[]` | See below |
| `result_sha256` | Hash of tool, workspace, profile and targets, without times |

| Target field | Content |
| --- | --- |
| `id`, `kind`, `path`, `status` | Identity and result |
| `error` | Why the target could not be evaluated, or `null` |
| `controls[]` | `id`, `title`, `status`, `reason`, `checks[]` with evidence |
| `findings[]`, `suppressed_findings[]` | `rule_id`, `severity`, `confidence`, `result`, `message`, `remediation`, references, `fingerprint`, `evidence` |
| `sources[]` | `path`, `sha256`, `size` of every input |
| `limitations[]`, `warnings[]`, `details` | Context from the auditor |

## Ledger entry

One JSON object per line in `.secureflow/ledger.jsonl`: `seq`, `id`, `created_at`, `profile`,
`overall_status`, `finding_count`, `review_count`, `record_sha256`, `prev`, `hash` and, with a key,
`signature`.

`hash` is the SHA-256 of the canonical JSON of the entry without `hash` and `signature` (sorted
keys, no spaces). `prev` is the hash of the previous entry, or 64 zeros. `signature` is the
HMAC-SHA256 of `hash`.

## Tool-call log

JSON lines with `tool`, `input`, `session`, `cwd`, `ts`, `seq`, `prev` and `hash`. Optional:
`decision` (`denied` calls are not evaluated), `approval` (`human` or `auto`) and
`credential_redacted`. Logs of other tools can be evaluated if they have `tool` (or `tool_name`)
and `input` (or `tool_input`). Without hashes, their integrity is `UNVERIFIED`.

## Export formats

| Format | Use |
| --- | --- |
| `html` | Self-contained report for people |
| `markdown` | Tickets and reviews |
| `sarif` | SARIF 2.1.0, with fingerprints for code scanning |
| `json` | The record itself |
| `wazuh` | One event per finding and one per assessment, without excerpts |

`secureflow scan` keeps its own report format, `secureflow.gate.report/v1`. See the
[JSON schema](../skill/secureflow/scripts/secureflow_gate/schema/report.schema.json).
