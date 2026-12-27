# Auditing stored XComs

The audit reads metadata only. It never requests, loads or deletes values.

## From a file

```bash
xcomguard audit --snapshot xcom_metadata.json --max-bytes 48KiB --fail-on error
```

```json
{"entries": [
  {"dag_id": "sales", "run_id": "r1", "task_id": "extract", "key": "return_value",
   "map_index": -1, "timestamp": "2026-12-01T02:00:00Z", "size_bytes": 812345}
]}
```

`dag_id`, `task_id` and `key` are required. A plain list, or the answer of Airflow's REST API
(`xcom_entries`), works as well. If an entry contains a `value`, it is ignored.

### Creating the file

Airflow's REST API does not provide sizes, so ask the metadata database with a read-only account. The
column and table differ by version:

| Airflow | Table | Size in PostgreSQL |
|---|---|---|
| 2.10, 2.11 | `xcom` | `octet_length(value)` |
| 3.0 | `xcom` | `octet_length(value::text)` |
| 3.4 | `xcom_v2`, joined with `task_instance` | `octet_length(value::text)` |

```sql
-- Airflow 3.4
SELECT t.dag_id, t.run_id, t.task_id, t.region_index AS map_index, x.key, x.timestamp,
       octet_length(x.value::text) AS size_bytes
FROM xcom_v2 x JOIN task_instance t ON t.id = x.task_instance_id;
```

The tables are internal to Airflow and can change. Their names were checked with the versions above
on SQLite, the PostgreSQL functions were not. Since 3.4, every attempt of a task keeps its own XComs.

## From the REST API

```bash
export XCOMGUARD_AIRFLOW_TOKEN=...
xcomguard audit --base-url https://airflow.example.com --dag-id sales --run-id manual__2026-12-01
```

```python
from wisen_airflowxcomguard import XComAuditor

report = XComAuditor("https://airflow.example.com", token="...").scan("sales", "manual__2026-12-01")
```

For basic authentication in Airflow 2, use `username` and `password`. The auditor sends `GET`
requests to `/version` and to the list of XComs, page by page up to `max_entries`. It uses only the
standard library, checks certificates and does not follow redirects.

Because sizes are missing, this shows only the number of entries, keys, mapped instances, times and
suspicious key names. An unknown run gives an empty report, because Airflow answers with an empty
list.

## Findings

| Rule | Meaning |
|---|---|
| `XCOM_AUDIT_LARGE_ENTRY` | Recorded size over `max_bytes` |
| `XCOM_AUDIT_MANY_ENTRIES` | One run of a task has more than `--max-entries-per-task` entries |
| `XCOM_AUDIT_REPEATED_WRITE` | The same key several times for one task instance |
| `XCOM_AUDIT_POTENTIAL_SECRET` | The name of a key suggests a credential |
| `XCOM_AUDIT_SIZE_UNKNOWN` | Entries without a size |

Airflow replaces a value that is pushed again, so repeated writes are only reported if the file
itself contains several entries. They are never inferred from the number of rows.
