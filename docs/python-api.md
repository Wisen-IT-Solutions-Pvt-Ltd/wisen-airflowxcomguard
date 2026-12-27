# Python API

All names are imported from `wisen_airflowxcomguard`.

## XComGuard

`XComGuard(policy=None, *, serializer=None, rules=(), config=None, on_rule_error="report", **options)`

`options` are the fields of [`XComPolicy`](policies.md).

| Method | Result |
|---|---|
| `inspect(value, multiple_outputs=False)` | `InspectionReport`; never raises for a violation |
| `validate(value, multiple_outputs=False)` | Same report, after applying the mode |
| `enforce(report, label="")` | Applies the mode to an existing report |
| `inspect_mapping(values, estimated_output_bytes_per_task=None)` | Report on the input of `expand()` |
| `register_rule(rule)` | Adds a [custom rule](custom-rules.md) |

A guard can be used for many payloads and by several threads.

## InspectionReport

| Attribute | Content |
|---|---|
| `is_valid` | Nothing blocking was found and the inspection was complete |
| `status` | `valid`, `warning`, `invalid` or `incomplete` |
| `should_block` | Whether strict mode rejects the payload |
| `size_bytes`, `measurement_type` | Serialized size and how it was obtained |
| `size_limit`, `percent_of_limit` | The maximum that applies, and the share used |
| `findings`, `blocking_findings` | `Finding` objects, the most serious first |
| `serialization` | `SerializationResult` |
| `metrics` | `PayloadMetrics`: values, depth, largest collection, projected volume |
| `offloaded` | Whether the backend is expected to keep the value in object storage |
| `inspection_complete` | `False` if a limit was reached or a size is unknown |

Methods: `to_dict()`, `to_json()`, `to_text()`, `to_markdown()`, `breakdown()`, `top_contributors()`.
The same payload and policy always give the same report. JSON reports have a `schema_version`.

## Finding

`rule_id`, `severity`, `path`, `message`, `recommendation` (with `action` and `text`), `object_type`,
`details`, `heuristic`.

## Airflow

- `guard_xcom`, `safe_xcom_push`, `guard_xcom_backend`, `detect_backend`: see
  [Airflow integration](airflow-integration.md).

## Tests

`assert_xcom_safe(value, guard=None, **options)` raises an `AssertionError` with the report.

## Other

- `XComReference`, `redact_uri`: see [Object storage](object-storage.md).
- `XComAuditor`, `audit_entries`, `parse_snapshot`: see [Auditing](auditing.md).
- `parse_size("48KiB")`, `format_size(49152)`.

## Exceptions

```text
XComGuardError
├── XComConfigurationError      also a ValueError
├── XComAuditError
│   └── XComAuditConnectionError
└── XComPolicyViolation         .report, .findings
    ├── XComPayloadTooLargeError
    ├── XComSerializationError
    │   └── XComUnsupportedTypeError
    ├── XComSensitiveDataError
    └── XComInspectionLimitError
```

The class follows from the first blocking finding. To handle all violations, catch
`XComPolicyViolation`.
