# Rules

| Rule | Severity | Reported for |
|---|---|---|
| `XCOM_PAYLOAD_TOO_LARGE` | error | Payload over `max_bytes` |
| `XCOM_PAYLOAD_WARNING` | warning | Payload over `warning_bytes` |
| `XCOM_SERIALIZATION_FAILED` | error | Functions, classes, connections, locks, reserved keys, failures of a custom serializer |
| `XCOM_UNSUPPORTED_TYPE` | error | Data types the serializer does not know |
| `XCOM_CIRCULAR_REFERENCE` | error | A structure that contains itself. The same object in two places is fine |
| `XCOM_MAX_DEPTH_EXCEEDED` | error | Nesting over `max_depth` |
| `XCOM_LARGE_COLLECTION` | warning | More items than allowed |
| `XCOM_LARGE_STRING` | warning | Text over `max_string_bytes`, with a hint for Base64 |
| `XCOM_LARGE_BINARY` | error | Binary object over `max_binary_bytes` |
| `XCOM_DATAFRAME_DETECTED` | warning | pandas, Polars, PyArrow, Spark and similar tables |
| `XCOM_NUMPY_ARRAY_DETECTED` | warning | NumPy arrays |
| `XCOM_POTENTIAL_SECRET` | warning | Possible credentials (heuristic) |
| `XCOM_NON_FINITE_NUMBER` | warning, error for `json` | NaN and infinity |
| `XCOM_INVALID_DICTIONARY_KEY` | error, or warning if Airflow converts the key | Keys such as tuples |
| `XCOM_KEY_TYPE_LOST` | info | Numbers as keys: `{1: "a"}` comes back as `{"1": "a"}` |
| `XCOM_GENERATOR_DETECTED` | error | Generators and iterators. They are not consumed |
| `XCOM_FILE_HANDLE_DETECTED` | error | Open files. They are not read |
| `XCOM_MAPPING_LIMIT_EXCEEDED` | error | More items than `max_mapping_items` |
| `XCOM_AGGREGATE_SIZE_WARNING` | warning | Volume of `multiple_outputs` or mapped tasks |
| `XCOM_INSPECTION_TRUNCATED` | warning | `max_nodes` or `max_inspection_bytes` was reached |
| `XCOM_SIZE_UNKNOWN` | warning | A part whose size cannot be determined |
| `XCOM_RULE_ERROR` | warning | A custom rule raised an exception |

For each rule and kind of problem, the first 10 places are listed and the others counted.

The audit uses `XCOM_AUDIT_LARGE_ENTRY`, `XCOM_AUDIT_MANY_ENTRIES`, `XCOM_AUDIT_REPEATED_WRITE`,
`XCOM_AUDIT_POTENTIAL_SECRET` and `XCOM_AUDIT_SIZE_UNKNOWN`. The linter uses the rules above, plus
`XCOM_DECORATOR_ORDER` and `XCOM_LINT_SYNTAX`.
