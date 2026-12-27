# Changelog

## 0.1.0

First release.

- Inspection of XCom payloads: exact serialized size, unsupported types, cycles, nesting, large
  collections, texts and binary objects, DataFrames, NumPy arrays and possible credentials
- Serialization rules of JSON, Airflow 2 and Airflow 3, and custom strategies
- `observe`, `warn` and `strict` modes, policies with presets, TOML and environment configuration
- `guard_xcom`, `safe_xcom_push` and `guard_xcom_backend`
- Size breakdown, dynamic task mapping projection, storage references
- Custom rules, `on_report` callback, `assert_xcom_safe` for tests
- Audit of XCom metadata from a file or the REST API
- `xcomguard` command with a linter for DAG files
