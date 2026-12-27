# Limitations

## Sizes

- Airflow has no universal XCom size limit, and this package does not know the limits of your
  database.
- The calculated size is that of the JSON text. The size on disk differs, for example with `JSONB`,
  compression or pickling.
- The size of DataFrames, Pydantic models, Kubernetes objects and objects with a `serialize` method
  is unknown by default. The inspection is then incomplete, and strict mode rejects the payload
  unless `fail_on_incomplete=False`.
- Integers with thousands of digits are estimated or rejected, like in Python's own conversion.

## Coverage

- `@guard_xcom` sees only return values. `guard_xcom_backend` sees all pushes from tasks, but not
  those through the REST API.
- An inspection that is incomplete cannot guarantee that a payload is valid.
- A payload that another thread changes during the inspection can give a wrong result.
- Serialization is checked, but not whether a later task can load the value: Airflow loads custom
  classes only if they are allowed in its configuration.

## Heuristics

- The detection of credentials has false positives and misses.
- Base64 is recognized by the look of the first characters.
- The linter knows common names such as `read_csv` or `fetchall`. It does not follow calls to other
  functions, and it does not know types.

## Audit

- Airflow's REST API has no sizes, so a live audit cannot find large values.

## Tests

- The Airflow tests ran on Windows with stand-ins for a few POSIX modules, with Python 3.12, SQLite
  and `dag.test()`. Executors, other databases and Airflow versions between the tested ones were not
  covered.
- One test, a complete DAG run with the object storage backend, needs a POSIX system. The backend
  itself was tested directly in all four versions.

## Not planned

Automatic cleanup, uploads or compression, a dashboard, and an XCom storage of its own.
