# Airflow integration

There are three places for the check:

| | Covers | Change |
|---|---|---|
| [`@guard_xcom`](taskflow-integration.md) | Return value of one TaskFlow function | Decorator |
| `safe_xcom_push` | One explicit push | Function call |
| `guard_xcom_backend` | Every push: operators, returns, `ti.xcom_push` | Airflow configuration |

## safe_xcom_push

```python
from wisen_airflowxcomguard import Policies, safe_xcom_push

safe_xcom_push(task_instance=ti, key="result", value=result, policy=Policies.strict())
```

The value is validated and passed on to `ti.xcom_push(key=..., value=...)`. In strict mode, a
violation raises an exception and nothing is pushed. Exceptions of Airflow are not caught.

## guard_xcom_backend

```python
# plugins/xcom_backend.py
from airflow.sdk.bases.xcom import BaseXCom  # Airflow 2: airflow.models.xcom
from wisen_airflowxcomguard import guard_xcom_backend

GuardedXCom = guard_xcom_backend(BaseXCom, max_bytes="256KiB", mode="warn")
```

```bash
AIRFLOW__CORE__XCOM_BACKEND=xcom_backend.GuardedXCom
```

The result is a subclass of the backend that validates a value and then calls the original method:
`store_value` where the backend uses this newer hook (found in 3.4.1), otherwise `serialize_value`.
Reading and deleting are not touched. Start with `mode="warn"`: strict mode also applies to
operators whose results you do not control. Pushes through the REST API do not pass a worker's
backend and are not checked.

For Airflow's `XComObjectStorageBackend`, see [Object storage](object-storage.md).

## Behaviour in production

- In `observe` and `warn` mode, an unexpected error inside the guard is logged, and the task goes on.
- Messages are written to the logger `wisen_airflowxcomguard` and appear in the task log.
- `on_report=function` receives every report:

```python
def send_metrics(report):
    if report.size_bytes is not None:
        statsd.gauge("xcom.size", report.size_bytes)
```

## doctor

`xcomguard doctor` shows the Airflow version, the configured XCom backend, its offloading threshold
and whether pickling is enabled.

## Tested versions

2.10.5, 2.11.2, 3.0.6 and 3.4.1 on Python 3.12. The tests in `tests/airflow` compare calculated sizes
with `BaseXCom`, run a DAG with `dag.test()` and read the stored rows from the database.
