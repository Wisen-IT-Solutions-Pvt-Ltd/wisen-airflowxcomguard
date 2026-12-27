# Getting started

```bash
pip install wisen-airflowxcomguard
```

Install it in the environment of your Airflow workers and DAG processor. For checks on your own
computer or in CI, Airflow is not needed.

## 1. Look at a payload

```python
from wisen_airflowxcomguard import XComGuard

report = XComGuard().inspect({"rows": list(range(20_000)), "source": "sales"})
print(report.to_text())
print(report.breakdown())
```

Or on the command line: `xcomguard inspect payload.json --breakdown`.

## 2. Search your DAGs

```bash
xcomguard lint dags/
```

## 3. Guard the tasks, first with warnings

```python
@task
@guard_xcom(max_bytes="48KiB")
def extract(): ...
```

Violations appear in the task log, and the task continues.

## 4. Enforce

Set `mode="strict"` for the task, or `XCOMGUARD_MODE=strict` for all guards that do not set a mode
themselves. A violation then fails the task before anything is stored. Note that Airflow retries a
failed task, although the same payload will fail again.

## What to do about a large payload

1. Return only what the next task needs, such as an ID, a count or a path.
2. Write the data to storage and return an [`XComReference`](object-storage.md).
3. If many tasks need it, use Airflow's object storage XCom backend.
