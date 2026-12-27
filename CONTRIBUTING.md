# Contributing

Thank you for helping. For anything larger than a small fix, please open an issue first.

For a wrong result, the best report is a small payload, the output of `xcomguard doctor` and the
result you expected. Replace real data with made-up values.

## Setup

```bash
git clone https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard
cd wisen-airflowxcomguard
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,pandas,numpy]"
```

## Checks

```bash
ruff check . && ruff format --check .
mypy
pytest --cov
```

The tests in `tests/airflow` are skipped without Airflow. To run them, install Airflow with its
[constraints](https://airflow.apache.org/docs/apache-airflow/stable/installation/installing-from-pypi.html)
in an environment of its own, then this package with `pip install -e ".[test]"`.

## Principles

- Statements about Airflow need a test against a real version.
- A size is only called `measured` if it is exact.
- The inspection must not run code of a payload, and no value may appear in a message.
- An unexpected error in the guard must not break a task, except in strict mode.
- No new mandatory dependencies.

By contributing you agree that your work is released under the MIT License.
