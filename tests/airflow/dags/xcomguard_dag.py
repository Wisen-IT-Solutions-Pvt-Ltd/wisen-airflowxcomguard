"""DAG for the tests: guarded, blocked, mapped and asynchronous tasks."""

import datetime

try:
    from airflow.sdk import dag, get_current_context, task
except ImportError:
    from airflow.decorators import dag, task
    from airflow.operators.python import get_current_context

from wisen_airflowxcomguard import XComPolicyViolation, guard_xcom, safe_xcom_push


@dag(start_date=datetime.datetime(2026, 1, 1), schedule=None, catchup=False)
def xcomguard_dag():
    @task
    @guard_xcom(max_bytes="1KiB", mode="strict")
    def small():
        return {"uri": "s3://bucket/key", "at": datetime.date(2026, 1, 2)}

    @task(trigger_rule="all_done")
    @guard_xcom(max_bytes="1KiB", mode="strict")
    def blocked():
        return list(range(1000))

    @task(trigger_rule="all_done")
    @guard_xcom(max_bytes="1KiB", mode="warn")
    def warned():
        return "x" * 900 + "y" * 200

    @task(trigger_rule="all_done")
    @guard_xcom(mode="strict")
    def outputs() -> dict[str, int]:
        return {"a": 1, "b": 2}

    @task(trigger_rule="all_done")
    def pushes():
        ti = get_current_context()["ti"]
        safe_xcom_push(ti, "fine", [1, 2], mode="strict")
        try:
            safe_xcom_push(ti, "huge", "x" * 5000, max_bytes="1KiB", mode="strict")
        except XComPolicyViolation:
            safe_xcom_push(ti, "caught", True)

    @task(trigger_rule="all_done")
    @guard_xcom(mode="strict")
    def mapped(number):
        return number * 10

    @task(trigger_rule="all_done")
    def unguarded():
        return "z" * 5000

    first, second = small(), blocked()
    first >> second >> warned() >> outputs() >> pushes() >> mapped.expand(number=[1, 2])
    second >> unguarded()


xcomguard_dag()
