"""Unit test for a task function. Run it with pytest."""

from wisen_airflowxcomguard import assert_xcom_safe


def summarize(orders):  # in a DAG, this function has the @task decorator
    return {"orders": len(orders), "total": sum(orders)}


def test_summary_is_small():
    assert_xcom_safe(summarize(range(100_000)), max_bytes="4KiB", serializer="airflow")
