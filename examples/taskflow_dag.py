"""DAG with guarded tasks. Copy it to the DAG folder of Airflow 2.10+ or 3."""

import datetime
import json
import tempfile
from pathlib import Path

try:
    from airflow.sdk import dag, task
except ImportError:  # Airflow 2
    from airflow.decorators import dag, task

from wisen_airflowxcomguard import XComReference, guard_xcom


@dag(start_date=datetime.datetime(2026, 1, 1), schedule=None, catchup=False)
def guarded_orders():
    @task
    @guard_xcom(max_bytes="48KiB", mode="strict")
    def extract() -> dict:
        orders = [{"id": number, "amount": 1.5} for number in range(10_000)]
        # A local file stands in for object storage. It only works if all tasks share a disk.
        file = Path(tempfile.gettempdir(), "guarded_orders.json")
        file.write_text(json.dumps(orders), encoding="utf-8")
        return XComReference(file.as_uri(), format="json", row_count=len(orders)).to_dict()

    @task
    @guard_xcom  # warns, but never fails the task
    def report(row_count: int):
        return f"{row_count} orders"

    report(extract()["row_count"])


guarded_orders()
