"""Validate explicit pushes. In a task, ``ti`` is the task instance from the context."""

from wisen_airflowxcomguard import XComPolicyViolation, safe_xcom_push


class FakeTaskInstance:
    """Stands in for Airflow's task instance, so that the example runs anywhere."""

    def xcom_push(self, key, value):
        print(f"stored: {key}")


ti = FakeTaskInstance()
safe_xcom_push(task_instance=ti, key="row_count", value=1200, mode="strict")
try:
    safe_xcom_push(task_instance=ti, key="rows", value=list(range(50_000)), mode="strict")
except XComPolicyViolation as error:
    print(f"not stored: {error}")
