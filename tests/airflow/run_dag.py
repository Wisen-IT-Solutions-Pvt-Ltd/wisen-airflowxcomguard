"""Run a DAG with Airflow's ``dag.test()`` and print task states and stored XComs as JSON."""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import posix_shim

posix_shim.install()

from airflow.utils.db import initdb  # noqa: E402

import airflow  # noqa: E402

V2 = airflow.__version__.startswith("2.")


def main() -> None:
    initdb()
    from airflow.utils.session import create_session
    from sqlalchemy import inspect, text

    folder = os.environ["AIRFLOW__CORE__DAGS_FOLDER"]
    if V2:
        from airflow.models.dagbag import DagBag

        bag = DagBag(folder, include_examples=False)
        bag.sync_to_db()
    else:
        from airflow.dag_processing.bundles.manager import DagBundlesManager

        with create_session() as session:
            DagBundlesManager().sync_bundles_to_db(session=session)
        try:
            from airflow.dag_processing.dagbag import DagBag, sync_bag_to_db
        except ImportError:
            from airflow.models.dagbag import DagBag

            bag = DagBag(folder)
            bag.sync_to_db("dags-folder", None)
        else:
            bag = DagBag(folder)
            sync_bag_to_db(bag, "dags-folder", None)
    if bag.import_errors:
        raise SystemExit(str(bag.import_errors))
    next(iter(bag.dags.values())).test()
    with create_session() as session:
        columns = {x["name"] for x in inspect(session.connection()).get_columns("task_instance")}
        # Airflow 3.4 moved XComs to a table that belongs to the task attempt.
        index = "map_index" if "map_index" in columns else "region_index"
        source = "xcom"
        if inspect(session.connection()).has_table("xcom_v2"):
            source = "xcom_v2 x join task_instance t on t.id = x.task_instance_id"
        states = session.execute(text(f"select task_id, {index}, state from task_instance"))
        result = {"states": {f"{task}[{index}]": state for task, index, state in states}}
        rows = session.execute(text(f"select task_id, {index}, key, value from {source}"))
        result["xcoms"] = {
            f"{task}[{index}].{key}": (value.decode() if isinstance(value, bytes) else str(value))
            for task, index, key, value in rows
        }
    print("RESULT:" + json.dumps(result))


main()
