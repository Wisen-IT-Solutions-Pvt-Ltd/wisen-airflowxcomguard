"""Run a real DAG and look at what arrives in the metadata database."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import wisen_airflowxcomguard
from wisen_airflowxcomguard import AirflowSerializer
from wisen_airflowxcomguard.serializers import airflow_version

HERE = Path(__file__).parent
V2 = (airflow_version() or "").startswith("2.")


def run_dag(home, **settings):
    home.mkdir(exist_ok=True)  # Airflow 3.0 does not create it
    source = Path(wisen_airflowxcomguard.__file__).parents[1]
    environment = {
        **os.environ,
        "AIRFLOW_HOME": str(home),
        "AIRFLOW__CORE__DAGS_FOLDER": str(HERE / "dags"),
        "AIRFLOW__CORE__LOAD_EXAMPLES": "False",
        "PYTHONPATH": os.pathsep.join([str(source), str(HERE)]),
        "PYTHONIOENCODING": "utf-8",
        **settings,
    }
    done = subprocess.run(
        [sys.executable, str(HERE / "run_dag.py")],
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
        check=False,
    )
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT:")]
    assert lines, done.stdout[-3000:] + done.stderr[-3000:]
    return json.loads(lines[0].removeprefix("RESULT:")), done.stdout + done.stderr


def assert_common(result):
    states, xcoms = result["states"], result["xcoms"]
    assert states["small[-1]"] == "success"
    assert json.loads(xcoms["small[-1].return_value"])["uri"] == "s3://bucket/key"
    # Strict mode fails the task, and nothing is stored.
    assert states["blocked[-1]"] == "failed"
    assert not any(key.startswith("blocked") for key in xcoms)
    # Airflow infers multiple_outputs from the annotation through the decorator.
    assert xcoms["outputs[-1].a"] == "1" and xcoms["outputs[-1].b"] == "2"
    assert json.loads(xcoms["outputs[-1].return_value"]) == {"a": 1, "b": 2}
    assert json.loads(xcoms["pushes[-1].fine"]) == [1, 2]
    assert xcoms["pushes[-1].caught"] == "true"
    assert "pushes[-1].huge" not in xcoms
    assert [xcoms[f"mapped[{i}].return_value"] for i in (0, 1)] == ["10", "20"]


def test_decorator_and_push_helper(tmp_path):
    result, output = run_dag(tmp_path)
    assert_common(result)
    assert result["states"]["warned[-1]"] == "success"
    assert "XCOM_PAYLOAD_TOO_LARGE" in output
    # The sizes that the guard calculates are the sizes in the database.
    stored = result["xcoms"]
    import datetime

    value = {"uri": "s3://bucket/key", "at": datetime.date(2026, 1, 2)}
    size = AirflowSerializer().inspect(value, max_bytes=10_000).size_bytes
    assert len(stored["small[-1].return_value"]) == size
    assert len(stored["warned[-1].return_value"]) == 1102
    assert len(stored["unguarded[-1].return_value"]) == 5002


def test_example_dag(tmp_path):
    (tmp_path / "dags").mkdir()
    shutil.copy(HERE.parents[1] / "examples" / "taskflow_dag.py", tmp_path / "dags")
    result, _ = run_dag(tmp_path / "home", AIRFLOW__CORE__DAGS_FOLDER=str(tmp_path / "dags"))
    assert result["states"] == {"extract[-1]": "success", "report[-1]": "success"}
    assert json.loads(result["xcoms"]["report[-1].return_value"]) == "10000 orders"


def test_guarded_backend_covers_every_push(tmp_path):
    result, output = run_dag(tmp_path, AIRFLOW__CORE__XCOM_BACKEND="guarded_backends.Guarded")
    assert_common(result)
    assert result["states"]["warned[-1]"] == "failed"
    assert result["states"]["unguarded[-1]"] == "failed"
    assert not any(key.startswith("unguarded") for key in result["xcoms"])
    assert "of task unguarded" in output


@pytest.mark.skipif(os.name == "nt", reason="Airflow's object storage paths need a POSIX system")
def test_guarded_object_storage_backend(tmp_path):
    pytest.importorskip("airflow.providers.common.io.xcom.backend")
    storage = tmp_path / "storage"
    storage.mkdir()
    result, _ = run_dag(
        tmp_path / "home",
        AIRFLOW__CORE__XCOM_BACKEND="guarded_backends.GuardedStorage",
        AIRFLOW__COMMON_IO__XCOM_OBJECTSTORAGE_PATH=f"file://{storage}",
        AIRFLOW__COMMON_IO__XCOM_OBJECTSTORAGE_THRESHOLD="1000",
    )
    assert_common(result)
    # Larger than max_bytes, but the backend moves it to storage and keeps a reference.
    assert result["states"]["unguarded[-1]"] == "success"
    assert len(result["xcoms"]["unguarded[-1].return_value"]) < 1000
    assert [x.stat().st_size for x in storage.rglob("*") if x.is_file()].count(5002) == 1
