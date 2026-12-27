"""Tests against an installed Airflow. They are skipped where it is missing.

Airflow does not support Windows. There, stand-ins for a few POSIX modules are installed so that
the tests can run on a developer's machine.
"""

import os
import sys
import tempfile
from pathlib import Path

import pytest

from wisen_airflowxcomguard.serializers import airflow_version

sys.path.insert(0, str(Path(__file__).parent))
HAS_AIRFLOW = airflow_version() is not None  # does not import Airflow yet

if HAS_AIRFLOW:
    # Airflow reads these when it is imported, so a fixture would be too late.
    os.environ["AIRFLOW_HOME"] = tempfile.mkdtemp(prefix="xcomguard-airflow-")
    os.environ["AIRFLOW__CORE__LOAD_EXAMPLES"] = "False"
    import posix_shim

    posix_shim.install()


def pytest_collection_modifyitems(items):
    here = Path(__file__).parent
    for item in items:
        if here in Path(item.fspath).parents:
            item.add_marker(pytest.mark.airflow)
            if not HAS_AIRFLOW:
                item.add_marker(pytest.mark.skip(reason="Apache Airflow is not installed"))
