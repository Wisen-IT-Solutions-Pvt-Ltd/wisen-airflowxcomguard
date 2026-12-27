"""pandas, NumPy, attrs and Pydantic. Each part is skipped if the library is missing."""

import subprocess
import sys

import pytest

from wisen_airflowxcomguard import XComGuard


def test_package_imports_nothing_optional():
    code = (
        "import sys, wisen_airflowxcomguard\n"
        "names = {'airflow', 'pandas', 'numpy', 'attr', 'pydantic', 'requests', 'httpx'}\n"
        "assert not names & set(sys.modules), names & set(sys.modules)"
    )
    path = [*sys.path]
    subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path[:] = {path!r}\n{code}"], check=True
    )


def test_dataframe():
    pd = pytest.importorskip("pandas")
    frame = pd.DataFrame({"a": range(1000), "b": ["x"] * 1000})
    report = XComGuard(serializer="airflow").inspect({"frame": frame})
    finding = next(x for x in report.findings if x.rule_id == "XCOM_DATAFRAME_DETECTED")
    assert (finding.details["rows"], finding.details["columns"]) == (1000, 2)
    assert finding.details["memory_bytes"] >= 16_000
    assert finding.path == "$.frame"
    # Airflow can serialize it, but that is not tried out.
    assert report.status.value == "incomplete"
    assert report.serialization.success is None
    report = XComGuard(serializer="json").inspect(frame)
    assert not report.is_valid
    off = XComGuard(serializer="json", detect_dataframes=False).inspect(frame)
    assert [x.rule_id for x in off.findings] == ["XCOM_UNSUPPORTED_TYPE"]
    series = XComGuard(serializer="airflow").inspect(frame["a"])
    assert {x.rule_id for x in series.findings} == {
        "XCOM_DATAFRAME_DETECTED",
        "XCOM_UNSUPPORTED_TYPE",
    }


def test_numpy():
    np = pytest.importorskip("numpy")
    report = XComGuard(serializer="airflow").inspect({"m": np.zeros((10, 20))})
    finding = next(x for x in report.findings if x.rule_id == "XCOM_NUMPY_ARRAY_DETECTED")
    assert finding.details == {
        "shape": [10, 20],
        "dtype": "float64",
        "items": 200,
        "buffer_bytes": 1600,
    }
    assert report.serialization.success is False
    objects = XComGuard(serializer="json").inspect(np.array([object()]))
    assert any("arbitrary Python objects" in x.message for x in objects.findings)
    assert XComGuard(serializer="airflow").inspect([np.int64(5), np.bool_(True)]).is_valid
    json_report = XComGuard(serializer="json").inspect([np.int64(5)])
    assert json_report.findings[0].rule_id == "XCOM_UNSUPPORTED_TYPE"
    assert XComGuard(serializer="json").inspect(np.float64(1.5)).size_bytes == 3


def test_attrs_and_pydantic():
    attr = pytest.importorskip("attr")
    pydantic = pytest.importorskip("pydantic")

    @attr.define
    class Point:
        x: int
        _hidden: list

    class Model(pydantic.BaseModel):
        x: int

    report = XComGuard(serializer="airflow").inspect(Point(1, [len]))
    assert report.findings[0].path == "$._hidden[0]"
    assert XComGuard(serializer="airflow").inspect(Point(1, [])).is_valid
    report = XComGuard(serializer="airflow").inspect(Model(x=1))
    assert report.findings[0].rule_id == "XCOM_SIZE_UNKNOWN"
