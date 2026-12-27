"""The calculated size and verdict must match what the installed Airflow really does."""

import collections
import dataclasses
import datetime
import decimal
import enum
import json
import uuid

import pytest

from wisen_airflowxcomguard import (
    AirflowSerializer,
    MeasurementType,
    XComConfigurationError,
    XComGuard,
    XComPayloadTooLargeError,
    detect_backend,
    guard_xcom_backend,
)
from wisen_airflowxcomguard.serializers import airflow_version

V2 = (airflow_version() or "").startswith("2.")


@dataclasses.dataclass
class Order:
    number: int
    tags: tuple = ()


@dataclasses.dataclass
class Outer:
    order: Order
    when: datetime.date


class Plain:
    pass


class Color(enum.Enum):
    RED = "red"


class Level(str, enum.Enum):
    HIGH = "high"


class WithHook:
    def __init__(self, data):
        self.data = data

    def serialize(self):
        return self.data


Pair = collections.namedtuple("Pair", "a b")


def stored_size(value):
    """Return the length of the JSON that the default backend stores."""
    if V2:
        from airflow.models.xcom import BaseXCom

        return len(BaseXCom.serialize_value(value))
    from airflow.sdk.bases.xcom import BaseXCom

    return len(json.dumps(BaseXCom.serialize_value(value)).encode())


UTC = datetime.timezone.utc
VALUES = {
    "none": None,
    "text": 'é "quoted" \U0001f600',
    "numbers": [1, 2.5, -(10**30), True, None, float("nan"), float("inf")],
    "nested": {"a": {"b": [1, {"c": "d"}]}, "e": []},
    "long list": list(range(5000)),
    "tuple": (1, 2, "x"),
    "nested tuple": {"a": (1, (2, 3))},
    "namedtuple": Pair(1, 2),
    "nested namedtuple": [Pair(1, 2)],
    "set": {"s": {5, 6}},
    "tuple in set": {(1, 2)},
    "frozenset": frozenset([1]),
    "naive datetime": datetime.datetime(2026, 1, 2, 3, 4, 5, 678),
    "datetime": [datetime.datetime(2026, 1, 2, tzinfo=UTC)],
    "date": datetime.date(2026, 1, 2),
    "time": datetime.time(1),
    "timedelta": datetime.timedelta(days=1, microseconds=5),
    "decimal": {"d": decimal.Decimal("1.50"), "e": decimal.Decimal(7)},
    "uuid": uuid.UUID(int=5),
    "dataclass": Order(1, ("a", "b")),
    "nested dataclass": [Outer(Order(1, ("x",)), datetime.date(2026, 1, 2))],
    "text enum": [Level.HIGH],
    "enum": Color.RED,
    "int keys": {1: 2, None: 3, 2.5: 4, False: 5},
    "date key": {datetime.date(2026, 1, 2): 1},
    "tuple key": {(1, 2): 3},
    "bytes": b"ab",
    "function": len,
    "plain object": Plain(),
    "complex": 1j,
    "deque": collections.deque([1]),
    "ordered": collections.OrderedDict(a=(1,)),
    "range": range(3),
    "reserved": {"__classname__": "x"},
    "reserved id": {"__id__": "x"},
    "nested reserved": {"a": [{"__classname__": "x"}]},
}


@pytest.mark.parametrize("name", VALUES)
def test_matches_airflow(name):
    value = VALUES[name]
    try:
        expected = stored_size(value)
    except Exception:
        expected = None
    report = XComGuard(serializer="airflow").inspect(value)
    assert report.serialization.success is (expected is not None), report.to_text()
    if expected is None:
        return
    if report.measurement_type is MeasurementType.ESTIMATED:
        assert "key" in name  # keys that Airflow turns into text
    else:
        assert report.size_bytes == expected


def test_numpy_scalars_and_arrays():
    np = pytest.importorskip("numpy")
    values = [np.int64(5), np.int8(5), np.float32(1.5), np.float64(1.5), np.bool_(True)]
    values += [[np.float64(2.5), 3.5], {"a": np.uint16(7)}, np.array([1, 2]), {"m": np.zeros(3)}]
    for value in values:
        try:
            expected = stored_size(value)
        except Exception:
            expected = None
        report = XComGuard(serializer="airflow").inspect(value)
        assert report.serialization.success is (expected is not None), type(value)
        if expected is not None:
            assert report.size_bytes == expected, type(value)


def test_attrs():
    attr = pytest.importorskip("attr")

    @attr.define
    class Point:
        x: int
        _hidden: tuple = (1, 2)

    for value in (Point(1), [Point(1, ("a",))], {"p": Point(2)}):
        report = XComGuard(serializer="airflow").inspect(value)
        assert report.size_bytes == stored_size(value)


def test_pendulum_and_timestamp():
    pendulum = pytest.importorskip("pendulum")
    pd = pytest.importorskip("pandas")
    for value in (pendulum.datetime(2026, 1, 1), pendulum.date(2026, 1, 1)):
        report = XComGuard(serializer="airflow").inspect(value)
        try:
            expected = stored_size(value)
        except TypeError:  # pendulum.Date in Airflow 2
            expected = None
        assert report.serialization.success is (expected is not None)
        assert expected is None or report.size_bytes == expected
    timestamp = pd.Timestamp("2026-01-01")
    with pytest.raises(TypeError):
        stored_size(timestamp)
    assert XComGuard(serializer="airflow").inspect(timestamp).serialization.success is False


def test_guarded_object_storage_backend(tmp_path, monkeypatch):
    """The guard must predict exactly which values the backend moves to storage."""
    storage = pytest.importorskip("airflow.providers.common.io.xcom.backend")
    monkeypatch.setenv(
        "AIRFLOW__COMMON_IO__XCOM_OBJECTSTORAGE_PATH", f"file://{tmp_path.as_posix()}"
    )
    monkeypatch.setenv("AIRFLOW__COMMON_IO__XCOM_OBJECTSTORAGE_THRESHOLD", "1000")
    info = detect_backend(storage.XComObjectStorageBackend)
    assert (info.offloads, info.threshold_bytes) == (True, 1000)
    reports = []
    backend = guard_xcom_backend(
        storage.XComObjectStorageBackend, max_bytes=500, mode="strict", on_report=reports.append
    )

    def store(value):
        if "store_value" in vars(backend):
            from airflow.sdk.bases.xcom import XComCoordinate

            return backend.store_value(XComCoordinate("d", "r", "t"), "k", value)
        ids = {"task_id": "t", "dag_id": "d", "run_id": "r", "map_index": -1}
        return backend.serialize_value(value, key="k", **ids)

    def files():
        return [item.stat().st_size for item in tmp_path.rglob("*") if item.is_file()]

    store("x" * 100)
    assert files() == []
    # 999 bytes with the quotation marks: kept in the database, where 500 is the limit.
    with pytest.raises(XComPayloadTooLargeError):
        store("x" * 997)
    assert files() == []
    store("x" * 998)
    assert files() == [1000]
    assert [item.offloaded for item in reports] == [False, False, True]
    with pytest.raises(XComConfigurationError):
        guard_xcom_backend(backend)


def test_custom_serializers_run_only_on_request():
    value = [WithHook({"a": 1})]
    report = XComGuard(serializer="airflow").inspect(value)
    assert (report.serialization.success, report.status.value) == (None, "incomplete")
    custom = XComGuard(serializer=AirflowSerializer(run_custom_serializers=True))
    assert custom.inspect(value).size_bytes == stored_size(value)
    broken = custom.inspect([WithHook(object())])
    assert broken.serialization.success is False


def test_automatic_serializer_and_backend():
    assert XComGuard().serializer.name == "airflow"
    info = detect_backend()
    assert info.class_name.endswith("BaseXCom")
    assert (info.offloads, info.threshold_bytes, info.pickling) == (False, None, False)
    policy = XComGuard().policy
    assert info.apply_to(policy) is policy
