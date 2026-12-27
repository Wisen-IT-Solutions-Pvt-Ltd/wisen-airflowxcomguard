"""Types, structure and the rules that report them."""

import array
import datetime
import decimal
import functools
import io
import json
import socket
import sqlite3
import tempfile
import threading
import types
import uuid
from collections import UserDict, deque
from dataclasses import dataclass, field

import pytest

from wisen_airflowxcomguard import AirflowSerializer, MeasurementType, Severity, XComGuard
from wisen_airflowxcomguard import serializers as serializer_module


@dataclass
class Order:
    number: int
    tags: list = field(default_factory=list)


@dataclass
class Slotted:
    __slots__ = ("a",)
    a: int


@dataclass
class Outer:
    order: Order


class Plain:
    pass


def rules(value, **options):
    options.setdefault("serializer", "json")
    return [
        (x.rule_id.removeprefix("XCOM_"), x.path)
        for x in XComGuard(**options).inspect(value).findings
    ]


@pytest.fixture
def no_airflow(monkeypatch):
    """Behave as if Airflow were not installed, also when the tests run next to it."""
    monkeypatch.setattr(serializer_module, "airflow_version", lambda: None)


def test_function_at_a_precise_path():
    payload = {"customers": [{}] * 12 + [{"metadata": {"callback": lambda x: x + 1}}]}
    finding = XComGuard(serializer="json").inspect(payload).findings[0]
    assert finding.rule_id == "XCOM_SERIALIZATION_FAILED"
    assert finding.path == "$.customers[12].metadata.callback"
    assert finding.object_type == "function"
    assert finding.severity is Severity.ERROR
    assert finding.recommendation.action == "return_data"


@pytest.mark.parametrize(
    ("factory", "rule"),
    [
        (lambda: len, "SERIALIZATION_FAILED"),
        (lambda: Plain, "SERIALIZATION_FAILED"),
        (lambda: json, "SERIALIZATION_FAILED"),
        (lambda: functools.partial(len), "SERIALIZATION_FAILED"),
        (threading.Lock, "SERIALIZATION_FAILED"),
        (lambda: sqlite3.connect(":memory:"), "SERIALIZATION_FAILED"),
        (lambda: (i for i in "a"), "GENERATOR_DETECTED"),
        (lambda: iter([1]), "GENERATOR_DETECTED"),
        (lambda: map(str, [1]), "GENERATOR_DETECTED"),
        (lambda: io.StringIO("text"), "FILE_HANDLE_DETECTED"),
        (Plain, "UNSUPPORTED_TYPE"),
        (lambda: b"x", "UNSUPPORTED_TYPE"),
        (lambda: bytearray(b"x"), "UNSUPPORTED_TYPE"),
        (lambda: memoryview(b"x"), "UNSUPPORTED_TYPE"),
        (lambda: io.BytesIO(b"x"), "UNSUPPORTED_TYPE"),
        (lambda: range(3), "UNSUPPORTED_TYPE"),
        (lambda: {1, 2}, "UNSUPPORTED_TYPE"),
        (lambda: deque([1]), "UNSUPPORTED_TYPE"),
        (lambda: UserDict(a=1), "UNSUPPORTED_TYPE"),
        (lambda: array.array("i", [1]), "UNSUPPORTED_TYPE"),
        (lambda: 1j, "UNSUPPORTED_TYPE"),
        (lambda: Order(1), "UNSUPPORTED_TYPE"),
        (lambda: datetime.datetime(2026, 1, 1), "UNSUPPORTED_TYPE"),
        (lambda: decimal.Decimal("1.5"), "UNSUPPORTED_TYPE"),
        (lambda: uuid.UUID(int=1), "UNSUPPORTED_TYPE"),
        (lambda: {(1, 2): 3}, "INVALID_DICTIONARY_KEY"),
    ],
)
def test_json_rejects(factory, rule):
    value = factory()
    with pytest.raises(TypeError):
        json.dumps(value)
    report = XComGuard(serializer="json").inspect({"item": value})
    assert [x.rule_id for x in report.findings] == [f"XCOM_{rule}"]
    assert report.findings[0].path == "$.item"
    assert report.serialization.success is False
    assert report.measurement_type is MeasurementType.BOUNDED
    assert not report.is_valid
    if isinstance(value, sqlite3.Connection):
        value.close()


def test_open_file_and_socket():
    with tempfile.NamedTemporaryFile() as named, socket.socket() as connection:
        named.write(b"abc")
        assert rules([named, connection]) == [
            ("SERIALIZATION_FAILED", "$[1]"),
            ("FILE_HANDLE_DETECTED", "$[0]"),
        ]


def test_circular_reference_is_not_a_shared_reference():
    shared = {"a": [1]}
    assert rules([shared, shared, {"again": shared}]) == []
    loop = {"items": []}
    loop["items"].append(loop)
    assert rules(loop) == [("CIRCULAR_REFERENCE", "$.items[0]")]
    itself = []
    itself.append(itself)
    assert rules(itself) == [("CIRCULAR_REFERENCE", "$[0]")]


def test_depth_boundary_and_extreme_nesting():
    value = "x"
    for _ in range(20):
        value = [value]
    assert rules(value, max_depth=20) == []
    assert rules([value], max_depth=20) == [("MAX_DEPTH_EXCEEDED", "$" + "[0]" * 20)]
    for _ in range(100_000):
        value = [value]
    report = XComGuard(serializer="json", max_depth=900).inspect(value)
    assert [x.rule_id for x in report.findings] == ["XCOM_MAX_DEPTH_EXCEEDED"]
    assert "..." in report.findings[0].path
    assert not report.inspection_complete
    while value != "x":  # avoid a deep recursion in the garbage collector
        value = value[0]


def test_non_finite_numbers():
    report = XComGuard(serializer="json").inspect({"a": float("nan"), "b": [float("-inf")]})
    assert [(x.rule_id, x.severity.value) for x in report.findings] == [
        ("XCOM_NON_FINITE_NUMBER", "ERROR")
    ] * 2
    assert not report.is_valid
    report = XComGuard(serializer="airflow").inspect([float("inf")])
    assert report.findings[0].severity is Severity.WARNING
    assert report.is_valid
    assert report.size_bytes == len("[Infinity]")
    # Also in a long list, which is measured in blocks.
    assert rules([1.0] * 3000 + [float("nan")]) == [("NON_FINITE_NUMBER", "$[3000]")]


def test_key_types_that_are_lost():
    report = XComGuard(serializer="json").inspect({1: "a", 2: "b"})
    assert report.status.value == "valid"
    assert [(x.rule_id, x.severity.value) for x in report.findings] == [
        ("XCOM_KEY_TYPE_LOST", "INFO")
    ] * 2


def test_collections_strings_and_binary():
    assert rules(list(range(11)), max_collection_items=10) == [("LARGE_COLLECTION", "$")]
    assert rules(list(range(10)), max_collection_items=10) == []
    assert rules({"t": "x" * 99}, max_string_bytes=100) == [("LARGE_STRING", "$.t")]
    assert rules({"t": "x" * 98}, max_string_bytes=100) == []
    assert rules({"b": b"x" * 101}, max_binary_bytes=100) == [
        ("UNSUPPORTED_TYPE", "$.b"),
        ("LARGE_BINARY", "$.b"),
    ]


def test_base64_is_recognized_without_decoding():
    import base64

    encoded = base64.b64encode(bytes(range(256)) * 100).decode()
    for text in (encoded, f"data:image/png;base64,{encoded}"):
        finding = XComGuard(serializer="json").inspect(text).findings[-1]
        assert finding.rule_id == "XCOM_LARGE_STRING"
        assert finding.details["looks_like_base64"] is True
    finding = XComGuard(serializer="json").inspect("plain words " * 3000).findings[-1]
    assert finding.details["looks_like_base64"] is False


def test_many_problems_are_summarized():
    report = XComGuard(serializer="json").inspect([len] * 500)
    assert len(report.findings) == 10
    assert report.findings[-1].details["not_listed"] == 490
    assert "490 more" in report.findings[-1].message


@pytest.mark.usefixtures("no_airflow")
class TestAirflowRulesWithoutAirflow:
    @pytest.mark.parametrize(
        "value",
        [
            datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
            datetime.date(2026, 1, 1),
            datetime.timedelta(1),
            decimal.Decimal("1.5"),
            uuid.UUID(int=1),
        ],
    )
    def test_leaves_are_estimated(self, value):
        report = XComGuard(serializer="airflow").inspect({"v": value})
        assert report.is_valid
        assert report.measurement_type is MeasurementType.ESTIMATED

    def test_uuid_needs_airflow_3(self):
        guard = XComGuard(serializer=AirflowSerializer(major_version=2))
        assert guard.inspect(uuid.UUID(int=1)).findings[0].rule_id == "XCOM_UNSUPPORTED_TYPE"

    def test_containers_are_exact(self):
        def wrapped(name, data):
            return {"__classname__": name, "__version__": 1, "__data__": data}

        guard = XComGuard(serializer="airflow")
        module = __name__
        for value, encoded in [
            ((1, 2), wrapped("builtins.tuple", [1, 2])),
            ({"s": {5}}, {"s": wrapped("builtins.set", [5])}),
            ([frozenset()], [wrapped("builtins.frozenset", [])]),
            (Order(1, ["a"]), wrapped(f"{module}.Order", {"number": 1, "tags": ["a"]})),
            (Slotted(3), wrapped(f"{module}.Slotted", {"a": 3})),
            # asdict() turns the inner dataclass into a plain dictionary
            (Outer(Order(1)), wrapped(f"{module}.Outer", {"order": {"number": 1, "tags": []}})),
        ]:
            report = guard.inspect(value)
            assert report.is_valid
            assert report.size_bytes == len(json.dumps(encoded))
            assert report.measurement_type is MeasurementType.MEASURED

    def test_version_2_leaves_nested_tuples_alone(self):
        guard = XComGuard(serializer=AirflowSerializer(major_version=2))
        assert guard.inspect([(1, 2)]).size_bytes == len("[[1, 2]]")
        assert guard.inspect((1, 2)).size_bytes == 73
        assert guard.inspect({(1, 2): 3}).serialization.success is False
        report = XComGuard(serializer=AirflowSerializer(major_version=3)).inspect({(1, 2): 3})
        assert report.is_valid
        assert report.findings[0].severity is Severity.WARNING

    def test_reserved_key(self):
        findings = XComGuard(serializer="airflow").inspect({"__classname__": "x"}).findings
        assert findings[0].rule_id == "XCOM_SERIALIZATION_FAILED"

    @pytest.mark.parametrize("value", [b"x", Plain(), types.SimpleNamespace(), len, 1j, range(2)])
    def test_unsupported(self, value):
        assert XComGuard(serializer="airflow").inspect(value).serialization.success is False

    def test_path_inside_dataclass_and_large_set(self):
        assert rules({"o": Order(1, [len])}, serializer="airflow") == [
            ("SERIALIZATION_FAILED", "$.o.tags[0]")
        ]
        report = XComGuard(serializer="airflow", max_nodes=10).inspect(set(range(50)))
        assert report.status.value == "incomplete"
        assert report.metrics.largest_collection == 50


def test_status_and_block_for_unknown_size():
    class WithHook:
        def serialize(self):
            raise AssertionError("must not run")

    report = XComGuard(serializer="airflow").inspect({"x": WithHook()})
    assert [x.rule_id for x in report.findings] == ["XCOM_SIZE_UNKNOWN"]
    assert report.status.value == "incomplete"
    assert report.should_block
    lenient = XComGuard(serializer="airflow", fail_on_incomplete=False).inspect({"x": WithHook()})
    assert not lenient.should_block
