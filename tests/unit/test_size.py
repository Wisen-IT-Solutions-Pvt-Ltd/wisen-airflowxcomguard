"""The calculated size must equal the length of the real JSON."""

import enum
import json
import random
import sys
from collections import OrderedDict, defaultdict, namedtuple

import pytest

from wisen_airflowxcomguard import (
    JsonSerializer,
    MeasurementType,
    ValidationStatus,
    XComConfigurationError,
    XComGuard,
    XComPolicy,
    format_size,
    parse_size,
)


class Text(str, enum.Enum):
    A = "x"


class Number(enum.IntEnum):
    A = 7


Pair = namedtuple("Pair", "a b")


def guard(**options):
    options.setdefault("serializer", "json")
    return XComGuard(**options)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        -17,
        10**40,
        1.5,
        -0.0,
        1e300,
        "",
        "plain",
        'quote " backslash \\ slash /',
        "\x00\x1f\x7f\n\t",
        "é ü 日本 \U0001f600",
        "\ud800",
        [],
        {},
        (),
        [[], {}, ()],
        [1, "a", None, True, 2.5],
        (1, (2, 3)),
        {"a": {"b": {"c": [1, 2, {"d": None}]}}},
        {0: "a", 2.5: "b", None: "c", True: "d"},
        OrderedDict(a=1),
        defaultdict(list, a=[1]),
        Pair(1, 2),
        Text.A,
        Number.A,
        {Text.A: Number.A},
        list(range(5000)),
        [float(i) / 3 for i in range(3000)],
        ["short", 1, None, 2.5, True] * 1000,
        ["é" * 300] * 20 + list(range(2000)),
        [*range(1500), {"a": 1}, *range(1500)],
        "é" * 200_000,
        "ab" * 100_000 + '"',
    ],
    ids=lambda value: type(value).__name__,
)
def test_size_equals_json_dumps(value):
    report = guard().inspect(value)
    assert report.size_bytes == len(json.dumps(value).encode())
    assert report.measurement_type is MeasurementType.MEASURED


def random_value(rng, depth=0):
    kind = rng.randrange(9 if depth < 5 else 6)
    if kind == 0:
        return rng.choice([None, True, False])
    if kind == 1:
        return rng.randint(-(10**12), 10**12)
    if kind == 2:
        return rng.uniform(-1e6, 1e6)
    if kind <= 5:
        return "".join(rng.choice('ab"\\\n é日\U0001f600\x7f') for _ in range(rng.randrange(40)))
    if kind == 6:
        return {
            rng.choice([f"k{i}", i, f'"{i}é']): random_value(rng, depth + 1)
            for i in range(rng.randrange(6))
        }
    items = [random_value(rng, depth + 1) for _ in range(rng.randrange(6 if depth else 60))]
    return tuple(items) if kind == 8 else items


def test_size_equals_json_dumps_for_random_payloads():
    rng = random.Random(20261227)
    plain, utf8 = guard(), guard(serializer=JsonSerializer(ensure_ascii=False, compact=True))
    for _ in range(1500):
        value = random_value(rng)
        assert plain.inspect(value).size_bytes == len(json.dumps(value))
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        assert utf8.inspect(value).size_bytes == len(text.encode())


def test_table_rows_are_measured_exactly():
    """Small dictionaries take a shortcut, which must not hide anything."""
    rows = [{"id": i, "name": "é" * (i % 9), "ok": None, "x": i / 7} for i in range(3000)]
    report = guard().inspect(rows)
    assert report.size_bytes == len(json.dumps(rows))
    assert (report.metrics.nodes, report.metrics.depth) == (1 + 3000 * 5, 2)
    compact = guard(serializer=JsonSerializer(compact=True)).inspect(rows)
    assert compact.size_bytes == len(json.dumps(rows, separators=(",", ":")))
    for odd, rule in [
        ({"token": "abc"}, "XCOM_POTENTIAL_SECRET"),
        ({"x": float("nan")}, "XCOM_NON_FINITE_NUMBER"),
        ({"x": "y" * 20_000}, "XCOM_LARGE_STRING"),
        ({1: 2}, "XCOM_KEY_TYPE_LOST"),
        ({str(i): i for i in range(60)}, "XCOM_LARGE_COLLECTION"),
    ]:
        report = guard(max_dict_keys=50).inspect([*rows[:5], odd])
        assert [(x.rule_id, x.path[:4]) for x in report.findings] == [(rule, "$[5]")]
    reserved = XComGuard(serializer="airflow").inspect([{"__classname__": "x"}])
    assert reserved.findings[0].rule_id == "XCOM_SERIALIZATION_FAILED"
    assert guard(max_depth=1).inspect(rows[:1]).findings[0].rule_id == "XCOM_MAX_DEPTH_EXCEEDED"


def test_strategy_can_be_used_alone():
    result = JsonSerializer().inspect({"a": [1, 2]}, max_bytes=1000)
    assert (result.success, result.size_bytes, result.truncated) == (True, 13, False)
    result = JsonSerializer().inspect(["x" * 300] * 100, max_bytes=500)
    assert result.success is None and result.truncated and 500 < result.size_bytes < 1000


def test_lone_surrogate_is_an_error_in_utf8():
    report = guard(serializer=JsonSerializer(ensure_ascii=False)).inspect(["\ud800"])
    assert [x.rule_id for x in report.findings] == ["XCOM_SERIALIZATION_FAILED"]
    assert report.findings[0].path == "$[0]"


@pytest.mark.parametrize(
    ("length", "status", "rule"),
    [
        (48, "valid", None),
        (49, "warning", "XCOM_PAYLOAD_WARNING"),
        (98, "warning", "XCOM_PAYLOAD_WARNING"),
        (99, "invalid", "XCOM_PAYLOAD_TOO_LARGE"),
    ],
)
def test_thresholds_are_inclusive(length, status, rule):
    # The two quotation marks count as well: 50 and 100 bytes are still accepted.
    report = guard(warning_bytes=50, max_bytes=100).inspect("x" * length)
    assert report.status.value == status
    assert [x.rule_id for x in report.findings] == ([rule] if rule else [])


def test_inspection_stops_at_the_byte_limit():
    report = guard(max_bytes=1000, max_inspection_bytes=5000).inspect(
        {"a": 1, "rows": [{"text": "x" * 100} for _ in range(10_000)]}
    )
    assert report.measurement_type is MeasurementType.BOUNDED
    assert 5000 < report.size_bytes < 6000 + 2 * 10_000
    assert report.metrics.nodes < 200
    assert not report.inspection_complete
    assert {"XCOM_PAYLOAD_TOO_LARGE", "XCOM_INSPECTION_TRUNCATED"} <= {
        x.rule_id for x in report.findings
    }


def test_incomplete_inspection_is_not_valid():
    report = guard(max_nodes=10).inspect(list(range(100)))
    assert report.status is ValidationStatus.INCOMPLETE
    assert not report.is_valid
    assert report.serialization.success is None
    assert report.measurement_type is MeasurementType.BOUNDED
    assert not report.blocking_findings


def test_huge_integer():
    value = 1 << 20_000
    report = guard().inspect({"n": value})
    if getattr(sys, "get_int_max_str_digits", int)():
        assert report.findings[0].rule_id == "XCOM_SERIALIZATION_FAILED"
        assert report.findings[0].path == "$.n"
    else:
        assert report.measurement_type is MeasurementType.ESTIMATED


@pytest.mark.parametrize(
    ("text", "size"),
    [
        (0, 0),
        ("1", 1),
        ("10 B", 10),
        ("1KB", 1000),
        ("1kb", 1000),
        ("2MB", 2_000_000),
        ("1GB", 10**9),
        ("24KiB", 24 * 1024),
        ("1.5MiB", 1024 * 1536),
        ("1GiB", 1024**3),
    ],
)
def test_parse_size(text, size):
    assert parse_size(text) == size


@pytest.mark.parametrize("bad", [-1, "-1", "", "KiB", "1TB", "1 2", "1.5", "1.5B", True, None, 1.5])
def test_parse_size_rejects(bad):
    with pytest.raises(XComConfigurationError):
        parse_size(bad)


def test_format_size():
    sizes = [None, 0, 1023, 1024, 58_890, 1024**2 - 1, 1024**2, 5 * 1024**4]
    assert [format_size(x) for x in sizes] == [
        "unknown",
        "0 B",
        "1023 B",
        "1 KiB",
        "57.5 KiB",
        "1 MiB",
        "1 MiB",
        "5120 GiB",
    ]


def test_breakdown_is_consistent_with_the_total():
    payload = {"metadata": {"source": "sales"}, "records": list(range(10_000)), "status": "success"}
    report = guard().inspect(payload)
    direct = {x.path: x.size_bytes for x in report.top_contributors()}
    assert direct == {f"$.{key}": len(json.dumps(value)) for key, value in payload.items()}
    assert next(iter(direct)) == "$.records"
    names_and_separators = sum(len(json.dumps(key)) + 4 for key in payload)
    assert sum(direct.values()) + names_and_separators == report.size_bytes
    assert "Largest contributor: $.records" in report.breakdown()


def test_breakdown_by_kind_and_nesting():
    report = guard().inspect(
        {"a": {"text": "x" * 1000, "rows": list(range(500))}, "b": "y" * 300, "c": [b"z" * 400]}
    )
    assert [x.path for x in report.top_contributors(kind="string", nested=True)] == [
        "$.a.text",
        "$.b",
    ]
    assert [x.path for x in report.top_contributors(1, kind="array", nested=True)] == ["$.a.rows"]
    assert [x.path for x in report.top_contributors(kind="binary", nested=True)] == ["$.c[0]"]
    assert "in memory" in report.breakdown(kind="binary", nested=True)
    assert "no separate parts" in guard().inspect(1).breakdown()


def test_breakdown_keeps_the_largest_of_many():
    report = guard(max_bytes="10MiB").inspect({f"k{i}": "x" * i for i in range(2000)})
    assert [x.path for x in report.top_contributors(3)] == ["$.k1999", "$.k1998", "$.k1997"]


def test_policy_dict_limit_is_separate():
    policy = XComPolicy(max_collection_items=5, max_dict_keys=2)
    findings = XComGuard(policy, serializer="json").inspect({"a": [1] * 5, "b": 1, "c": 1}).findings
    assert [(x.path, x.details["items"]) for x in findings] == [("$", 3)]
