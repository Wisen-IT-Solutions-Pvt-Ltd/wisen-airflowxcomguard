"""Decorator, push helper and references without Airflow."""

import asyncio
import functools
import logging

import pytest

from wisen_airflowxcomguard import (
    XComConfigurationError,
    XComGuard,
    XComPayloadTooLargeError,
    XComReference,
    XComSensitiveDataError,
    guard_xcom,
    guard_xcom_backend,
    redact_uri,
    safe_xcom_push,
)

BIG = list(range(20_000))


class TaskInstance:
    def __init__(self, error=None):
        self.pushed = []
        self.error = error

    def xcom_push(self, key, value):
        if self.error:
            raise self.error
        self.pushed.append((key, value))
        return "result"


def test_decorator_preserves_the_function():
    @guard_xcom
    def add(a: int, *, b: int = 2) -> int:
        """Add."""
        return a + b

    assert add(1, b=5) == 6
    assert (add.__name__, add.__doc__, add.__annotations__["return"]) == ("add", "Add.", int)
    result = {"a": object()}
    assert guard_xcom(lambda: result)() is result
    assert guard_xcom(functools.partial(add, 1))() == 3


def test_decorator_modes(caplog):
    @guard_xcom(max_bytes="1KiB")
    def warned():
        return BIG

    assert warned() is BIG
    assert "task function warned" in caplog.text

    @guard_xcom(max_bytes="1KiB", mode="strict")
    def blocked():
        return BIG

    with pytest.raises(XComPayloadTooLargeError, match="task function blocked"):
        blocked()


def test_decorator_keeps_exceptions():
    error = KeyError("x")

    @guard_xcom(mode="strict")
    def fail():
        raise error

    with pytest.raises(KeyError) as caught:
        fail()
    assert caught.value is error


def test_async_function():
    @guard_xcom(max_bytes="1KiB", mode="strict")
    async def fetch(value):
        await asyncio.sleep(0)
        return value

    assert asyncio.run(fetch(1)) == 1
    with pytest.raises(XComPayloadTooLargeError):
        asyncio.run(fetch(BIG))


def test_multiple_outputs_follow_the_annotation():
    reports = []

    def make(annotation, **options):
        def task():
            return {"a": 1}

        if annotation is not None:
            task.__annotations__ = {"return": annotation}
        guard_xcom(on_report=reports.append, **options)(task)()
        return reports[-1].metrics.aggregate_bytes is not None

    assert make(dict[str, int])
    assert make("dict")
    assert not make(None)
    assert not make(list)
    assert not make("OnlyForTypeCheckers")
    assert make(None, multiple_outputs=True)
    assert not make(dict, multiple_outputs=False)


def test_on_report_and_internal_errors_do_not_break_a_task(caplog):
    def broken(report):
        raise RuntimeError("no metrics")

    assert guard_xcom(on_report=broken)(lambda: 1)() == 1
    assert "on_report failed (RuntimeError)" in caplog.text
    guard = XComGuard()
    guard.inspect = broken_inspect = lambda *args, **kwargs: 1 / 0
    assert guard_xcom(guard=guard)(lambda: 1)() == 1
    assert "inspection failed (ZeroDivisionError)" in caplog.text
    strict = XComGuard(mode="strict")
    strict.inspect = broken_inspect
    with pytest.raises(ZeroDivisionError):
        guard_xcom(guard=strict)(lambda: 1)()


def test_wrong_order_and_options():
    class TaskDecorator:
        def __call__(self):
            pass

        def expand(self):
            pass

    with pytest.raises(XComConfigurationError, match="below @task"):
        guard_xcom(TaskDecorator())
    with pytest.raises(XComConfigurationError):
        guard_xcom(guard=XComGuard(), mode="strict")


def test_safe_push(caplog):
    ti = TaskInstance()
    value = {"a": 1}
    assert safe_xcom_push(task_instance=ti, key="k", value=value) == "result"
    assert ti.pushed[0][0] == "k" and ti.pushed[0][1] is value
    assert safe_xcom_push(ti, "big", BIG, max_bytes=100) == "result"
    assert "XCom key big" in caplog.text
    with pytest.raises(XComPayloadTooLargeError, match="XCom key big"):
        safe_xcom_push(ti, "big", BIG, max_bytes=100, mode="strict")
    assert len(ti.pushed) == 2
    error = RuntimeError("database")
    with pytest.raises(RuntimeError) as caught:
        safe_xcom_push(TaskInstance(error), "k", 1, mode="strict")
    assert caught.value is error


def test_backend_needs_a_backend():
    for bad in (object, 5, "BaseXCom"):
        with pytest.raises(XComConfigurationError):
            guard_xcom_backend(bad)


def test_reference():
    reference = XComReference(
        uri="s3://conn_id@data-bucket/orders.parquet",
        format="parquet",
        size_bytes=12_582_912,
        row_count=100_000,
        metadata={"partition": 3},
    )
    data = reference.to_dict()
    assert data == {
        "uri": "s3://conn_id@data-bucket/orders.parquet",
        "format": "parquet",
        "size_bytes": 12_582_912,
        "row_count": 100_000,
        "metadata": {"partition": 3},
    }
    assert XComReference.from_dict(data) == reference
    assert XComGuard(mode="strict", serializer="json").validate(data).is_valid
    kinds = [
        "s3://b/k",
        "gs://b/k",
        "abfss://c@a/k",
        "/mnt/x",
        "C:\\data\\x",
        "table:orders",
        "db://x",
    ]
    assert [XComReference(uri).storage for uri in kinds] == [
        "Amazon S3",
        "Google Cloud Storage",
        "Azure Blob Storage",
        "file system",
        "file system",
        "file system",
        "application-defined",
    ]


@pytest.mark.parametrize(
    "options",
    [
        {"uri": ""},
        {"uri": 5},
        {"uri": "s3://a\nb"},
        {"uri": "x" * 5000},
        {"uri": "http://[bad"},
        {"uri": "a", "size_bytes": -1},
        {"uri": "a", "row_count": True},
        {"uri": "a", "format": 1},
        {"uri": "a", "metadata": []},
        {"uri": "a", "metadata": {"x": []}},
        {"uri": "a", "metadata": {"x": float("nan")}},
        {"uri": "a", "other": 1},
        {"format": "x"},
    ],
)
def test_invalid_reference(options):
    with pytest.raises(XComConfigurationError):
        XComReference.from_dict(options)


def test_reference_rejects_credentials():
    for uri in (
        "https://user:hunter2@host/file",
        "https://b.s3.amazonaws.com/k?X-Amz-Signature=hunter2hunter2",
        "https://a.blob.core.windows.net/c/b?sv=1&sig=hunter2hunter2",
    ):
        with pytest.raises(XComSensitiveDataError) as caught:
            XComReference(uri)
        assert "hunter2" not in str(caught.value)
        assert "hunter2" not in redact_uri(uri)
    assert redact_uri("s3://conn@bucket/key") == "s3://conn@bucket/key"
    assert redact_uri("https://u:p@h:1/x?a=b") == "https://u:<redacted>@h:1/x?<redacted>"


def test_logger_name(caplog):
    caplog.set_level(logging.WARNING, logger="wisen_airflowxcomguard")
    XComGuard().validate(BIG)
    assert {x.name for x in caplog.records} == {"wisen_airflowxcomguard"}
