"""Policies, configuration, rules, modes and reports."""

import json
import logging
import pickle

import pytest

import wisen_airflowxcomguard as package
from wisen_airflowxcomguard import (
    Finding,
    GuardMode,
    MeasurementType,
    Policies,
    Recommendation,
    SerializationResult,
    Severity,
    XComConfigurationError,
    XComGuard,
    XComInspectionLimitError,
    XComPayloadTooLargeError,
    XComPolicy,
    XComPolicyViolation,
    XComSensitiveDataError,
    XComSerializationError,
    XComUnsupportedTypeError,
    assert_xcom_safe,
)
from wisen_airflowxcomguard.config import resolve_settings
from wisen_airflowxcomguard.policy import PRESETS

BIG = {"records": list(range(50_000))}


def test_public_names_exist():
    assert all(hasattr(package, name) for name in package.__all__)


def test_policy_defaults_and_overrides():
    policy = XComPolicy(max_bytes="64KiB")
    assert (policy.max_bytes, policy.warning_bytes) == (65_536, 32_768)
    changed = Policies.strict().with_overrides(max_bytes="128KiB")
    assert (changed.max_bytes, changed.warning_bytes) == (131_072, 65_536)
    assert changed.mode is GuardMode.STRICT
    assert XComPolicy(mode="STRICT", fail_on="warning").fail_on is Severity.WARNING
    huge = XComPolicy().with_overrides(max_bytes="1GiB", warning_bytes=1)
    assert huge.max_inspection_bytes == 1024**3
    json.dumps(changed.to_dict())


@pytest.mark.parametrize(
    "options",
    [
        {"warning_bytes": 11, "max_bytes": 10},
        {"max_bytes": 0},
        {"max_bytes": -1},
        {"max_bytes": None},
        {"max_depth": 0},
        {"max_depth": 901},
        {"max_depth": True},
        {"max_nodes": 1.5},
        {"mode": "loud"},
        {"mode": None},
        {"fail_on": "fatal"},
        {"detect_secrets": "yes"},
        {"secret_key_patterns": ["("]},
        {"secret_allowlist": "password"},
        {"disabled_rules": [1]},
        {"severities": ["x"]},
        {"severities": {"XCOM_LARGE_STRING": "huge"}},
        {"max_offloaded_bytes": 5},
        {"max_bytes": 100, "max_inspection_bytes": 10},
        {"disabled_rules": ["XCOM_TYPO"]},
        {"colour": 1},
    ],
)
def test_invalid_options(options):
    with pytest.raises(XComConfigurationError):
        XComGuard(**options)


@pytest.mark.parametrize("name", PRESETS)
def test_presets_accept_a_small_payload(name):
    report = XComGuard(PRESETS[name](), serializer="json").inspect({"uri": "s3://bucket/key"})
    assert report.status.value == "valid"


def test_configuration_precedence(tmp_path, monkeypatch):
    file = tmp_path / "xcomguard.toml"
    file.write_text(
        '[guard]\nmode = "observe"\nwarning_bytes = "3KiB"\nmax_bytes = "10KiB"\nmax_depth = 7\n'
        'serializer = "json"\n[rules]\ndisabled = ["XCOM_LARGE_STRING"]\n'
        '[rules.severities]\nXCOM_LARGE_COLLECTION = "error"\n',
        encoding="utf-8",
    )
    environ = {"XCOMGUARD_CONFIG": str(file), "XCOMGUARD_MAX_DEPTH": "9"}
    policy, serializer = resolve_settings({"mode": "strict"}, environ=environ)
    assert (policy.mode, policy.max_depth, policy.max_bytes) == (GuardMode.STRICT, 9, 10_240)
    assert (policy.warning_bytes, serializer) == (3072, "json")
    assert policy.disabled_rules == ("XCOM_LARGE_STRING",)
    assert policy.severities == {"XCOM_LARGE_COLLECTION": Severity.ERROR}
    # A smaller maximum from a stronger source does not clash with the old warning threshold.
    environ["XCOMGUARD_MAX_BYTES"] = "2KiB"
    assert resolve_settings(environ=environ)[0].warning_bytes == 1024
    # An explicit preset replaces weaker sources.
    assert resolve_settings({"policy": "metadata-only"}, environ=environ)[0].max_depth == 5
    monkeypatch.setenv("XCOMGUARD_DETECT_SECRETS", "off")
    monkeypatch.setenv("XCOMGUARD_MODE", "strict")
    guard = XComGuard(config=file)
    assert (guard.policy.detect_secrets, guard.mode, guard.serializer.name) == (
        False,
        GuardMode.STRICT,
        "json",
    )
    # A policy object is explicit and complete.
    assert XComGuard(XComPolicy()).mode is GuardMode.WARN


@pytest.mark.parametrize(
    "content",
    [
        "[guard]\ncolour = 1",
        "[other]",
        "[rules]\nx = 1",
        "guard = 1",
        "[guard",
        "[guard]\nmax_bytes = true",
        "[guard]\npolicy = 5",
        '[guard]\npolicy = "none"',
        '[guard]\nserializer = "pickle"',
        "\xff",
    ],
)
def test_invalid_configuration_file(tmp_path, content):
    file = tmp_path / "bad.toml"
    file.write_bytes(content.encode("latin-1"))
    with pytest.raises(XComConfigurationError):
        XComGuard(config=file)


def test_invalid_environment(tmp_path):
    for name, value in [("MAX_DEPTH", "x"), ("DETECT_SECRETS", "maybe"), ("CONFIG", "missing")]:
        with pytest.raises(XComConfigurationError):
            resolve_settings(environ={f"XCOMGUARD_{name}": value})


def test_guard_arguments_are_checked():
    with pytest.raises(XComConfigurationError):
        XComGuard("strict")
    with pytest.raises(XComConfigurationError):
        XComGuard(XComPolicy(), config="x")
    with pytest.raises(XComConfigurationError):
        XComGuard(serializer=object())
    with pytest.raises(XComConfigurationError):
        XComGuard(serializer="pickle")
    with pytest.raises(XComConfigurationError):
        XComGuard(on_rule_error="ignore")


def test_modes(caplog):
    caplog.set_level(logging.INFO)
    assert not XComGuard(mode="observe").validate(BIG).is_valid
    assert not caplog.records
    report = XComGuard(mode="warn").validate(BIG)
    assert report.blocking_findings
    assert [x.levelno for x in caplog.records] == [logging.WARNING] * 2
    assert "XCOM_PAYLOAD_TOO_LARGE at $" in caplog.records[0].getMessage()
    with pytest.raises(XComPayloadTooLargeError) as caught:
        XComGuard(mode="strict").validate(BIG)
    assert caught.value.findings[0].rule_id == "XCOM_PAYLOAD_TOO_LARGE"
    assert "TOO_LARGE" in caught.value.report.to_text()
    copy = pickle.loads(pickle.dumps(caught.value))
    assert (str(copy), copy.report) == (str(caught.value), caught.value.report)
    assert XComPolicyViolation("x").findings == ()


@pytest.mark.parametrize(
    ("value", "options", "kind"),
    [
        ({"f": len}, {}, XComSerializationError),
        ({"f": b"x"}, {}, XComUnsupportedTypeError),
        ({"token": "abc"}, {"fail_on": "warning"}, XComSensitiveDataError),
        ({"token": "abc"}, {"fail_rules": ["XCOM_POTENTIAL_SECRET"]}, XComSensitiveDataError),
        ([[[1]]], {"max_depth": 2}, XComInspectionLimitError),
        ([1] * 100, {"max_nodes": 5}, XComInspectionLimitError),
    ],
)
def test_strict_exceptions(value, options, kind):
    with pytest.raises(kind):
        XComGuard(mode="strict", serializer="json", **options).validate(value)


def test_strict_accepts_warnings_and_optional_incomplete():
    guard = XComGuard(mode="strict", serializer="json", max_nodes=5, fail_on_incomplete=False)
    assert guard.validate([1] * 100).status.value == "incomplete"
    XComGuard(mode="strict").validate({"token": "abc"})


def test_rule_filters_and_severities():
    guard = XComGuard(enabled_rules=["XCOM_LARGE_COLLECTION"], serializer="json")
    assert [x.rule_id for x in guard.inspect(BIG).findings] == ["XCOM_LARGE_COLLECTION"]
    guard = XComGuard(disabled_rules=["XCOM_PAYLOAD_TOO_LARGE", "XCOM_LARGE_COLLECTION"])
    assert guard.inspect(BIG).status.value == "valid"
    guard = XComGuard(severities={"XCOM_PAYLOAD_TOO_LARGE": "info"})
    assert guard.inspect(BIG).findings[-1].severity is Severity.INFO


class NoOwner:
    rule_id = "ACME_OWNER"

    def evaluate(self, context):
        if isinstance(context.value, dict) and "owner" in context.value:
            return []
        advice = Recommendation("add_owner", "Add an owner.")
        return [Finding(self.rule_id, Severity.ERROR, "$", "No owner.", advice)]


class Broken:
    rule_id = "ACME_BROKEN"

    def __init__(self, result=None):
        self.result = result

    def evaluate(self, context):
        if self.result is None:
            raise RuntimeError("payload was hunter2")
        return self.result


def test_custom_rules():
    guard = XComGuard(rules=[NoOwner()])
    assert guard.inspect({"owner": "a"}).is_valid
    assert guard.inspect({}).blocking_findings[0].rule_id == "ACME_OWNER"
    with pytest.raises(XComPolicyViolation):
        XComGuard(rules=[NoOwner()], mode="strict").validate({})
    for bad in (NoOwner(), object(), type("R", (), {"rule_id": "X"})()):
        with pytest.raises(XComConfigurationError):
            guard.register_rule(bad)
    clash = NoOwner()
    clash.rule_id = "XCOM_LARGE_STRING"
    with pytest.raises(XComConfigurationError):
        guard.register_rule(clash)


def test_broken_rule_is_reported_or_raised():
    guard = XComGuard(rules=[Broken(), NoOwner()])
    report = guard.inspect({})
    assert [x.rule_id for x in report.findings] == ["ACME_OWNER", "XCOM_RULE_ERROR"]
    assert "hunter2" not in report.to_json()
    report = XComGuard(rules=[Broken(["text"])]).inspect({})
    assert report.findings[0].rule_id == "XCOM_RULE_ERROR"
    with pytest.raises(RuntimeError):
        XComGuard(rules=[Broken()], on_rule_error="raise").inspect({})


class Fixed:
    name = "fixed"

    def __init__(self, result):
        self.result = result

    def inspect(self, value, *, max_bytes):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_custom_serializer():
    done = SerializationResult("fixed", True, 100, MeasurementType.MEASURED)
    report = XComGuard(serializer=Fixed(done)).inspect({"f": b"x", "token": "abc"})
    # The strategy accepts bytes, so only the other findings remain.
    assert [x.rule_id for x in report.findings] == ["XCOM_POTENTIAL_SECRET"]
    assert (report.size_bytes, report.serialization.strategy) == (100, "fixed")
    report = XComGuard(serializer=Fixed(ValueError("hunter2"))).inspect({"a": 1})
    assert report.findings[0].rule_id == "XCOM_SERIALIZATION_FAILED"
    assert report.serialization.error_type == "ValueError"
    assert "hunter2" not in report.to_json()
    unknown = SerializationResult("fixed", True)
    report = XComGuard(serializer=Fixed(unknown)).inspect(1)
    assert (report.status.value, report.findings[0].rule_id) == ("incomplete", "XCOM_SIZE_UNKNOWN")
    assert "unknown" in report.to_text()
    with pytest.raises(XComConfigurationError):
        XComGuard(serializer=Fixed("text")).inspect(1)


def test_reports():
    report = XComGuard(serializer="json").inspect({**BIG, "a|b\n<b>": len, "token": "abc"})
    data = json.loads(report.to_json())
    assert data == report.to_dict()
    assert data["schema_version"] == "1.0"
    assert (data["status"], data["is_valid"], data["max_bytes"]) == ("invalid", False, 49_152)
    assert data["findings"][0]["recommendation"].startswith("Store the payload")
    assert (
        report.to_json()
        == XComGuard(serializer="json").inspect({**BIG, "a|b\n<b>": len, "token": "abc"}).to_json()
    )
    text = report.to_text()
    assert "Status: INVALID (warn mode lets it pass)" in text
    assert "(heuristic)" in text
    markdown = report.to_markdown()
    assert "\\<b\\>" in markdown and "<b>" not in markdown
    assert "No findings." in XComGuard().inspect(1).to_text()
    assert report.percent_of_limit > 100


def test_offloading_backend():
    guard = XComGuard(Policies.object_storage("10KiB", "1MiB"), serializer="json")
    small, large = guard.inspect("x" * 100), guard.inspect("x" * 20_000)
    assert (small.offloaded, large.offloaded) == (False, True)
    assert large.is_valid
    assert "the database keeps a reference" in large.to_text()
    huge = guard.inspect("x" * 2_000_000)
    assert huge.blocking_findings[0].details["limit"] == 1024**2
    assert guard.inspect("x" * 10_238).offloaded  # with the quotation marks exactly the threshold
    assert not guard.inspect("x" * 10_237).offloaded
    unlimited = XComGuard(offload_threshold_bytes=10, serializer="json").inspect("x" * 100_000)
    assert unlimited.size_limit is None and unlimited.percent_of_limit is None


def test_multiple_outputs():
    guard = XComGuard(max_bytes=100, serializer="json")
    value = {"a": "x" * 30, "b": "y" * 30}
    report = guard.inspect(value, multiple_outputs=True)
    assert report.metrics.aggregate_bytes == len(json.dumps(value)) + 32 + 32
    assert [x.rule_id for x in report.findings][-1] == "XCOM_AGGREGATE_SIZE_WARNING"
    assert "in 3 entries" in report.findings[-1].message
    assert guard.inspect(value).metrics.aggregate_bytes is None


def test_mapping():
    guard = XComGuard(serializer="json")
    report = guard.inspect_mapping(list(range(10_000)), estimated_output_bytes_per_task=4096)
    assert report.metrics.mapping_items == 10_000
    assert report.metrics.aggregate_bytes == 40_960_000
    assert [x.rule_id for x in report.findings] == [
        "XCOM_PAYLOAD_TOO_LARGE",
        "XCOM_MAPPING_LIMIT_EXCEEDED",
        "XCOM_AGGREGATE_SIZE_WARNING",
    ]
    assert "if each of them" in report.findings[-1].message
    assert "Projected volume" in report.to_text()
    assert guard.inspect_mapping({"a": 1}).metrics.mapping_items == 1
    source = iter([1, 2])
    report = guard.inspect_mapping(source)
    assert report.metrics.mapping_items is None and not report.is_valid
    assert list(source) == [1, 2]
    with pytest.raises(XComConfigurationError):
        guard.inspect_mapping([], estimated_output_bytes_per_task=-1)


def test_assert_xcom_safe():
    assert_xcom_safe({"a": 1})
    with pytest.raises(AssertionError, match="XCOM_PAYLOAD_TOO_LARGE"):
        assert_xcom_safe(BIG, max_bytes="1KiB")
    with pytest.raises(XComConfigurationError):
        assert_xcom_safe(1, XComGuard(), max_bytes=1)
