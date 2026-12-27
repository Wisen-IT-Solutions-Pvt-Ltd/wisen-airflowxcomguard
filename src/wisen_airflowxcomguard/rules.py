"""Diagnostic rules. A rule turns observations about a payload into findings."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from .enums import MeasurementType, Severity
from .models import Finding, InspectionContext, Observation, Recommendation
from .sizes import format_size
from .walker import FAILURE_KINDS


@runtime_checkable
class XComRule(Protocol):
    """Interface of a rule. Register an instance with ``XComGuard.register_rule``."""

    @property
    def rule_id(self) -> str:
        """Unique identifier in capital letters."""
        ...

    def evaluate(self, context: InspectionContext) -> list[Finding]:
        """Return the findings for an inspected payload."""
        ...


RECOMMENDATIONS = {
    "store_externally": "Store the payload in external storage and pass a reference through XCom.",
    "store_collection": "Store the collection externally and pass its location through XCom.",
    "store_parquet": "Write the table to Parquet or another storage format and return its URI.",
    "store_array": "Save the array to a file and return its URI, or convert a small one with "
    ".tolist().",
    "store_file": "Store the file in object storage and return its URI.",
    "return_metadata": "Return only the metadata the next task needs.",
    "return_data": "Return serializable data instead of executable or live Python objects.",
    "convert_type": "Convert the value to a supported type such as str, int, float, list or dict.",
    "convert_keys": "Use strings as dictionary keys.",
    "materialize": "Return a list if the data is small, otherwise store it and return a reference.",
    "read_file": "Return the path or URI of the file instead of the open file.",
    "break_cycle": "Convert the data to a structure without circular references.",
    "flatten": "Flatten the structure, or store it externally as a file.",
    "replace_non_finite": "Replace NaN and infinity with None before returning the value.",
    "use_connection": "Use an Airflow Connection, a secrets backend or another approved "
    "credential store.",
    "review_mapping": "Map over a manifest or batches, and let the tasks write their results to "
    "storage.",
    "review_limits": "Reduce the payload, or raise the inspection limits.",
    "check_serializer": "Convert the value to plain data, or use a serializer that can measure it.",
    "fix_rule": "Correct the custom rule.",
}


def recommend(action: str) -> Recommendation:
    """Return one of the built-in recommendations."""
    return Recommendation(action, RECOMMENDATIONS[action])


@dataclass(frozen=True)
class Outcome:
    """What a built-in rule says about one observation."""

    message: str
    action: str
    details: Mapping[str, Any]


Describe = Callable[[Observation, InspectionContext], "Outcome | None"]


@dataclass(frozen=True)
class ObservationRule:
    """Built-in rule that reports observations of certain kinds."""

    rule_id: str
    severity: Severity
    purpose: str
    kinds: tuple[str, ...]
    describe: Describe
    heuristic: bool = False

    def evaluate(self, context: InspectionContext) -> list[Finding]:
        """Return one finding per observation."""
        findings = []
        for item in context.of_kind(*self.kinds):
            outcome = self.describe(item, context)
            if outcome is None:
                continue
            findings.append(
                Finding(
                    self.rule_id,
                    self.severity,
                    item.path,
                    outcome.message,
                    recommend(outcome.action),
                    item.object_type or None,
                    outcome.details,
                    self.heuristic,
                )
            )
        # Tell how many more there are, because only the first ones are recorded.
        for kind in self.kinds:
            hidden = context.totals.get(kind, 0) - len(context.of_kind(kind))
            if hidden > 0 and findings:
                last = findings[-1]
                findings[-1] = Finding(
                    last.rule_id,
                    last.severity,
                    last.path,
                    f"{last.message} {hidden} more occurrences are not listed.",
                    last.recommendation,
                    last.object_type,
                    {**last.details, "not_listed": hidden},
                    last.heuristic,
                )
        return findings


@dataclass(frozen=True)
class PayloadRule:
    """Built-in rule about the payload as a whole."""

    rule_id: str
    severity: Severity
    purpose: str
    describe: Callable[[InspectionContext], Outcome | None]

    def evaluate(self, context: InspectionContext) -> list[Finding]:
        """Return at most one finding for the root."""
        outcome = self.describe(context)
        if outcome is None:
            return []
        return [
            Finding(
                self.rule_id,
                self.severity,
                "$",
                outcome.message,
                recommend(outcome.action),
                context.payload_type,
                outcome.details,
            )
        ]


def _size_text(context: InspectionContext) -> str:
    prefix = {MeasurementType.BOUNDED: "at least ", MeasurementType.ESTIMATED: "about "}
    result = context.serialization
    return prefix.get(result.measurement, "") + format_size(result.size_bytes)


def _too_large(context: InspectionContext) -> Outcome | None:
    size = context.serialization.size_bytes
    if size is None:
        return None
    if context.offloaded:
        limit = context.policy.max_offloaded_bytes
        if limit is None or size <= int(limit):
            return None
        name = "limit for object storage"
    else:
        limit = context.policy.max_limit
        if size <= limit:
            return None
        name = "limit"
    return Outcome(
        f"The serialized payload has {_size_text(context)}, the configured {name} is "
        f"{format_size(int(limit))}.",
        "store_externally" if not context.offloaded else "return_metadata",
        {"size_bytes": size, "limit": int(limit)},
    )


def _size_warning(context: InspectionContext) -> Outcome | None:
    size, policy = context.serialization.size_bytes, context.policy
    if size is None or context.offloaded or not policy.warning_limit < size <= policy.max_limit:
        return None
    return Outcome(
        f"The serialized payload has {_size_text(context)}, which is over the warning threshold "
        f"of {format_size(policy.warning_limit)}.",
        "return_metadata",
        {"size_bytes": size, "limit": policy.warning_limit},
    )


def _serialization_failed(context: InspectionContext) -> Outcome | None:
    """Report failures of custom strategies, which leave no observation behind."""
    result = context.serialization
    if result.success is not False or any(context.totals.get(kind) for kind in FAILURE_KINDS):
        return None
    if context.totals.get("non_finite"):
        return None
    text = result.error_message or "The payload cannot be serialized."
    kind = f" ({result.error_type})" if result.error_type else ""
    return Outcome(f"{text}{kind}", "convert_type", {})


def _unknown_size(context: InspectionContext) -> Outcome | None:
    result = context.serialization
    if context.totals.get("opaque") or result.success is False or result.truncated:
        return None
    if result.size_bytes is not None:
        return None
    return Outcome("The serialized size is not known.", "check_serializer", {})


_LIVE = {
    "executable": ("is executable code and cannot be serialized", "return_data"),
    "connection": ("is a live connection and cannot be serialized", "return_data"),
    "lock": ("belongs to a running process and cannot be serialized", "return_data"),
}
_VALUES = {
    "reserved": (
        "The dictionary contains a key that Airflow reserves (__classname__ or __id__).",
        "convert_keys",
    ),
    "surrogate": ("The text contains characters that UTF-8 cannot represent.", "convert_type"),
    "integer": ("The integer has too many digits to be converted to text.", "convert_type"),
}


def _live_object(item: Observation, context: InspectionContext) -> Outcome:
    if item.kind == "invalid_value":
        message, action = _VALUES[item.details["reason"]]
        return Outcome(message, action, {})
    text, action = _LIVE[item.details["reason"]]
    return Outcome(f"An object of type {item.object_type} {text}.", action, {})


def _unsupported(item: Observation, context: InspectionContext) -> Outcome:
    reason = item.details["reason"]
    hint = ""
    if context.serialization.strategy == "json" and item.object_type in _AIRFLOW_ONLY:
        hint = " Airflow itself can serialize it: use serializer='airflow' to apply its rules."
    if reason == "enum":
        hint = " Return its .value."
    action = {"binary": "store_file", "array": "store_array"}.get(reason, "convert_type")
    return Outcome(
        f"The {context.serialization.strategy} serializer does not support "
        f"{item.object_type}.{hint}",
        action,
        {},
    )


_AIRFLOW_ONLY = frozenset(
    {"set", "frozenset", "datetime.datetime", "datetime.date", "datetime.timedelta"}
    | {"decimal.Decimal", "pendulum.datetime.DateTime"}
)


def _large_string(item: Observation, context: InspectionContext) -> Outcome:
    size = item.details["size"]
    encoded = item.details["base64"]
    extra = " It looks like Base64, which makes binary data a third larger." if encoded else ""
    return Outcome(
        f"A string has {format_size(size)}, the configured limit is "
        f"{format_size(int(context.policy.max_string_bytes))}.{extra}",
        "store_file" if encoded else "store_externally",
        {
            "size_bytes": size,
            "characters": item.details["characters"],
            "limit": int(context.policy.max_string_bytes),
            "looks_like_base64": encoded,
        },
    )


def _large_binary(item: Observation, context: InspectionContext) -> Outcome:
    size, limit = item.details["size"], int(context.policy.max_binary_bytes)
    return Outcome(
        f"A binary object has {format_size(size)}, the configured limit is {format_size(limit)}.",
        "store_file",
        {"size_bytes": size, "limit": limit},
    )


def _large_collection(item: Observation, context: InspectionContext) -> Outcome:
    items, limit = item.details["items"], item.details["limit"]
    return Outcome(
        f"A {item.object_type} has {items} items, the configured maximum is {limit}.",
        "store_collection",
        {"items": items, "limit": limit},
    )


def _dataframe(item: Observation, context: InspectionContext) -> Outcome | None:
    if not context.policy.detect_dataframes:
        return None
    text = f"The payload contains a table ({item.object_type})"
    if "rows" in item.details:
        text += (
            f" with {item.details['rows']} rows, {item.details['columns']} columns and about "
            f"{format_size(item.details['memory_bytes'])} in memory. The serialized size differs"
        )
    return Outcome(f"{text}.", "store_parquet", dict(item.details))


def _numpy_array(item: Observation, context: InspectionContext) -> Outcome | None:
    if not context.policy.detect_numpy_arrays:
        return None
    shape = "x".join(str(size) for size in item.details["shape"]) or "scalar"
    text = (
        f"The payload contains a NumPy array ({shape}, {item.details['dtype']}) with a buffer of "
        f"{format_size(item.details['buffer_bytes'])}. The serialized size differs."
    )
    if item.details["dtype"] == "object":
        text += " Its elements are arbitrary Python objects."
    return Outcome(text, "store_array", dict(item.details))


def _secret(item: Observation, context: InspectionContext) -> Outcome:
    reason = item.details["reason"]
    if reason == "field name":
        text = "The name of this field suggests a credential."
    else:
        text = f"The text looks like a credential ({reason})."
    return Outcome(text, "use_connection", {"matched": reason})


def _invalid_key(item: Observation, context: InspectionContext) -> Outcome:
    if item.kind == "key_converted":
        text = f"Airflow turns dictionary keys of type {item.object_type} into text."
        return Outcome(text, "convert_keys", {"converted_to_text": True})
    text = f"Dictionary keys of type {item.object_type} cannot be serialized."
    return Outcome(text, "convert_keys", {})


def _projected(item: Observation, context: InspectionContext) -> Outcome:
    size, limit = item.details["size"], item.details["limit"]
    if item.details["reason"] == "outputs":
        text = (
            f"With multiple_outputs, Airflow stores the dictionary and every value again: "
            f"{format_size(size)} in {item.details['entries']} entries, over {format_size(limit)}."
        )
    else:
        text = (
            f"The mapped tasks would store about {format_size(size)} in total if each of them "
            f"returned the estimated size. The configured limit is {format_size(limit)}."
        )
    return Outcome(text, "review_mapping", {"size_bytes": size, "limit": limit})


def _fixed(message: str, action: str, *names: str) -> Describe:
    """Return a describe function with a constant message."""

    def describe(item: Observation, context: InspectionContext) -> Outcome:
        text = message.format(type=item.object_type, **item.details)
        return Outcome(text, action, {name: item.details[name] for name in names})

    return describe


_E, _W, _I = Severity.ERROR, Severity.WARNING, Severity.INFO

BUILTIN_RULES: tuple[ObservationRule | PayloadRule, ...] = (
    PayloadRule(
        "XCOM_PAYLOAD_TOO_LARGE", _E, "Payload is larger than the maximum size", _too_large
    ),
    PayloadRule("XCOM_PAYLOAD_WARNING", _W, "Payload is over the warning threshold", _size_warning),
    PayloadRule(
        "XCOM_SERIALIZATION_FAILED",
        _E,
        "Functions, connections and other values that cannot be serialized",
        _serialization_failed,
    ),
    ObservationRule(
        "XCOM_SERIALIZATION_FAILED",
        _E,
        "Functions, connections and other values that cannot be serialized",
        ("live_object", "invalid_value"),
        _live_object,
    ),
    ObservationRule(
        "XCOM_UNSUPPORTED_TYPE",
        _E,
        "Type that the serializer does not support",
        ("unsupported",),
        _unsupported,
    ),
    ObservationRule(
        "XCOM_CIRCULAR_REFERENCE",
        _E,
        "Structure that contains itself",
        ("cycle",),
        _fixed("This {type} contains itself.", "break_cycle"),
    ),
    ObservationRule(
        "XCOM_MAX_DEPTH_EXCEEDED",
        _E,
        "Nesting is deeper than allowed",
        ("depth",),
        _fixed(
            "The nesting is deeper than {limit} levels. Deeper values were not inspected.",
            "flatten",
            "limit",
        ),
    ),
    ObservationRule(
        "XCOM_LARGE_COLLECTION",
        _W,
        "Collection with too many items",
        ("large_collection",),
        _large_collection,
    ),
    ObservationRule(
        "XCOM_LARGE_STRING", _W, "String is too large", ("large_string",), _large_string
    ),
    ObservationRule(
        "XCOM_LARGE_BINARY", _E, "Binary object is too large", ("large_binary",), _large_binary
    ),
    ObservationRule(
        "XCOM_DATAFRAME_DETECTED",
        _W,
        "DataFrame or a similar table",
        ("dataframe",),
        _dataframe,
    ),
    ObservationRule("XCOM_NUMPY_ARRAY_DETECTED", _W, "NumPy array", ("numpy_array",), _numpy_array),
    ObservationRule(
        "XCOM_POTENTIAL_SECRET",
        _W,
        "Possible credential, by field name or format",
        ("secret",),
        _secret,
        heuristic=True,
    ),
    ObservationRule(
        "XCOM_NON_FINITE_NUMBER",
        _W,
        "NaN or infinity, which standard JSON and some databases reject",
        ("non_finite",),
        _fixed("NaN and infinity are not valid JSON.", "replace_non_finite"),
    ),
    ObservationRule(
        "XCOM_INVALID_DICTIONARY_KEY",
        _E,
        "Dictionary key that cannot be serialized",
        ("invalid_key", "key_converted"),
        _invalid_key,
    ),
    ObservationRule(
        "XCOM_KEY_TYPE_LOST",
        _I,
        "Number, boolean or None as a dictionary key, which comes back as text",
        ("key_type_lost",),
        _fixed(
            "A dictionary key of type {type} comes back as text after the XCom is pulled.",
            "convert_keys",
        ),
    ),
    ObservationRule(
        "XCOM_GENERATOR_DETECTED",
        _E,
        "Generator or iterator",
        ("generator",),
        _fixed(
            "An object of type {type} can be read only once and cannot be serialized. "
            "It was not consumed.",
            "materialize",
        ),
    ),
    ObservationRule(
        "XCOM_FILE_HANDLE_DETECTED",
        _E,
        "Open file",
        ("file_handle",),
        _fixed(
            "An open file ({type}) cannot be serialized. It was not read.",
            "read_file",
        ),
    ),
    ObservationRule(
        "XCOM_MAPPING_LIMIT_EXCEEDED",
        _E,
        "Too many items for dynamic task mapping",
        ("mapping",),
        _fixed(
            "The input would create {items} mapped task instances, the configured maximum is "
            "{limit}.",
            "review_mapping",
            "items",
            "limit",
        ),
    ),
    ObservationRule(
        "XCOM_AGGREGATE_SIZE_WARNING",
        _W,
        "Large projected volume of several XComs together",
        ("aggregate",),
        _projected,
    ),
    ObservationRule(
        "XCOM_INSPECTION_TRUNCATED",
        _W,
        "Inspection stopped at a limit",
        ("truncated",),
        _fixed(
            "The inspection stopped at a limit after {nodes} values. The size is a lower bound.",
            "review_limits",
            "nodes",
        ),
    ),
    ObservationRule(
        "XCOM_SIZE_UNKNOWN",
        _W,
        "Part of the payload whose size cannot be determined",
        ("opaque",),
        _fixed(
            "Airflow has a serializer for {type}, but it was not run, so the size is not known.",
            "check_serializer",
        ),
    ),
    PayloadRule(
        "XCOM_SIZE_UNKNOWN",
        _W,
        "Part of the payload whose size cannot be determined",
        _unknown_size,
    ),
)
RULE_ERROR = "XCOM_RULE_ERROR"
RULE_PURPOSES: dict[str, tuple[Severity, str]] = {
    rule.rule_id: (rule.severity, rule.purpose) for rule in BUILTIN_RULES
}
RULE_PURPOSES[RULE_ERROR] = (_W, "A custom rule failed with an exception")


def list_rules() -> Sequence[tuple[str, Severity, str]]:
    """Return ID, default severity and purpose of all built-in rules."""
    return [(rule_id, *entry) for rule_id, entry in RULE_PURPOSES.items()]
